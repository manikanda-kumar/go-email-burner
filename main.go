package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/lindell/go-burner-email-providers/burner"
)

// DNSResolver interface allows mocking net.LookupTXT
type DNSResolver interface {
	LookupTXT(name string) ([]string, error)
}

// RealDNSResolver uses the standard net package
type RealDNSResolver struct{}

func (r *RealDNSResolver) LookupTXT(name string) ([]string, error) {
	return net.LookupTXT(name)
}

type Server struct {
	Resolver DNSResolver
}

type VerificationResult struct {
	Email       string `json:"email"`
	Domain      string `json:"domain"`
	IsBurner    bool   `json:"is_burner"`
	HasDMARC    bool   `json:"has_dmarc"`
	DMARCRecord string `json:"dmarc_record,omitempty"`

	// New fields for vulnerability check
	DMARCPolicy              string `json:"dmarc_policy,omitempty"`
	DMARCVulnerable          bool   `json:"dmarc_vulnerable"`
	DMARCVulnerabilityReason string `json:"dmarc_vulnerability_reason,omitempty"`

	Error string `json:"error,omitempty"`
}

// analyzeDMARC inspects a DMARC record and returns:
// - policy: the value of p= (e.g. "none", "quarantine", "reject")
// - vulnerable: true if the policy is considered weak / monitoring-only
// - reason: human-readable explanation when vulnerable
func analyzeDMARC(record string) (policy string, vulnerable bool, reason string) {
	// Split into tags: "v=DMARC1; p=none; rua=..." -> ["v=DMARC1", " p=none", " rua=..."]
	parts := strings.Split(record, ";")
	tags := make(map[string]string, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		value := strings.TrimSpace(kv[1])
		tags[key] = value
	}

	policy = tags["p"]

	// 1) No policy at all → vulnerable
	if policy == "" {
		return "", true, "DMARC record missing required policy tag p="
	}

	policyLower := strings.ToLower(policy)

	// 2) p=none → monitoring only, spoofing not blocked
	if policyLower == "none" {
		return policy, true, "DMARC policy p=none (monitoring only; does not block spoofing)"
	}

	// 3) p=quarantine or p=reject → not considered vulnerable in this simple check
	return policy, false, ""
}

// checkDMARC looks up the _dmarc TXT record using the provided resolver
func (s *Server) checkDMARC(domain string) (bool, string, error) {
	// DMARC records are published at _dmarc.<domain>
	txtRecords, err := s.Resolver.LookupTXT("_dmarc." + domain)
	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return false, "", nil
		}
		// Return error for non-not-found issues (timeouts, etc)
		return false, "", err
	}

	for _, record := range txtRecords {
		if strings.HasPrefix(strings.TrimSpace(record), "v=DMARC1") {
			return true, record, nil
		}
	}

	return false, "", nil
}

func (s *Server) verifyHandler(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	if email == "" {
		http.Error(w, "email parameter is required", http.StatusBadRequest)
		return
	}

	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		http.Error(w, "invalid email format", http.StatusBadRequest)
		return
	}
	// Normalize domain to lower case
	domain := strings.ToLower(parts[1])

	// 1. Check if domain is a burner provider
	isBurner := burner.IsBurnerDomain(domain)

	// 2. Check for DMARC record
	hasDMARC, dmarcRecord, err := s.checkDMARC(domain)

	result := VerificationResult{
		Email:       email,
		Domain:      domain,
		IsBurner:    isBurner,
		HasDMARC:    hasDMARC,
		DMARCRecord: dmarcRecord,
	}

	if hasDMARC && dmarcRecord != "" {
		policy, vulnerable, reason := analyzeDMARC(dmarcRecord)
		result.DMARCPolicy = policy
		result.DMARCVulnerable = vulnerable
		if vulnerable {
			result.DMARCVulnerabilityReason = reason
		}
	}

	if err != nil {
		result.Error = err.Error()
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}

func main() {
	server := &Server{
		Resolver: &RealDNSResolver{},
	}

	http.HandleFunc("/verify", server.verifyHandler)
	fmt.Println("Starting email verification service on :8080...")
	fmt.Println("Usage: GET /verify?email=example@domain.com")
	if err := http.ListenAndServe(":8080", nil); err != nil {
		fmt.Printf("Server failed: %v\n", err)
	}
}
