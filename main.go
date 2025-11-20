package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/lindell/go-burner-email-providers/burner"
)

var (
	maxEmailLen  = 320                     // RFC-ish upper bound
	maxDomainLen = 253                     // DNS max
	domainRegex  = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`) // simple, avoids weird chars
)

// DNSResolver interface allows mocking net.LookupTXT
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// RealDNSResolver uses the standard net package
type RealDNSResolver struct {
	Resolver *net.Resolver
}

func (r *RealDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if r.Resolver == nil {
		return net.DefaultResolver.LookupTXT(ctx, name)
	}
	return r.Resolver.LookupTXT(ctx, name)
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

// validateEmail parses and validates the email and domain.
func validateEmail(raw string) (email, domain string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("email is required")
	}
	if len(raw) > maxEmailLen {
		return "", "", fmt.Errorf("email too long")
	}
	if strings.ContainsAny(raw, "\r\n") {
		return "", "", fmt.Errorf("invalid characters in email")
	}

	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid email format")
	}
	email = addr.Address

	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid email format")
	}

	domain = strings.ToLower(parts[1])
	if len(domain) > maxDomainLen {
		return "", "", fmt.Errorf("domain too long")
	}
	if !domainRegex.MatchString(domain) {
		return "", "", fmt.Errorf("invalid domain")
	}
	if !strings.Contains(domain, ".") {
		return "", "", fmt.Errorf("invalid domain")
	}

	return email, domain, nil
}

// checkDMARC looks up the _dmarc TXT record using the provided resolver
func (s *Server) checkDMARC(ctx context.Context, domain string) (bool, string, error) {
	// DMARC records are published at _dmarc.<domain>
	txtRecords, err := s.Resolver.LookupTXT(ctx, "_dmarc."+domain)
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
	emailParam := r.URL.Query().Get("email")
	email, domain, err := validateEmail(emailParam)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// 1. Check if domain is a burner provider
	isBurner := burner.IsBurnerDomain(domain)

	// 2. Check for DMARC record
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	hasDMARC, dmarcRecord, dmarcErr := s.checkDMARC(ctx, domain)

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

	if dmarcErr != nil {
		log.Printf("DMARC lookup failed for %s: %v", domain, dmarcErr)
		result.Error = "temporary error while checking DMARC"
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		log.Printf("failed to encode response: %v", err)
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}

func main() {
	server := &Server{
		Resolver: &RealDNSResolver{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/verify", server.verifyHandler)

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadTimeout:       5 * time.Second,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Println("Starting email verification service on :8080...")
	log.Println("Usage: GET /verify?email=example@domain.com")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %v", err)
	}
}
