package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// MockDNSResolver allows us to control DNS responses
type MockDNSResolver struct {
	records map[string][]string
	err     error
}

func (m *MockDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	if recs, ok := m.records[name]; ok {
		return recs, nil
	}
	// Simulate "Not Found"
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestVerifyHandler(t *testing.T) {
	// Setup the mock resolver with known states
	mockResolver := &MockDNSResolver{
		records: map[string][]string{
			"_dmarc.gmail.com":     {"v=DMARC1; p=none; rua=mailto:mailauth-reports@google.com"},
			"_dmarc.temp-mail.org": {"v=DMARC1; p=reject; rua=mailto:support@temp-mail.org"},
			"_dmarc.sub.gmail.com": {"v=DMARC1; p=none;"},
			"_dmarc.safe.com":      {"v=DMARC1; p=quarantine;"},
			"_dmarc.bad.com":       {"v=DMARC1; rua=mailto:admin@bad.com"}, // Missing p
		},
	}

	server := &Server{Resolver: mockResolver}

	tests := []struct {
		name           string
		queryEmail     string
		expectedStatus int
		setupMock      func(*MockDNSResolver) // Optional hook to change mock behavior per test
		expectBody     func(*testing.T, VerificationResult)
	}{
		{
			name:           "Valid Non-Burner with DMARC (Vulnerable p=none)",
			queryEmail:     "test@gmail.com",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if res.IsBurner {
					t.Errorf("Expected gmail.com to NOT be a burner")
				}
				if !res.HasDMARC {
					t.Errorf("Expected gmail.com to have DMARC")
				}
				if res.DMARCPolicy != "none" {
					t.Errorf("Expected policy 'none', got '%s'", res.DMARCPolicy)
				}
				if !res.DMARCVulnerable {
					t.Errorf("Expected gmail.com to be vulnerable due to p=none")
				}
			},
		},
		{
			name:           "Valid Burner with DMARC (Safe p=reject)",
			queryEmail:     "user@temp-mail.org",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if !res.IsBurner {
					t.Errorf("Expected temp-mail.org to be a burner")
				}
				if !res.HasDMARC {
					t.Errorf("Expected temp-mail.org to have DMARC")
				}
				if res.DMARCPolicy != "reject" {
					t.Errorf("Expected policy 'reject', got '%s'", res.DMARCPolicy)
				}
				if res.DMARCVulnerable {
					t.Errorf("Expected temp-mail.org to be NOT vulnerable")
				}
			},
		},
		{
			name:           "Valid Safe Domain (p=quarantine)",
			queryEmail:     "user@safe.com",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if !res.HasDMARC {
					t.Errorf("Expected safe.com to have DMARC")
				}
				if res.DMARCVulnerable {
					t.Errorf("Expected safe.com to be NOT vulnerable")
				}
			},
		},
		{
			name:           "Valid Domain with Malformed DMARC (Missing p)",
			queryEmail:     "user@bad.com",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if !res.HasDMARC {
					t.Errorf("Expected bad.com to have DMARC")
				}
				if !res.DMARCVulnerable {
					t.Errorf("Expected bad.com to be vulnerable (missing p)")
				}
				if res.DMARCVulnerabilityReason == "" {
					t.Errorf("Expected vulnerability reason to be set")
				}
			},
		},
		{
			name:           "Valid Domain, No DMARC",
			queryEmail:     "user@nodmarc.com",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if res.HasDMARC {
					t.Errorf("Expected nodmarc.com to NOT have DMARC")
				}
				if res.Error != "" {
					t.Errorf("Expected no error for missing DMARC, got %s", res.Error)
				}
			},
		},
		{
			name:           "Mixed Case Domain (Case Insensitivity)",
			queryEmail:     "User@GMAIL.COM",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if res.Domain != "gmail.com" {
					t.Errorf("Expected domain to be normalized to gmail.com, got %s", res.Domain)
				}
				if !res.HasDMARC {
					t.Errorf("Expected mixed-case GMAIL.COM to find DMARC")
				}
			},
		},
		{
			name:           "Subdomain with DMARC",
			queryEmail:     "user@sub.gmail.com",
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if !res.HasDMARC {
					t.Errorf("Expected sub.gmail.com to have DMARC")
				}
			},
		},
		{
			name:       "DNS Lookup Error (Timeout/Failure)",
			queryEmail: "user@broken-dns.com",
			setupMock: func(m *MockDNSResolver) {
				m.err = errors.New("lookup failed: i/o timeout")
			},
			expectedStatus: http.StatusOK,
			expectBody: func(t *testing.T, res VerificationResult) {
				if res.HasDMARC {
					t.Errorf("Expected HasDMARC to be false on error")
				}
				if res.Error != "temporary error while checking DMARC" {
					t.Errorf("Expected generic error message, got %s", res.Error)
				}
			},
		},
		{
			name:           "Missing Email Parameter",
			queryEmail:     "",
			expectedStatus: http.StatusBadRequest,
			expectBody:     nil,
		},
		{
			name:           "Invalid Email Format (No @)",
			queryEmail:     "not-an-email",
			expectedStatus: http.StatusBadRequest,
			expectBody:     nil,
		},
		{
			name:           "Invalid Email Format (No Domain)",
			queryEmail:     "user@",
			expectedStatus: http.StatusBadRequest,
			expectBody:     nil,
		},
		{
			name:           "Invalid Email Format (No TLD)",
			queryEmail:     "user@localhost", // Missing dot in domain
			expectedStatus: http.StatusBadRequest,
			expectBody:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Reset mock state
			mockResolver.err = nil
			if tt.setupMock != nil {
				tt.setupMock(mockResolver)
			}

			url := "/verify"
			if tt.queryEmail != "" {
				url += "?email=" + tt.queryEmail
			}

			req, err := http.NewRequest("GET", url, nil)
			if err != nil {
				t.Fatal(err)
			}

			rr := httptest.NewRecorder()
			handler := http.HandlerFunc(server.verifyHandler)
			handler.ServeHTTP(rr, req)

			if status := rr.Code; status != tt.expectedStatus {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tt.expectedStatus)
			}

			if tt.expectBody != nil && tt.expectedStatus == http.StatusOK {
				var result VerificationResult
				if err := json.NewDecoder(rr.Body).Decode(&result); err != nil {
					t.Fatalf("could not decode response: %v", err)
				}
				tt.expectBody(t, result)
			}
		})
	}
}
