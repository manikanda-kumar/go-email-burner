# Email Verifier Service

A simple, high-performance Go service that verifies email addresses by checking for disposable (burner) email providers and analyzing DMARC records for security vulnerabilities.

## Features

- **Burner Email Detection**: Identifies if an email belongs to a known disposable email provider (using `github.com/lindell/go-burner-email-providers`).
- **DMARC Verification**: Checks if the domain has a valid DMARC DNS record.
- **DMARC Vulnerability Analysis**: Analyzes the DMARC policy to determine if the domain is vulnerable to spoofing (e.g., policy set to `none` or missing).

## Getting Started

### Prerequisites

- Go 1.24 or higher

### Running the Service

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/go-email-burner.git
   cd go-email-burner
   ```

2. Run the service:
   ```bash
   go run main.go
   ```

The server will start on port `8080`.

## API Usage

### Verify Email

**Endpoint**: `GET /verify`

**Parameters**:
- `email` (required): The email address to verify.

**Example Request**:
```bash
curl "http://localhost:8080/verify?email=test@gmail.com"
```

**Example Response**:

```json
{
  "email": "test@gmail.com",
  "domain": "gmail.com",
  "is_burner": false,
  "has_dmarc": true,
  "dmarc_record": "v=DMARC1; p=none; rua=mailto:mailauth-reports@google.com",
  "dmarc_policy": "none",
  "dmarc_vulnerable": true,
  "dmarc_vulnerability_reason": "DMARC policy p=none (monitoring only; does not block spoofing)"
}
```

### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `email` | string | The input email address. |
| `domain` | string | The domain part of the email. |
| `is_burner` | boolean | `true` if the domain is a known disposable email provider. |
| `has_dmarc` | boolean | `true` if a DMARC TXT record exists for the domain. |
| `dmarc_record` | string | The raw DMARC TXT record content. |
| `dmarc_policy` | string | The DMARC policy found (e.g., `none`, `quarantine`, `reject`). |
| `dmarc_vulnerable` | boolean | `true` if the DMARC policy is considered weak (missing or `p=none`). |
| `dmarc_vulnerability_reason` | string | Explanation of why the domain is considered vulnerable. |
| `error` | string | Error message if the verification process failed (e.g., DNS timeout). |

## Testing

To run the test suite:

```bash
go test ./...
```
