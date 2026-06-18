package postbox

// Gateway subsystem — DuckDNS DDNS + Let's Encrypt ACME for local servers.
// Two hostname modes:
//   - duckdns: one-shot Issue() — Ujex drives DuckDNS with your token.
//   - custom:  two-step AcmeStart() → publish TXT → AcmeFinish().

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// GatewayClient is the blocking Go client for the Ujex Gateway subsystem.
type GatewayClient struct {
	idToken    string
	baseURL    string
	httpClient *http.Client
}

// NewGatewayClient constructs a GatewayClient.
func NewGatewayClient(idToken string, opts ...ClientOption) *GatewayClient {
	c := &GatewayClient{
		idToken:    idToken,
		baseURL:    DefaultBaseURL,
		httpClient: &http.Client{Timeout: DefaultTimeout},
	}
	for _, o := range opts {
		o.apply(&callableOpts{baseURL: &c.baseURL, httpClient: &c.httpClient})
	}
	return c
}

// SetDuckDNSToken is human-only: KMS-encrypts and stores your DuckDNS token
// so Issue() can drive the DuckDNS update + TXT challenge APIs.
func (c *GatewayClient) SetDuckDNSToken(ctx context.Context, token string) error {
	_, err := callableCall(ctx, c.httpClient, c.baseURL, "setDuckDnsToken", c.idToken, map[string]string{"token": token})
	return err
}

// HostnameMode is "duckdns" or "custom".
type HostnameMode string

const (
	HostnameDuckDNS HostnameMode = "duckdns"
	HostnameCustom  HostnameMode = "custom"
)

// ClaimHostnameParams creates the Gateway-side hostname record.
type ClaimHostnameParams struct {
	FQDN string       `json:"fqdn"`
	Mode HostnameMode `json:"mode,omitempty"`
}

// ClaimHostname must precede Issue or AcmeStart. Mode is inferred from the
// FQDN suffix when omitted.
func (c *GatewayClient) ClaimHostname(ctx context.Context, p ClaimHostnameParams) (HostnameMode, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "claimHostname", c.idToken, p)
	if err != nil {
		return "", err
	}
	var out struct {
		OK   bool         `json:"ok"`
		Mode HostnameMode `json:"mode"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode claimHostname: %w", err)
	}
	return out.Mode, nil
}

// UpdateIPResult describes whether the update changed the recorded IP and
// whether DuckDNS propagation succeeded (nil for non-DuckDNS hostnames).
type UpdateIPResult struct {
	Changed    bool  `json:"changed"`
	Propagated *bool `json:"propagated"`
}

// UpdateIP records the current IP for an FQDN. For .duckdns.org hostnames,
// the DuckDNS update API is called and the result is in Propagated.
func (c *GatewayClient) UpdateIP(ctx context.Context, fqdn, ip string) (*UpdateIPResult, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "updateIp", c.idToken, map[string]string{"fqdn": fqdn, "ip": ip})
	if err != nil {
		return nil, err
	}
	var out UpdateIPResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode updateIp: %w", err)
	}
	return &out, nil
}

// IssueResult is returned by Issue and AcmeFinish once a cert lands.
type IssueResult struct {
	Issued   bool   `json:"issued"`
	ID       string `json:"id"`
	NotAfter string `json:"notAfter"`
}

// Issue runs the full ACME flow for a *.duckdns.org hostname. Requires
// SetDuckDNSToken and ClaimHostname first.
func (c *GatewayClient) Issue(ctx context.Context, fqdn string, staging bool) (*IssueResult, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "issue", c.idToken, map[string]any{"fqdn": fqdn, "staging": staging})
	if err != nil {
		return nil, err
	}
	var out IssueResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode issue: %w", err)
	}
	return &out, nil
}

// AcmeStartResult is the challenge detail returned for custom domains. Publish
// the TXT record at RecordName with value RecordValue, then call AcmeFinish
// with OrderID.
type AcmeStartResult struct {
	Challenge   string `json:"challenge"`
	RecordName  string `json:"recordName"`
	RecordValue string `json:"recordValue"`
	OrderID     string `json:"orderId"`
}

// AcmeStart begins a custom-domain ACME flow. The caller must publish the
// returned TXT record on their own DNS before calling AcmeFinish.
func (c *GatewayClient) AcmeStart(ctx context.Context, fqdn string, staging bool) (*AcmeStartResult, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "acmeStart", c.idToken, map[string]any{"fqdn": fqdn, "staging": staging})
	if err != nil {
		return nil, err
	}
	var out AcmeStartResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode acmeStart: %w", err)
	}
	return &out, nil
}

// AcmeFinish completes the custom-domain ACME flow after the TXT record has
// propagated. Returns the certificate id + expiry.
func (c *GatewayClient) AcmeFinish(ctx context.Context, orderID string) (*IssueResult, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "acmeFinish", c.idToken, map[string]string{"orderId": orderID})
	if err != nil {
		return nil, err
	}
	var out IssueResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode acmeFinish: %w", err)
	}
	return &out, nil
}

// Certificate bundles the issued PEMs + expiry returned by GetCert.
type Certificate struct {
	CertPEM  string `json:"certPem"`
	KeyPEM   string `json:"keyPem"`
	NotAfter string `json:"notAfter"`
}

// GetCert retrieves the latest cert for an FQDN, or a specific id when set.
func (c *GatewayClient) GetCert(ctx context.Context, fqdn, id string) (*Certificate, error) {
	body := map[string]string{"fqdn": fqdn}
	if id != "" {
		body["id"] = id
	}
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "getCert", c.idToken, body)
	if err != nil {
		return nil, err
	}
	var out Certificate
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode getCert: %w", err)
	}
	return &out, nil
}
