// Package postbox is the Go SDK for Ujex Postbox — email for AI agents.
//
// Quickstart:
//
//	client := postbox.NewClient(postbox.Options{
//	    DeviceKey: os.Getenv("UJEX_DEVICE_KEY"),
//	    AgentID:   os.Getenv("UJEX_AGENT_ID"),
//	})
//	resp, err := client.Send(ctx, postbox.SendParams{
//	    To:      []string{"alice@vendor.com"},
//	    Subject: "Re: quote",
//	    Body:    "on it.",
//	    SessionID: "sess_run_20260618_001",
//	})
package postbox

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBaseURL is the production Cloud Functions root.
	DefaultBaseURL = "https://us-central1-axy-ujex.cloudfunctions.net"

	// DefaultTimeout is the per-request timeout.
	DefaultTimeout = 30 * time.Second

	// DefaultMaxRetries is the number of automatic retries on 429 / 5xx.
	DefaultMaxRetries = 3

	// DefaultDomain is the inbound mail domain used by plus-address helpers.
	DefaultDomain = "in.ujex.dev"

	// DefaultFirebaseAPIKey exchanges session custom tokens for Firebase ID tokens.
	DefaultFirebaseAPIKey = "AIzaSyCWJzLBaXapTm9TAqQMmtNWT4GxcPO5H9M"

	defaultIdentityToolkitURL = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken"

	sdkUserAgent = "ujex-postbox-go/0.2.0"
)

// Options configures a Client. DeviceKey is required; AgentID can be supplied
// here or per call where the method accepts it.
type Options struct {
	DeviceKey          string
	AgentID            string
	BaseURL            string
	FirebaseAPIKey     string
	IdentityToolkitURL string
	Timeout            time.Duration
	MaxRetries         int
	HTTPClient         *http.Client
}

// Client is the blocking Postbox client. Safe for concurrent use.
type Client struct {
	deviceKey          string
	agentID            string
	baseURL            string
	firebaseAPIKey     string
	identityToolkitURL string
	maxRetries         int
	http               *http.Client
	authMu             sync.Mutex
	authAgentID        string
	authIDToken        string
	authExpiresAt      time.Time
}

// NewClient returns a configured client.
func NewClient(opts Options) *Client {
	if opts.DeviceKey == "" {
		panic("postbox: Options.DeviceKey is required")
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	opts.BaseURL = strings.TrimRight(opts.BaseURL, "/")
	if opts.FirebaseAPIKey == "" {
		opts.FirebaseAPIKey = DefaultFirebaseAPIKey
	}
	if opts.IdentityToolkitURL == "" {
		opts.IdentityToolkitURL = defaultIdentityToolkitURL
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxRetries == 0 {
		opts.MaxRetries = DefaultMaxRetries
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: opts.Timeout}
	}
	return &Client{
		deviceKey:          opts.DeviceKey,
		agentID:            opts.AgentID,
		baseURL:            opts.BaseURL,
		firebaseAPIKey:     opts.FirebaseAPIKey,
		identityToolkitURL: strings.TrimRight(opts.IdentityToolkitURL, "?"),
		maxRetries:         opts.MaxRetries,
		http:               opts.HTTPClient,
	}
}

// ------------------------------------------------------------
// Types
// ------------------------------------------------------------

// SendParams is the request shape for Client.Send.
type SendParams struct {
	AgentID        string
	To             []string
	Subject        string
	Body           string
	SessionID      string
	ThreadKey      string
	RequireHuman   bool
	IdempotencyKey string
}

// SendResult is what Postbox returns when a message is accepted.
type SendResult struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	QuotaRemaining *int   `json:"quotaRemaining,omitempty"`
}

// AuthVerdict captures DKIM / SPF / DMARC booleans on an inbound.
type AuthVerdict struct {
	DKIM  bool `json:"dkim"`
	SPF   bool `json:"spf"`
	DMARC bool `json:"dmarc"`
}

// Message is a stored Postbox message (inbound or outbound).
type Message struct {
	ID         string      `json:"id"`
	Direction  string      `json:"direction"`
	From       string      `json:"from"`
	To         []string    `json:"to"`
	Subject    string      `json:"subject"`
	ThreadKey  string      `json:"threadKey,omitempty"`
	BodyText   string      `json:"bodyText,omitempty"`
	BodyHTML   string      `json:"bodyHtml,omitempty"`
	PIScore    float64     `json:"piScore"`
	PIReasons  []string    `json:"piReasons,omitempty"`
	DKIMPass   bool        `json:"dkimPass"`
	SPFPass    bool        `json:"spfPass"`
	DMARCPass  bool        `json:"dmarcPass"`
	ReceivedAt time.Time   `json:"receivedAt,omitempty"`
	Raw        interface{} `json:"-"`
}

// AuthVerdict returns DKIM/SPF/DMARC as a single struct.
func (m Message) AuthVerdict() AuthVerdict {
	return AuthVerdict{DKIM: m.DKIMPass, SPF: m.SPFPass, DMARC: m.DMARCPass}
}

// Inbox is a provisioned per-agent mailbox.
type Inbox struct {
	LocalPart string    `json:"localPart"`
	Domain    string    `json:"domain"`
	AgentID   string    `json:"agentId"`
	CreatedAt time.Time `json:"createdAt,omitempty"`
}

// FullAddress returns "localPart@domain".
func (i Inbox) FullAddress() string {
	d := i.Domain
	if d == "" {
		d = DefaultDomain
	}
	return i.LocalPart + "@" + d
}

// ListMessagesParams is the query shape for Client.ListMessages.
type ListMessagesParams struct {
	AgentID   string
	Direction string
	Limit     int
	Since     *time.Time
}

// ------------------------------------------------------------
// Errors
// ------------------------------------------------------------

// Error is returned for any non-2xx HTTP response from Postbox.
type Error struct {
	Status  int
	Message string
	Kind    string // auth | quota | not_found | rate_limited | other
	Body    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("postbox %d (%s): %s", e.Status, e.Kind, e.Message)
}

// IsAuth reports auth failures (401 / 403).
func IsAuth(err error) bool { var e *Error; return errors.As(err, &e) && e.Kind == "auth" }

// IsQuotaExceeded reports HTTP 402.
func IsQuotaExceeded(err error) bool { var e *Error; return errors.As(err, &e) && e.Kind == "quota" }

// IsNotFound reports HTTP 404.
func IsNotFound(err error) bool { var e *Error; return errors.As(err, &e) && e.Kind == "not_found" }

// IsRateLimited reports HTTP 429.
func IsRateLimited(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == "rate_limited"
}

// ------------------------------------------------------------
// Public methods
// ------------------------------------------------------------

// Send enqueues an outbound message.
//
// When RequireHuman is true, the send returns waiting_approval; dispatch
// happens after app/dashboard approval.
func (c *Client) Send(ctx context.Context, p SendParams) (*SendResult, error) {
	if len(p.To) == 0 || p.Subject == "" || p.SessionID == "" {
		return nil, fmt.Errorf("postbox: To, Subject, and SessionID are required")
	}
	agentID, err := c.resolveAgentID(p.AgentID)
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"to":        p.To,
		"subject":   p.Subject,
		"body":      p.Body,
		"sessionId": p.SessionID,
	}
	if p.ThreadKey != "" {
		body["threadKey"] = p.ThreadKey
	}
	if p.RequireHuman {
		body["requireHuman"] = true
	}
	idem := p.IdempotencyKey
	if idem == "" {
		idem = newIdempotencyKey()
	}

	raw, err := c.post(ctx, "/postboxSend", body, idem, agentID)
	if err != nil {
		return nil, err
	}
	var r SendResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("postbox: decode Send response: %w", err)
	}
	return &r, nil
}

// ListMessages returns recent inbound / outbound messages for an agent.
func (c *Client) ListMessages(ctx context.Context, p ListMessagesParams) ([]Message, error) {
	if p.AgentID == "" {
		return nil, fmt.Errorf("postbox: AgentID is required")
	}
	body := map[string]interface{}{
		"agentId": p.AgentID,
	}
	if p.Direction != "" {
		body["direction"] = p.Direction
	}
	if p.Limit > 0 {
		body["limit"] = p.Limit
	}
	if p.Since != nil {
		body["since"] = p.Since.UTC().Format(time.RFC3339)
	}

	raw, err := c.post(ctx, "/postboxListMessages", body, "", p.AgentID)
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Messages []Message `json:"messages"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("postbox: decode ListMessages response: %w", err)
	}
	return wrap.Messages, nil
}

// ReadMessage fetches a full message by ID, body and auth verdicts included.
func (c *Client) ReadMessage(ctx context.Context, agentID, messageID string) (*Message, error) {
	if agentID == "" || messageID == "" {
		return nil, fmt.Errorf("postbox: agentID and messageID are required")
	}
	raw, err := c.post(ctx, "/postboxReadMessage", map[string]interface{}{
		"messageId": messageID,
	}, "", agentID)
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Message *Message `json:"message"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		// Older server shape may return the message directly.
		var m Message
		if err2 := json.Unmarshal(raw, &m); err2 == nil && m.ID != "" {
			return &m, nil
		}
		return nil, fmt.Errorf("postbox: decode ReadMessage response: %w", err)
	}
	if wrap.Message == nil {
		return nil, fmt.Errorf("postbox: empty ReadMessage response")
	}
	return wrap.Message, nil
}

// ListInboxes returns the mailboxes provisioned for the caller (optionally
// filtered to a specific agent).
func (c *Client) ListInboxes(ctx context.Context, agentID string) ([]Inbox, error) {
	resolvedAgentID, err := c.resolveAgentID(agentID)
	if err != nil {
		return nil, err
	}
	raw, err := c.post(ctx, "/postboxListInboxes", map[string]interface{}{}, "", resolvedAgentID)
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Inboxes []Inbox `json:"inboxes"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("postbox: decode ListInboxes response: %w", err)
	}
	return wrap.Inboxes, nil
}

// ------------------------------------------------------------
// Internals
// ------------------------------------------------------------

type callEnvelope struct {
	Data interface{} `json:"data"`
}

type callResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string      `json:"message"`
		Status  string      `json:"status"`
		Details interface{} `json:"details"`
	} `json:"error"`
}

func (c *Client) resolveAgentID(explicit string) (string, error) {
	agentID := explicit
	if agentID == "" {
		agentID = c.agentID
	}
	if agentID == "" {
		return "", fmt.Errorf("postbox: AgentID is required (set Options.AgentID or pass it to the call)")
	}
	return agentID, nil
}

func (c *Client) idTokenFor(ctx context.Context, agentID string) (string, error) {
	c.authMu.Lock()
	if c.authAgentID == agentID && c.authIDToken != "" && c.authExpiresAt.After(time.Now().Add(60*time.Second)) {
		token := c.authIDToken
		c.authMu.Unlock()
		return token, nil
	}
	c.authMu.Unlock()

	raw, err := c.doJSON(ctx, c.baseURL+"/session", callEnvelope{Data: map[string]interface{}{
		"agentId":   agentID,
		"deviceKey": c.deviceKey,
	}})
	if err != nil {
		return "", err
	}
	var wrap callResponse
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return "", fmt.Errorf("postbox: decode session response: %w", err)
	}
	if wrap.Error != nil {
		return "", &Error{Status: 200, Message: wrap.Error.Message, Kind: "auth", Body: string(raw)}
	}
	var session struct {
		Token        string `json:"token"`
		ExpiresInSec int    `json:"expiresInSec"`
	}
	if len(wrap.Result) == 0 {
		return "", fmt.Errorf("postbox: empty session response")
	}
	if err := json.Unmarshal(wrap.Result, &session); err != nil {
		return "", fmt.Errorf("postbox: decode session token: %w", err)
	}
	if session.Token == "" {
		return "", fmt.Errorf("postbox: session returned no token")
	}

	authURL := c.identityToolkitURL + "?key=" + url.QueryEscape(c.firebaseAPIKey)
	raw, err = c.doJSON(ctx, authURL, map[string]interface{}{
		"token":             session.Token,
		"returnSecureToken": true,
	})
	if err != nil {
		return "", err
	}
	var auth struct {
		IDToken   string `json:"idToken"`
		ExpiresIn string `json:"expiresIn"`
	}
	if err := json.Unmarshal(raw, &auth); err != nil {
		return "", fmt.Errorf("postbox: decode Firebase token response: %w", err)
	}
	if auth.IDToken == "" {
		return "", fmt.Errorf("postbox: Firebase custom-token exchange returned no idToken")
	}
	ttl := session.ExpiresInSec
	if n, err := strconv.Atoi(auth.ExpiresIn); err == nil && n > 0 {
		ttl = n
	}
	if ttl <= 0 {
		ttl = 3600
	}

	c.authMu.Lock()
	c.authAgentID = agentID
	c.authIDToken = auth.IDToken
	c.authExpiresAt = time.Now().Add(time.Duration(ttl) * time.Second)
	c.authMu.Unlock()
	return auth.IDToken, nil
}

func (c *Client) doJSON(ctx context.Context, endpoint string, body interface{}) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("postbox: marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	req.Header.Set("user-agent", sdkUserAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, &Error{
			Status:  resp.StatusCode,
			Message: firstLine(respBody),
			Kind:    classifyStatus(resp.StatusCode),
			Body:    string(respBody),
		}
	}
	return respBody, nil
}

func (c *Client) post(ctx context.Context, path string, data interface{}, idempotencyKey, agentID string) (json.RawMessage, error) {
	url := c.baseURL + path
	payload, err := json.Marshal(callEnvelope{Data: data})
	if err != nil {
		return nil, fmt.Errorf("postbox: marshal: %w", err)
	}
	idToken, err := c.idTokenFor(ctx, agentID)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 1; attempt <= c.maxRetries+1; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("accept", "application/json")
		req.Header.Set("user-agent", sdkUserAgent)
		req.Header.Set("authorization", "Bearer "+idToken)
		if idempotencyKey != "" {
			req.Header.Set("idempotency-key", idempotencyKey)
		}

		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			if attempt > c.maxRetries {
				break
			}
			if sleepErr := sleepCtx(ctx, retryDelay(attempt, "")); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode < 400 {
			var wrap callResponse
			if err := json.Unmarshal(body, &wrap); err == nil {
				if wrap.Error != nil {
					return nil, &Error{
						Status: resp.StatusCode, Message: wrap.Error.Message,
						Kind: classifyStatus(resp.StatusCode), Body: string(body),
					}
				}
				if len(wrap.Result) == 0 {
					return body, nil
				}
				return wrap.Result, nil
			}
			return body, nil
		}

		if shouldRetry(resp.StatusCode) && attempt <= c.maxRetries {
			if sleepErr := sleepCtx(ctx, retryDelay(attempt, resp.Header.Get("retry-after"))); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}

		return nil, &Error{
			Status:  resp.StatusCode,
			Message: firstLine(body),
			Kind:    classifyStatus(resp.StatusCode),
			Body:    string(body),
		}
	}
	return nil, fmt.Errorf("postbox: transport error after %d retries: %w", c.maxRetries, lastErr)
}

func classifyStatus(status int) string {
	switch status {
	case 401, 403:
		return "auth"
	case 402:
		return "quota"
	case 404:
		return "not_found"
	case 429:
		return "rate_limited"
	}
	return "other"
}

func shouldRetry(status int) bool { return status == 429 || (status >= 500 && status < 600) }

func retryDelay(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if s, err := strconv.ParseFloat(retryAfter, 64); err == nil && s >= 0 {
			return time.Duration(s * float64(time.Second))
		}
	}
	base := time.Duration(500*(1<<(attempt-1))) * time.Millisecond
	if base > 16*time.Second {
		base = 16 * time.Second
	}
	return base
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// newIdempotencyKey returns a RFC 4122 v4 identifier.
func newIdempotencyKey() string {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0F) | 0x40
	b[8] = (b[8] & 0x3F) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

// ------------------------------------------------------------
// Plus-address helpers
// ------------------------------------------------------------

// PlusAddress builds "base+taskID@domain". If baseInbox has no domain, the
// default inbound domain is used.
func PlusAddress(baseInbox, taskID string) (string, error) {
	if baseInbox == "" || taskID == "" {
		return "", fmt.Errorf("postbox: baseInbox and taskID are required")
	}
	if strings.ContainsAny(taskID, "+@") {
		return "", fmt.Errorf("postbox: taskID cannot contain + or @")
	}
	local := baseInbox
	domain := DefaultDomain
	if i := strings.Index(baseInbox, "@"); i >= 0 {
		local = baseInbox[:i]
		domain = baseInbox[i+1:]
	}
	if j := strings.Index(local, "+"); j >= 0 {
		local = local[:j]
	}
	return local + "+" + taskID + "@" + domain, nil
}

// ParsePlusAddress returns (base, taskID, domain). taskID is empty when the
// address is not plus-tagged. ok=false on malformed input.
func ParsePlusAddress(address string) (base, taskID, domain string, ok bool) {
	at := strings.LastIndex(address, "@")
	if at <= 0 || at == len(address)-1 {
		return "", "", "", false
	}
	local := address[:at]
	domain = address[at+1:]
	if !strings.Contains(domain, ".") {
		return "", "", "", false
	}
	if p := strings.Index(local, "+"); p >= 0 {
		return local[:p], local[p+1:], domain, true
	}
	return local, "", domain, true
}

// ------------------------------------------------------------
// Webhook verification
// ------------------------------------------------------------

// VerifySignature returns true when `signature` is a valid hex-encoded
// HMAC-SHA256 of rawBody using secret. Timing-safe.
//
// Accepts the signature with or without a "sha256=" prefix.
func VerifySignature(rawBody []byte, signature, secret string) bool {
	sig := strings.TrimSpace(signature)
	if strings.HasPrefix(strings.ToLower(sig), "sha256=") {
		sig = sig[7:]
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	want := hex.EncodeToString(mac.Sum(nil))
	if len(sig) != len(want) {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(want))
}
