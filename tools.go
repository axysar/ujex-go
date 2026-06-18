package postbox

// Tools subsystem — per-agent MCP/HTTP tool registry with KMS-wrapped
// credentials and server-side dispatch. See docs/subsystems/tools.md.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// ToolsClient is the blocking Go client for the Ujex Tools subsystem.
type ToolsClient struct {
	idToken    string
	baseURL    string
	httpClient *http.Client
}

// NewToolsClient constructs a ToolsClient. idToken must be a Firebase Auth
// ID token (obtain via session exchange).
func NewToolsClient(idToken string, opts ...ClientOption) *ToolsClient {
	c := &ToolsClient{
		idToken:    idToken,
		baseURL:    DefaultBaseURL,
		httpClient: &http.Client{Timeout: DefaultTimeout},
	}
	for _, o := range opts {
		o.apply(&callableOpts{baseURL: &c.baseURL, httpClient: &c.httpClient})
	}
	return c
}

// ToolKind is "mcp" or "http".
type ToolKind string

const (
	ToolMCP  ToolKind = "mcp"
	ToolHTTP ToolKind = "http"
)

// RegisterToolParams configures a new tool registration.
type RegisterToolParams struct {
	AgentID   string   `json:"agentId"`
	Name      string   `json:"name"`
	Kind      ToolKind `json:"kind"`
	URL       string   `json:"url"`
	AuthToken string   `json:"authToken,omitempty"`
	Manifest  any      `json:"manifest,omitempty"`
}

// Register is human-only: creates or updates a tool doc. The authToken is
// KMS-encrypted server-side before hitting Firestore.
func (c *ToolsClient) Register(ctx context.Context, p RegisterToolParams) error {
	if p.Kind != ToolMCP && p.Kind != ToolHTTP {
		return fmt.Errorf("kind must be %q or %q", ToolMCP, ToolHTTP)
	}
	_, err := callableCall(ctx, c.httpClient, c.baseURL, "registerTool", c.idToken, p)
	return err
}

// ToolSummary is one entry returned by List. Credentials are never included.
type ToolSummary struct {
	Name     string   `json:"name"`
	Kind     ToolKind `json:"kind"`
	URL      string   `json:"url"`
	Manifest any      `json:"manifest"`
}

// List is agent-only: returns enabled tools.
func (c *ToolsClient) List(ctx context.Context) ([]ToolSummary, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "listTools", c.idToken, struct{}{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Tools []ToolSummary `json:"tools"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode listTools: %w", err)
	}
	return out.Tools, nil
}

// InvokeToolParams configures a single tool invocation.
type InvokeToolParams struct {
	Name       string `json:"name"`
	SessionID  string `json:"sessionId"`
	Args       any    `json:"args,omitempty"`
	TimeoutMS  int    `json:"timeoutMs,omitempty"`
	ApprovalID string `json:"approvalId,omitempty"`
}

// InvokeResult is either a tool HTTP response or a waiting approval.
type InvokeResult struct {
	Status     int             `json:"status,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	ApprovalID string          `json:"approvalId,omitempty"`
	Reason     string          `json:"reason,omitempty"`
}

func (r InvokeResult) WaitingApproval() bool { return r.ApprovalID != "" }

func (r *InvokeResult) UnmarshalJSON(b []byte) error {
	var raw struct {
		Status     json.RawMessage `json:"status"`
		Result     json.RawMessage `json:"result"`
		ApprovalID string          `json:"approvalId"`
		Reason     string          `json:"reason"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if len(raw.Status) > 0 {
		var statusInt int
		if err := json.Unmarshal(raw.Status, &statusInt); err == nil {
			r.Status = statusInt
		} else {
			var statusString string
			if err := json.Unmarshal(raw.Status, &statusString); err != nil {
				return err
			}
			if statusString != "waiting_approval" {
				return fmt.Errorf("unknown invokeTool status %q", statusString)
			}
		}
	}
	r.Result = raw.Result
	r.ApprovalID = raw.ApprovalID
	r.Reason = raw.Reason
	return nil
}

// Invoke is agent-only: dispatches the tool server-side with creds
// auto-injected and the call audited. Preferred over GetCredential.
func (c *ToolsClient) Invoke(ctx context.Context, p InvokeToolParams) (*InvokeResult, error) {
	if p.SessionID == "" {
		return nil, fmt.Errorf("sessionId is required")
	}
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "invokeTool", c.idToken, p)
	if err != nil {
		return nil, err
	}
	var out InvokeResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode invokeTool: %w", err)
	}
	return &out, nil
}

// GetCredential is the escape hatch — decrypts the tool's auth token into
// agent memory. Every call is audited; prefer Invoke so the plaintext never
// leaves the control plane.
func (c *ToolsClient) GetCredential(ctx context.Context, name string) (string, error) {
	raw, err := callableCall(ctx, c.httpClient, c.baseURL, "getToolCredential", c.idToken, map[string]string{"name": name})
	if err != nil {
		return "", err
	}
	var out struct {
		Token *string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode getToolCredential: %w", err)
	}
	if out.Token == nil {
		return "", nil
	}
	return *out.Token, nil
}
