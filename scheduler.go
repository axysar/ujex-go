package postbox

// Scheduler subsystem — cron for agents. Thin wrappers over the Firebase
// callable Cloud Functions createJob and dlqReplay. The background dispatch
// tick runs server-side and is not callable from a client.
//
// These functions are Firebase callables. The SchedulerClient takes a
// Firebase Auth ID token; exchange for a custom token via the session()
// callable is the caller's responsibility for now.
//
// Usage:
//
//	sch := postbox.NewSchedulerClient("eyJ...")
//	err := sch.CreateJob(ctx, postbox.CreateJobParams{
//	    Name: "daily-digest", Cron: "0 9 * * *",
//	    WebhookURL: "https://mybox.duckdns.org/digest",
//	    Payload: map[string]any{"recipient": "me@example.com"},
//	})

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// SchedulerClient is the blocking Go client for the Ujex Scheduler subsystem.
type SchedulerClient struct {
	idToken    string
	baseURL    string
	httpClient *http.Client
}

// NewSchedulerClient constructs a SchedulerClient with sensible defaults.
// idToken must be a Firebase Auth ID token obtained via the session exchange.
func NewSchedulerClient(idToken string, opts ...ClientOption) *SchedulerClient {
	c := &SchedulerClient{
		idToken:    idToken,
		baseURL:    DefaultBaseURL,
		httpClient: &http.Client{Timeout: DefaultTimeout},
	}
	for _, o := range opts {
		o.apply(&callableOpts{baseURL: &c.baseURL, httpClient: &c.httpClient})
	}
	return c
}

// CreateJobParams registers a new cron job under the calling agent.
type CreateJobParams struct {
	Name        string `json:"name"`
	Cron        string `json:"cron"`
	WebhookURL  string `json:"webhookUrl"`
	Payload     any    `json:"payload,omitempty"`
	MaxAttempts int    `json:"maxAttempts,omitempty"`
}

// CreateJob registers a recurring job for the current agent. Fails with
// invalid-argument if the cron string is not parseable.
func (c *SchedulerClient) CreateJob(ctx context.Context, p CreateJobParams) error {
	if p.MaxAttempts == 0 {
		p.MaxAttempts = 5
	}
	_, err := callableCall(ctx, c.httpClient, c.baseURL, "createJob", c.idToken, p)
	return err
}

// DlqReplayParams re-queues a specific failed run for the owner's agent.
type DlqReplayParams struct {
	AgentID string `json:"agentId"`
	JobName string `json:"jobName"`
	RunID   string `json:"runId"`
}

// DlqReplay is owner-only: it resubmits a specific failed run to the
// next dispatch tick. Returns permission-denied if the caller doesn't
// own the agent.
func (c *SchedulerClient) DlqReplay(ctx context.Context, p DlqReplayParams) error {
	_, err := callableCall(ctx, c.httpClient, c.baseURL, "dlqReplay", c.idToken, p)
	return err
}

// --- Shared callable-call plumbing reused by SchedulerClient, ToolsClient,
// --- GatewayClient.

// ClientOption configures a callable-using client. Postbox-style options
// are orthogonal.
type ClientOption interface {
	apply(*callableOpts)
}

type callableOpts struct {
	baseURL    *string
	httpClient **http.Client
}

type callableOptFn func(*callableOpts)

func (f callableOptFn) apply(o *callableOpts) { f(o) }

// WithCallableBaseURL overrides the Cloud Functions root.
func WithCallableBaseURL(u string) ClientOption {
	return callableOptFn(func(o *callableOpts) { *o.baseURL = strings.TrimRight(u, "/") })
}

// WithCallableHTTPClient injects a pre-built http.Client (for pooling or tests).
func WithCallableHTTPClient(h *http.Client) ClientOption {
	return callableOptFn(func(o *callableOpts) { *o.httpClient = h })
}

// WithCallableTimeout sets the per-request timeout on an auto-created http.Client.
// Ignored if the caller supplied one via WithCallableHTTPClient.
func WithCallableTimeout(d time.Duration) ClientOption {
	return callableOptFn(func(o *callableOpts) {
		if *o.httpClient != nil {
			(*o.httpClient).Timeout = d
		}
	})
}

// callableCall POSTs {data: ...} to baseURL/fnName, sets the Bearer auth
// header, and returns the unwrapped {"result": ...} body.
func callableCall(ctx context.Context, h *http.Client, baseURL, fnName, idToken string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{"data": params})
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/"+fnName, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+idToken)
	req.Header.Set("user-agent", sdkUserAgent)
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("ujex %s: http %d: %s", fnName, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
			Status  string `json:"status"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return raw, nil // not a callable envelope — pass raw through
	}
	if env.Error != nil {
		return nil, fmt.Errorf("ujex %s: %s: %s", fnName, env.Error.Status, env.Error.Message)
	}
	return env.Result, nil
}
