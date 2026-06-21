package postbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestToolsInvokeRequiresSessionID(t *testing.T) {
	c := NewToolsClient("id-token")
	if _, err := c.Invoke(context.Background(), InvokeToolParams{Name: "search"}); err == nil {
		t.Fatal("expected missing session id error")
	}
}

func TestToolsInvokeForwardsSessionAndApproval(t *testing.T) {
	var payload map[string]map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/invokeTool" {
			t.Fatalf("bad path: %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_, _ = w.Write([]byte(`{"result":{"status":200,"result":{"ok":true}}}`))
	}))
	defer srv.Close()

	c := NewToolsClient("id-token", WithCallableBaseURL(srv.URL))
	out, err := c.Invoke(context.Background(), InvokeToolParams{
		Name:       "search",
		SessionID:  "sess_test",
		Args:       map[string]any{"q": "x"},
		ApprovalID: "appr_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != 200 || out.WaitingApproval() {
		t.Fatalf("bad result: %+v", out)
	}
	data := payload["data"]
	if data["sessionId"] != "sess_test" || data["approvalId"] != "appr_1" {
		t.Fatalf("session/approval not forwarded: %+v", data)
	}
}

func TestToolsInvokeWaitingApproval(t *testing.T) {
	var out InvokeResult
	if err := json.Unmarshal([]byte(`{"status":"waiting_approval","approvalId":"appr_1","reason":"policy"}`), &out); err != nil {
		t.Fatal(err)
	}
	if !out.WaitingApproval() || out.ApprovalID != "appr_1" || out.Status != 0 {
		t.Fatalf("bad waiting approval decode: %+v", out)
	}
}

func TestToolsGetCredentialFailsBeforeNetwork(t *testing.T) {
	c := NewToolsClient("id-token")
	if token, err := c.GetCredential(context.Background(), "search"); err == nil || token != "" {
		t.Fatalf("expected local denial, got token=%q err=%v", token, err)
	}
}
