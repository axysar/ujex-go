package postbox

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/session":
			var body map[string]map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			data := body["data"]
			if data["agentId"] != "agent-hello" || data["deviceKey"] != "apk_test_sandbox_0000" {
				t.Fatalf("bad session payload: %+v", body)
			}
			_, _ = w.Write([]byte(`{"result":{"token":"custom-token","expiresInSec":3600}}`))
		case "/identity":
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["token"] != "custom-token" || body["returnSecureToken"] != true {
				t.Fatalf("bad identity payload: %+v", body)
			}
			_, _ = w.Write([]byte(`{"idToken":"id-token","expiresIn":"3600"}`))
		default:
			h(w, r)
		}
	}))
	c := NewClient(Options{
		DeviceKey:          "apk_test_sandbox_0000",
		AgentID:            "agent-hello",
		BaseURL:            srv.URL,
		IdentityToolkitURL: srv.URL + "/identity",
	})
	return c, srv
}

func TestSend_HappyPath(t *testing.T) {
	var captured struct {
		headers http.Header
		body    map[string]interface{}
	}
	c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		captured.headers = r.Header.Clone()
		bs, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(bs, &captured.body)
		_, _ = w.Write([]byte(`{"result":{"id":"msg_42","status":"queued","quotaRemaining":97}}`))
	})
	defer srv.Close()

	resp, err := c.Send(context.Background(), SendParams{To: []string{"a@b.c"}, Subject: "hi", Body: "hello", SessionID: "sess_test"})
	if err != nil {
		t.Fatalf("Send err: %v", err)
	}
	if resp.ID != "msg_42" || resp.Status != "queued" {
		t.Fatalf("bad resp: %+v", resp)
	}
	if resp.QuotaRemaining == nil || *resp.QuotaRemaining != 97 {
		t.Fatalf("quotaRemaining not decoded: %+v", resp.QuotaRemaining)
	}
	if captured.headers.Get("authorization") != "Bearer id-token" {
		t.Errorf("bearer auth header missing")
	}
	if captured.headers.Get("idempotency-key") == "" {
		t.Errorf("expected auto-generated idempotency-key")
	}
	dataMap, ok := captured.body["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("body missing data: %+v", captured.body)
	}
	if dataMap["subject"] != "hi" {
		t.Errorf("subject not forwarded")
	}
	if dataMap["sessionId"] != "sess_test" {
		t.Errorf("sessionId not forwarded")
	}
}

func TestSend_RequireHuman(t *testing.T) {
	var payload map[string]interface{}
	c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_, _ = w.Write([]byte(`{"result":{"id":"x","status":"queued"}}`))
	})
	defer srv.Close()

	if _, err := c.Send(context.Background(), SendParams{To: []string{"a@b.c"}, Subject: "s", Body: "b", SessionID: "sess_test", RequireHuman: true}); err != nil {
		t.Fatal(err)
	}
	data := payload["data"].(map[string]interface{})
	if data["requireHuman"] != true {
		t.Fatalf("requireHuman not forwarded: %+v", data)
	}
}

func TestSend_RespectsCallerIdempotency(t *testing.T) {
	var seen string
	c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("idempotency-key")
		_, _ = w.Write([]byte(`{"result":{"id":"x","status":"queued"}}`))
	})
	defer srv.Close()
	if _, err := c.Send(context.Background(), SendParams{To: []string{"a@b.c"}, Subject: "s", Body: "b", SessionID: "sess_test", IdempotencyKey: "caller-42"}); err != nil {
		t.Fatal(err)
	}
	if seen != "caller-42" {
		t.Fatalf("custom idempotency-key not used: %q", seen)
	}
}

func TestClassifyErrors(t *testing.T) {
	cases := []struct {
		status int
		kind   string
	}{
		{401, "auth"},
		{402, "quota"},
		{403, "auth"},
		{404, "not_found"},
		{429, "rate_limited"},
		{400, "other"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.kind, func(t *testing.T) {
			// Use a short no-retry client so 429 doesn't loop forever.
			c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("boom"))
			})
			defer srv.Close()
			c.maxRetries = 0
			_, err := c.Send(context.Background(), SendParams{To: []string{"a@b.c"}, Subject: "s", Body: "b", SessionID: "sess_test"})
			if err == nil {
				t.Fatalf("expected error")
			}
			var perr *Error
			if !asErr(err, &perr) {
				t.Fatalf("want *Error, got %T", err)
			}
			if perr.Kind != tc.kind {
				t.Errorf("kind: want %s got %s", tc.kind, perr.Kind)
			}
		})
	}
}

func TestRetries_On429(t *testing.T) {
	var attempts int32
	c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n < 3 {
			w.Header().Set("retry-after", "0")
			w.WriteHeader(429)
			return
		}
		_, _ = w.Write([]byte(`{"result":{"id":"x","status":"queued"}}`))
	})
	defer srv.Close()
	c.maxRetries = 5

	resp, err := c.Send(context.Background(), SendParams{To: []string{"a@b.c"}, Subject: "s", Body: "b", SessionID: "sess_test"})
	if err != nil {
		t.Fatalf("expected success after retries: %v", err)
	}
	if resp.ID != "x" {
		t.Fatalf("bad resp")
	}
	if attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}
}

func TestListMessages(t *testing.T) {
	c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"messages":[
			{"id":"m1","direction":"inbound","subject":"hi","piScore":0.1,"dkimPass":true,"spfPass":true,"dmarcPass":true},
			{"id":"m2","direction":"inbound","subject":"yo","piScore":0.4}
		]}}`))
	})
	defer srv.Close()

	msgs, err := c.ListMessages(context.Background(), ListMessagesParams{AgentID: "agent-hello"})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("want 2 messages, got %d", len(msgs))
	}
	av := msgs[0].AuthVerdict()
	if !av.DKIM || !av.SPF || !av.DMARC {
		t.Errorf("auth verdict not decoded: %+v", av)
	}
}

func TestReadMessage(t *testing.T) {
	c, srv := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"message":{"id":"m1","direction":"inbound","subject":"hi","bodyText":"yo"}}}`))
	})
	defer srv.Close()
	m, err := c.ReadMessage(context.Background(), "agent-hello", "m1")
	if err != nil {
		t.Fatal(err)
	}
	if m.BodyText != "yo" {
		t.Fatalf("body not decoded: %+v", m)
	}
}

func TestInboxFullAddress(t *testing.T) {
	i := Inbox{LocalPart: "agent-hello"}
	if i.FullAddress() != "agent-hello@in.ujex.dev" {
		t.Fatalf("bad full address: %s", i.FullAddress())
	}
	j := Inbox{LocalPart: "custom", Domain: "example.com"}
	if j.FullAddress() != "custom@example.com" {
		t.Fatalf("bad full address: %s", j.FullAddress())
	}
}

func TestPlusAddress(t *testing.T) {
	got, err := PlusAddress("agent-hello@in.ujex.dev", "proj-42-abc")
	if err != nil {
		t.Fatal(err)
	}
	if got != "agent-hello+proj-42-abc@in.ujex.dev" {
		t.Fatalf("got %s", got)
	}
	// Default domain path
	got, err = PlusAddress("agent-hello", "task1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "agent-hello+task1@in.ujex.dev" {
		t.Fatalf("got %s", got)
	}
	// Strip existing +tag
	got, err = PlusAddress("agent-hello+old@in.ujex.dev", "new")
	if err != nil {
		t.Fatal(err)
	}
	if got != "agent-hello+new@in.ujex.dev" {
		t.Fatalf("got %s", got)
	}
	// Rejects illegal
	if _, err = PlusAddress("x", "bad+id"); err == nil {
		t.Errorf("expected reject")
	}
}

func TestParsePlusAddress(t *testing.T) {
	b, tid, d, ok := ParsePlusAddress("agent-hello+proj-42@in.ujex.dev")
	if !ok || b != "agent-hello" || tid != "proj-42" || d != "in.ujex.dev" {
		t.Errorf("got (%q, %q, %q, %v)", b, tid, d, ok)
	}
	b, tid, d, ok = ParsePlusAddress("alice@example.com")
	if !ok || b != "alice" || tid != "" || d != "example.com" {
		t.Errorf("got (%q, %q, %q, %v)", b, tid, d, ok)
	}
	if _, _, _, ok := ParsePlusAddress("not-an-email"); ok {
		t.Errorf("expected malformed")
	}
}

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"hello":"world"}`)
	secret := "test_secret_sandbox"
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	good := hex.EncodeToString(mac.Sum(nil))
	if !VerifySignature(body, good, secret) {
		t.Fatal("valid signature rejected")
	}
	if !VerifySignature(body, "sha256="+good, secret) {
		t.Fatal("sha256= prefix accepted")
	}
	if VerifySignature(body, strings.Repeat("0", len(good)), secret) {
		t.Fatal("wrong signature accepted")
	}
	if VerifySignature(append(body, ' '), good, secret) {
		t.Fatal("tampered body accepted")
	}
	if VerifySignature(body, "short", secret) {
		t.Fatal("length mismatch accepted")
	}
}

func TestRetryDelay(t *testing.T) {
	if d := retryDelay(1, "2"); d != 2*time.Second {
		t.Errorf("retry-after honored: %v", d)
	}
	if d := retryDelay(1, ""); d <= 0 {
		t.Errorf("default backoff non-positive: %v", d)
	}
	if d := retryDelay(10, ""); d > 16*time.Second {
		t.Errorf("capped at 16s, got %v", d)
	}
}

func TestNewIdempotencyKeyShape(t *testing.T) {
	k := newIdempotencyKey()
	if len(k) != 36 {
		t.Fatalf("uuid shape, got %d chars: %s", len(k), k)
	}
	if strings.Count(k, "-") != 4 {
		t.Fatalf("uuid dashes: %s", k)
	}
}

func TestSDKUserAgentVersion(t *testing.T) {
	if sdkUserAgent != "ujex-postbox-go/0.2.2" {
		t.Fatalf("sdkUserAgent = %q", sdkUserAgent)
	}
}

// asErr is a trivial errors.As helper with generics sugar.
func asErr[T error](err error, target *T) bool {
	for err != nil {
		if t, ok := err.(T); ok {
			*target = t
			return true
		}
		type unwrap interface{ Unwrap() error }
		if u, ok := err.(unwrap); ok {
			err = u.Unwrap()
			continue
		}
		return false
	}
	return false
}
