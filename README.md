# ujex-postbox-go

> Go SDK for **Ujex Postbox** — email for AI agents.

```bash
go get github.com/axysar/ujex-go
```

## 30-second demo

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/axysar/ujex-go"
)

func main() {
	client := postbox.NewClient(postbox.Options{
		DeviceKey: os.Getenv("UJEX_DEVICE_KEY"),
		AgentID:   os.Getenv("UJEX_AGENT_ID"),
	})

	resp, err := client.Send(context.Background(), postbox.SendParams{
		To:           []string{"alice@vendor.com"},
		Subject:      "Re: invoice",
		Body:         "On it — sending by Friday.",
		SessionID:    "sess_run_20260618_001",
		RequireHuman: true,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.ID, resp.Status)

	// Plus-address a per-task inbox for free
	addr, _ := postbox.PlusAddress("agent-hello@in.ujex.dev", "proj-42-abc")
	fmt.Println(addr) // agent-hello+proj-42-abc@in.ujex.dev
}
```

## API

| Method | Purpose |
|---|---|
| `client.Send(ctx, SendParams)` | Send an email. `RequireHuman: true` returns `waiting_approval`; dispatch happens after app/dashboard approval. |
| `client.ListMessages(ctx, ListMessagesParams)` | List inbound / outbound messages. |
| `client.ReadMessage(ctx, agentID, messageID)` | Full message body + auth verdicts + pi_score. |
| `client.ListInboxes(ctx, agentID)` | Provisioned mailboxes. |
| `postbox.NewToolsClient(idToken)` | Tool registry/invoke client for Firebase-authenticated sessions. |
| `tools.Invoke(ctx, InvokeToolParams)` | Server-side tool dispatch with required `SessionID`, approval binding, and credential injection. |
| `tools.GetCredential(ctx, name)` | Compatibility stub; returns an error because raw credentials stay server-side. |
| `postbox.PlusAddress(baseInbox, taskID)` | Build `base+task@domain`. |
| `postbox.ParsePlusAddress(addr)` | Split into `(base, taskID, domain, ok)`. |
| `postbox.VerifySignature(rawBody, signature, secret)` | Timing-safe HMAC-SHA256 check on inbound webhooks. |

Generate one stable `SessionID` per agent run and pass it to every outbound
send. Ujex uses it for prompt-injection poisoning, exfiltration checks, and
budget preflight.

## Error classification

```go
if err != nil {
	switch {
	case postbox.IsQuotaExceeded(err):
		log.Println("out of budget for the month")
	case postbox.IsRateLimited(err):
		log.Println("slow down — backoff")
	case postbox.IsAuth(err):
		log.Println("device key invalid")
	default:
		log.Println(err)
	}
}
```

## Retries

Automatic retries on `429` and `5xx` with exponential backoff. Respects
`Retry-After`. Tune via `Options{MaxRetries: 5}`. Cancellable via the
context you pass.

## Webhook verification

```go
ok := postbox.VerifySignature(rawBody, r.Header.Get("x-ujex-signature"), os.Getenv("POSTBOX_INGEST_SECRET"))
if !ok {
	http.Error(w, "unauthorized", 401)
	return
}
```

## Core loop

Use Go for the Postbox and Tools edge of the golden path: send/receive agent
mail, request human approval with `RequireHuman: true`, inspect auth or
prompt-injection risk signals on inbound messages, and invoke registered tools
without exposing raw credentials. Memory and owner-scoped Audit remain available
through the dashboard, CLI, and TypeScript client.

## Free tier

Free: 100 sends/month plus approvals, audit, and Memory, no card. [ujex.dev](https://ujex.dev).

## License

Apache-2.0
