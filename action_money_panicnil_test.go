//go:debug panicnil=1

package agentadmit

import (
	"net/http"
	"testing"
)

// Under GODEBUG=panicnil=1 a panic(nil) recovers as nil; it must still fail
// the call before verify, never read as "no money".
func TestActionMoney_PanicNilUnderCompatibilityModeFails(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	tel := RequestTelemetryWithOptions(payRequest(`{}`), ScopeOptions{ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) {
		panic(nil)
	}})
	_, err := client.ValidateWithTelemetry("ag_at_tok", nil, tel)
	if moneyErr, ok := err.(*ActionMoneyOptionError); !ok || moneyErr.Reason != ActionMoneyReasonPanic {
		t.Fatalf("err = %v, want ActionMoneyOptionError panic", err)
	}
	if len(captured) != 0 {
		t.Fatalf("verify was called %d times", len(captured))
	}
}
