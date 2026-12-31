package agecho

import (
	"testing"

	agentadmit "github.com/PhoenixCo-Founder/agentadmit-go"
)

// The message the agent relays names a new connection, as in net/http.
func TestInsufficientScopeMessageNamesANewConnection(t *testing.T) {
	for want, required := range map[string][]string{
		"This action requires write:data scope. Adding it takes a new connection that the user authorizes.": {"write:data"},
		"Token lacks required scopes. Adding one takes a new connection that the user authorizes.":          nil,
	} {
		got := insufficientScopePayload(&agentadmit.AgentAdmitError{RequiredScopes: required})["message"]
		if got != want {
			t.Errorf("message = %q, want %q", got, want)
		}
	}
}
