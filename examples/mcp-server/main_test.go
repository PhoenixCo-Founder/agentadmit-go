package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PhoenixCo-Founder/agentadmit-go"
)

func TestToolCallsDecideConsentBeforeScope(t *testing.T) {
	var verify, answer string
	checks := 0
	hosted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/consent/check") {
			checks++
			io.WriteString(w, `{"granted":true,"source":"setting"}`)
			return
		}
		verify = string(body)
		io.WriteString(w, answer)
	}))
	defer hosted.Close()
	client, err := agentadmit.New(agentadmit.Config{APIKey: "aa_test_x", VerifyURL: hosted.URL + "/verify", APIURL: hosted.URL})
	if err != nil {
		t.Fatal(err)
	}
	server := &MCPServer{client: client}
	call := func(tool, user, scopes, consent string) string {
		answer = `{"active":true,"connection_id":"c1","scopes":[` + scopes + `]` + user + consent + `}`
		params, _ := json.Marshal(map[string]any{"name": tool, "arguments": map[string]string{"agentadmit_token": "ag_at_x"}})
		out := server.handleToolCall(context.Background(), JSONRPCRequest{ID: 1, Params: params})
		if out.Error != nil {
			return out.Error.Message
		}
		return "ran"
	}
	const (
		user    = `,"user_id":"u1"`
		read    = `"read:workouts"`
		granted = `,"consent":{"granted":true,"source":"setting"}`
		denied  = `,"consent":{"granted":false,"source":"setting"}`
	)
	for _, tc := range []struct{ name, tool, user, scopes, consent, want string }{
		{"permitted", "get_workouts", user, read, granted, "ran"},
		{"consent off, scope held", "get_workouts", user, read, denied, "consent_not_granted"},
		{"consent off, scope missing", "get_workouts", user, "", denied, "consent_not_granted"},
		{"scope of another tool", "log_workout", user, read, granted, "lacks required permissions"},
		{"unknown tool", "wipe", user, read, granted, "unknown tool"},
		{"no verdict: the ledger decides", "get_workouts", user, read, "", "ran"},
	} {
		if got := call(tc.tool, tc.user, tc.scopes, tc.consent); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	if !strings.Contains(verify, `"consent_first":true`) || !strings.Contains(verify, `"scope_used":"read:workouts"`) {
		t.Errorf("verify body: %s", verify)
	}
	checks = 0
	if got := call("get_workouts", "", read, ""); got == "ran" || checks != 0 {
		t.Errorf("no owner: %q after %d checks", got, checks)
	}
}
