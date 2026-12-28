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
	var verifies []map[string]any
	var answer, ledger string
	checks := 0
	hosted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/consent/check") {
			checks++
			if ledger == "" {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			io.WriteString(w, ledger)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		verifies = append(verifies, body)
		io.WriteString(w, answer)
	}))
	defer hosted.Close()
	client, err := agentadmit.New(agentadmit.Config{APIKey: "aa_test_x", VerifyURL: hosted.URL + "/verify", APIURL: hosted.URL})
	if err != nil {
		t.Fatal(err)
	}
	server := &MCPServer{client: client}
	const (
		user    = `,"user_id":"u1"`
		read    = `"read:workouts"`
		granted = `,"consent":{"granted":true,"source":"setting"}`
		denied  = `,"consent":{"granted":false,"source":"setting"}`
		yes     = `{"granted":true,"source":"setting"}`
		no      = `{"granted":false,"source":"setting"}`
		off     = "consent_not_granted"
	)
	ran := map[string]string{"get_workouts": "Found 3 workouts", "log_workout": "Logged workout: Leg Day", "get_meals": "Today's meals"}
	for _, tc := range []struct {
		name, tool, scope, user, scopes, more, ledger string
		code                                          int // 0: the tool ran
		message                                       string
		verifies, checks                              int
	}{
		{"permitted", "get_workouts", "read:workouts", user, read, granted, no, 0, "", 1, 0},
		{"permitted write", "log_workout", "create:workouts", user, `"create:workouts"`, granted, no, 0, "", 1, 0},
		{"permitted meals", "get_meals", "read:meals", user, `"read:meals"`, granted, no, 0, "", 1, 0},
		{"consent off, scope held", "get_workouts", "read:workouts", user, read, denied, yes, ErrForbidden, off, 1, 0},
		{"consent off, scope missing", "get_workouts", "read:workouts", user, "", denied, yes, ErrForbidden, off, 1, 0},
		{"scope of another tool", "log_workout", "create:workouts", user, read, granted, yes, ErrForbidden, "lacks required permissions", 1, 0},
		{"unknown tool", "wipe", "", user, read, granted, yes, ErrMethodNotFound, "unknown tool", 0, 0},
		{"no verdict, the ledger grants", "get_workouts", "read:workouts", user, read, "", yes, 0, "", 1, 1},
		{"no verdict, the ledger denies", "get_workouts", "read:workouts", user, read, "", no, ErrForbidden, off, 1, 1},
		{"no verdict, the ledger is down", "get_workouts", "read:workouts", user, read, "", "", -32603, "", 1, -1},
		{"no verdict, no owner to ask for", "get_workouts", "read:workouts", "", read, "", yes, -32603, "consent_unavailable", 1, 0},
		{"a confirmation is asked for, with its link", "get_workouts", "read:workouts", user, read, granted + `,"error":"confirmation_required","confirmation":{"action_session_id":"asess_1","action_session_url":"https://x/y","expires_at":"e","scope":"read:workouts"}`, yes, ErrForbidden, "refused this call", 1, 0},
		{"a confirmation is asked for", "get_workouts", "read:workouts", user, read, granted + `,"error":"confirmation_required"`, yes, ErrForbidden, "refused this call", 1, 0},
	} {
		verifies, checks, ledger = nil, 0, tc.ledger
		answer = `{"active":true,"connection_id":"c1","scopes":[` + tc.scopes + `]` + tc.user + tc.more + `}`
		params, _ := json.Marshal(map[string]any{"name": tc.tool, "arguments": map[string]string{"agentadmit_token": "ag_at_x", "name": "Leg Day"}})
		out := server.handleToolCall(context.Background(), JSONRPCRequest{ID: 1, Params: params})
		switch {
		case tc.code == 0:
			result, _ := json.Marshal(out.Result)
			if out.Error != nil || !strings.Contains(string(result), ran[tc.tool]) {
				t.Errorf("%s: %+v %s", tc.name, out.Error, result)
			}
		case out.Error == nil || out.Result != nil:
			t.Errorf("%s: the tool ran", tc.name)
		case out.Error.Code != tc.code || !strings.Contains(out.Error.Message, tc.message):
			t.Errorf("%s: %+v", tc.name, out.Error)
		}
		// -1: at least one, the client may try again.
		if len(verifies) != tc.verifies || (checks != tc.checks && (tc.checks != -1 || checks == 0)) {
			t.Errorf("%s: %d verify calls, %d checks", tc.name, len(verifies), checks)
		}
		for _, body := range verifies {
			if body["consent_first"] != true || body["scope_used"] != tc.scope {
				t.Errorf("%s: verify body %v", tc.name, body)
			}
		}
	}
}
