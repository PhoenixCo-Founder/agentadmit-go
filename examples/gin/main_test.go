package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PhoenixCo-Founder/agentadmit-go"
)

// Without a verified agent every route refuses: these stubs have no sign-in of their own.
func TestNoSampleDataWithoutAnAgent(t *testing.T) {
	hosted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"active":false}`) // the agent-only route asks about any bearer
	}))
	defer hosted.Close()
	client, err := agentadmit.New(agentadmit.Config{APIKey: "aa_test_x", VerifyURL: hosted.URL + "/verify", APIURL: hosted.URL})
	if err != nil {
		t.Fatal(err)
	}
	app := newRouter(client)
	for _, route := range []string{"GET /api/workouts", "POST /api/workouts", "GET /api/meals", "GET /api/analytics", "GET /agent/profile"} {
		method, path, _ := strings.Cut(route, " ")
		for _, authorization := range []string{"", "Bearer session-of-a-person"} {
			req := httptest.NewRequest(method, path, nil)
			if authorization != "" {
				req.Header.Set("Authorization", authorization)
			}
			w := httptest.NewRecorder()
			app.ServeHTTP(w, req)
			if body := w.Body.String(); w.Code != http.StatusUnauthorized || strings.Contains(body, "Day") || strings.Contains(body, "calories") {
				t.Errorf("%s with %q: %d %s", route, authorization, w.Code, body)
			}
		}
	}
}
