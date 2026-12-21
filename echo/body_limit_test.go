package agecho

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/labstack/echo/v4"
)

// A body over the route's limit answers 413 request_too_large before any
// verify call or handler (1.17.0, Go read 2 of #19).
func TestEcho_BodyLimit(t *testing.T) {
	var captured []map[string]interface{}
	client := fakeVerifyCapture(t, `{"active":true,"scopes":["write:payments"],"app_id":"a","user_id":"u"}`, &captured)
	opts := agentadmit.ScopeOptions{MaxBodyBytes: 4, ActionSummary: func(*http.Request, []byte) string { return "Pay" }}
	for variant, mw := range map[string]echo.MiddlewareFunc{
		"Middleware":   MiddlewareWithOptions(client, opts, "write:payments"),
		"RequireAgent": RequireAgentWithOptions(client, opts, "write:payments"),
	} {
		ran := false
		e := echo.New()
		e.POST("/api/payments", func(c echo.Context) error { ran = true; return c.NoContent(200) }, mw)
		req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{"a":1}`))
		req.Header.Set("Authorization", "Bearer ag_at_tok")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != 413 || !strings.Contains(rec.Body.String(), `"request_too_large"`) || ran || len(captured) != 0 {
			t.Errorf("%s: status=%d body=%s handler=%v verify=%d", variant, rec.Code, rec.Body.String(), ran, len(captured))
		}
	}
}

// An app error wrapping an SDK size error stays the app's money failure:
// 500 server_error with the fixed text (Go read 3 of #19).
func TestEcho_WrappedSizeErrorStays500(t *testing.T) {
	var captured []map[string]interface{}
	client := fakeVerifyCapture(t, `{"active":true,"scopes":["write:payments"],"app_id":"a","user_id":"u"}`, &captured)
	opts := agentadmit.ScopeOptions{ActionMoney: func(*http.Request, []byte) (*agentadmit.ActionMoney, error) {
		return nil, fmt.Errorf("x: %w", &agentadmit.RequestTooLargeError{AgentAdmitError: &agentadmit.AgentAdmitError{Message: "INV-SECRET"}})
	}}
	for variant, mw := range map[string]echo.MiddlewareFunc{
		"Middleware":   MiddlewareWithOptions(client, opts, "write:payments"),
		"RequireAgent": RequireAgentWithOptions(client, opts, "write:payments"),
	} {
		ran := false
		e := echo.New()
		e.POST("/api/payments", func(c echo.Context) error { ran = true; return c.NoContent(200) }, mw)
		req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer ag_at_tok")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"server_error"`) || strings.Contains(rec.Body.String(), "SECRET") || ran || len(captured) != 0 {
			t.Errorf("%s: status=%d body=%s", variant, rec.Code, rec.Body.String())
		}
	}
}
