package agecho

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/labstack/echo/v4"
)

// The Echo adapter sends the app's money and answers a failed money option
// with the same 500 server_error body as the core middleware (1.17.0).
func TestEcho_ActionMoney(t *testing.T) {
	var captured []map[string]interface{}
	client := fakeVerifyCapture(t, `{"active":true,"scopes":["write:payments"],"app_id":"a","user_id":"u"}`, &captured)
	payee := "Alex"
	ok := func(*http.Request, []byte) (*agentadmit.ActionMoney, error) {
		return &agentadmit.ActionMoney{Amount: "50.00", Currency: "USD", Payee: &payee}, nil
	}
	fail := func(*http.Request, []byte) (*agentadmit.ActionMoney, error) { return nil, errors.New("INV-SECRET") }
	for name, fn := range map[string]func(*http.Request, []byte) (*agentadmit.ActionMoney, error){"ok": ok, "fail": fail} {
		for variant, mw := range map[string]echo.MiddlewareFunc{
			"Middleware":   MiddlewareWithOptions(client, agentadmit.ScopeOptions{ActionMoney: fn}, "write:payments"),
			"RequireAgent": RequireAgentWithOptions(client, agentadmit.ScopeOptions{ActionMoney: fn}, "write:payments"),
		} {
			before := len(captured)
			e := echo.New()
			e.POST("/api/payments", func(c echo.Context) error { return c.NoContent(200) }, mw)
			req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer ag_at_tok")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if name == "ok" {
				if rec.Code != 200 || len(captured) != before+1 || captured[before]["action_amount"] != "50.00" || captured[before]["action_payee"] != "Alex" {
					t.Errorf("%s ok: status=%d body=%v", variant, rec.Code, captured)
				}
				continue
			}
			var body map[string]interface{}
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != 500 || body["error"] != "server_error" || len(captured) != before || strings.Contains(rec.Body.String(), "SECRET") {
				t.Errorf("%s fail: status=%d body=%s verify=%d", variant, rec.Code, rec.Body.String(), len(captured)-before)
			}
		}
	}
}
