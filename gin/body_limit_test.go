package aggin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/gin-gonic/gin"
)

// A body over the route's limit answers 413 request_too_large before any
// verify call or handler (1.17.0, Go read 2 of #19).
func TestGin_BodyLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var captured []map[string]interface{}
	client := fakeVerifyCapture(t, `{"active":true,"scopes":["write:payments"],"app_id":"a","user_id":"u"}`, &captured)
	opts := agentadmit.ScopeOptions{MaxBodyBytes: 4, ActionSummary: func(*http.Request, []byte) string { return "Pay" }}
	for variant, mw := range map[string]gin.HandlerFunc{
		"Middleware":   MiddlewareWithOptions(client, opts, "write:payments"),
		"RequireAgent": RequireAgentWithOptions(client, opts, "write:payments"),
	} {
		ran := false
		r := gin.New()
		r.POST("/api/payments", mw, func(c *gin.Context) { ran = true; c.Status(200) })
		req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{"a":1}`))
		req.Header.Set("Authorization", "Bearer ag_at_tok")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != 413 || !strings.Contains(rec.Body.String(), `"request_too_large"`) || ran || len(captured) != 0 {
			t.Errorf("%s: status=%d body=%s handler=%v verify=%d", variant, rec.Code, rec.Body.String(), ran, len(captured))
		}
	}
}
