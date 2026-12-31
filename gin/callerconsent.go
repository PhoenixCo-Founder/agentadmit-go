package aggin

import (
	"net/http"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/PhoenixCo-Founder/agentadmit-go/internal/gate"
	"github.com/gin-gonic/gin"
)

// CallerConsent returns a Gin HandlerFunc enforcing caller-identity consent
// at a single endpoint — the Gin adapter for
// (*agentadmit.Client).CallerConsentMiddleware.
//
// It is a thin wrapper around the core net/http middleware rather than a
// reimplementation, so the security-ordering semantics (consent verdict
// BEFORE scope check; absent/malformed verdict resolved through the Consent
// Ledger, fail closed) live in exactly one place and cannot drift per
// framework.
//
// On a permitted request the caller class and any resolved consent verdict
// are available via agentadmit.CallerClassFromContext /
// agentadmit.ConsentVerdictFromContext on the request context, and for the
// external-agent path the validated *agentadmit.TokenInfo is additionally
// stored under TokenInfoKey (readable with GetTokenInfo). On a denied request
// the core middleware has already written the JSON error response and the
// Gin chain is aborted.
//
// With opts.ReportOutcome set, a status that is only set, c.Status(204), is not
// reported; see MiddlewareWithOptions.
//
// Usage:
//
//	r.GET("/api/records", aggin.CallerConsent(client, agentadmit.CallerConsentOptions{
//	    ResolveDataOwnerID: func(req *http.Request) string { return req.URL.Query().Get("owner_id") },
//	    RequiredScope:      "read:records",
//	}), recordsHandler)
func CallerConsent(client *agentadmit.Client, opts agentadmit.CallerConsentOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		permitted := false
		report := opts.ReportOutcome
		core := opts
		core.ReportOutcome = false // Gin, not the core, sees the status sent
		inner := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			permitted = true
			// The core middleware attached caller class, consent verdict, and
			// (external-agent path) TokenInfo to the request context — carry
			// them into the rest of the Gin chain.
			c.Request = r
			ctx := r.Context()
			info := agentadmit.TokenFromContext(ctx)
			if info != nil {
				c.Set(TokenInfoKey, info)
			}
			// A person's call inside an agent's still finds the outer row
			// here; it is not its own.
			if !report || info == nil || agentadmit.CallerClassFromContext(ctx) != agentadmit.CallerClassExternalAgent {
				c.Next()
				return
			}
			w := watch(ctx, c, client, info.AuditRowID)
			c.Next()
			w.done()
		})
		client.CallerConsentMiddleware(core)(inner).ServeHTTP(c.Writer,
			c.Request.WithContext(gate.WithAdapterReports(c.Request.Context(), report)))
		if !permitted {
			// The core middleware wrote the denial (401/403/503) to c.Writer.
			c.Abort()
		}
	}
}
