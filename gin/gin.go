// Package aggin provides AgentAdmit middleware for the Gin web framework.
//
// Import this subpackage only if you are using Gin. It has a dependency on
// github.com/gin-gonic/gin that the core agentadmit package does not.
//
// Usage:
//
//	import (
//	    "github.com/PhoenixCo-Founder/agentadmit-go"
//	    aggin "github.com/PhoenixCo-Founder/agentadmit-go/gin"
//	)
//
//	client, _ := agentadmit.New(agentadmit.Config{APIKey: "aa_test_..."})
//
//	r := gin.Default()
//	r.GET("/api/workouts", agin.Middleware(client, "read:workouts"), workoutsHandler)
package aggin

import (
	"errors"
	"fmt"
	"strings"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/PhoenixCo-Founder/agentadmit-go/internal/gate"
	"github.com/gin-gonic/gin"
)

// TokenInfoKey is the key used to store *agentadmit.TokenInfo in the Gin context.
const TokenInfoKey = "agentadmit_token"

// Middleware returns a Gin HandlerFunc that validates AgentAdmit tokens.
//
// If the request carries a Bearer token it is validated and the required
// scopes are enforced. On success, *agentadmit.TokenInfo is stored under
// TokenInfoKey in the Gin context. On failure, the handler chain is aborted
// with an appropriate HTTP status.
//
// If no Authorization header is present, the request passes through
// unchanged, allowing regular user requests to work alongside agent requests.
func Middleware(client *agentadmit.Client, requiredScopes ...string) gin.HandlerFunc {
	return MiddlewareWithOptions(client, agentadmit.ScopeOptions{}, requiredScopes...)
}

// MiddlewareWithOptions is Middleware plus confirm-each-time options.
//
// With opts.ActionSummary set, the verify call carries the plain-language
// description of THIS action and a sha256 digest of the raw request body
// (re-buffered, so c.ShouldBindJSON still works downstream). A
// confirmation_required refusal aborts with the same 403 body as the
// net/http middleware, carrying the confirmation link. The agent's
// X-AgentAdmit-Action-Attestation header is forwarded on every route, with
// or without options.
func MiddlewareWithOptions(client *agentadmit.Client, opts agentadmit.ScopeOptions, requiredScopes ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearerToken(c)
		if token == "" {
			c.Next()
			return
		}

		info, err := client.ValidateContextWithTelemetry(gate.AllowReuse(c.Request.Context()), token, requiredScopes,
			agentadmit.RequestTelemetryWithOptions(c.Request, opts, requiredScopes...))
		if err != nil {
			abortWithError(c, err)
			return
		}

		c.Set(TokenInfoKey, info)
		nextAndReport(c, client, info.AuditRowID, opts.ReportOutcome)
	}
}

// RequireAgent returns a Gin HandlerFunc that REQUIRES a valid AgentAdmit
// token. Requests without a Bearer token are rejected with 401.
func RequireAgent(client *agentadmit.Client, requiredScopes ...string) gin.HandlerFunc {
	return RequireAgentWithOptions(client, agentadmit.ScopeOptions{}, requiredScopes...)
}

// RequireAgentWithOptions is RequireAgent plus confirm-each-time options.
// See MiddlewareWithOptions for the semantics.
func RequireAgentWithOptions(client *agentadmit.Client, opts agentadmit.ScopeOptions, requiredScopes ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearerToken(c)
		if token == "" {
			c.AbortWithStatusJSON(401, gin.H{
				"error":   "missing_token",
				"message": "AgentAdmit token required",
			})
			return
		}

		info, err := client.ValidateContextWithTelemetry(gate.AllowReuse(c.Request.Context()), token, requiredScopes,
			agentadmit.RequestTelemetryWithOptions(c.Request, opts, requiredScopes...))
		if err != nil {
			abortWithError(c, err)
			return
		}

		c.Set(TokenInfoKey, info)
		nextAndReport(c, client, info.AuditRowID, opts.ReportOutcome)
	}
}

// nextAndReport runs the rest of the chain and, when asked to, reports the call
// once by the status sent, a later handler's or gate's refusal included.
func nextAndReport(c *gin.Context, client *agentadmit.Client, auditRowID string, report bool) {
	ctx := c.Request.Context()
	report = report && gate.ClaimReport(ctx, client, auditRowID)
	c.Next()
	if report && ctx.Err() == nil && statusSettled(c) {
		client.ReportOutcomeForStatus(auditRowID, c.Writer.Status())
	}
}

// statusSettled is false when the chain stopped or failed without an answer:
// Gin then still shows its default 200, and a middleware in front may write
// another status after this one returned.
func statusSettled(c *gin.Context) bool {
	return c.Writer.Written() || (!c.IsAborted() && len(c.Errors) == 0)
}

// GetActionConfirmation returns the confirm-each-time confirmation the hosted
// service consumed to accept this call, or nil when this call did not consume
// one. Apps running their own transaction step-up can treat it as that
// confirmation instead of asking the human twice.
func GetActionConfirmation(c *gin.Context) *agentadmit.ActionConfirmationConsumed {
	if info := GetTokenInfo(c); info != nil {
		return info.ActionConfirmation
	}
	return nil
}

// GetTokenInfo retrieves the validated *agentadmit.TokenInfo from the Gin
// context. Returns nil if no token was stored (request was not agent-originated).
func GetTokenInfo(c *gin.Context) *agentadmit.TokenInfo {
	if v, exists := c.Get(TokenInfoKey); exists {
		if info, ok := v.(*agentadmit.TokenInfo); ok {
			return info
		}
	}
	return nil
}

func abortWithError(c *gin.Context, err error) {
	// 1.17.0: a body over the route's limit or one that could not be read.
	if status, payload := agentadmit.RequestBodyErrorPayload(err); payload != nil {
		c.AbortWithStatusJSON(status, payload)
		return
	}
	// 1.17.0: the app's own action fields, not the agent's token.
	if payload := agentadmit.ActionFieldErrorPayload(err); payload != nil {
		c.AbortWithStatusJSON(500, payload)
		return
	}
	var aaErr *agentadmit.AgentAdmitError
	if errors.As(err, &aaErr) {
		switch aaErr.Code {
		case agentadmit.ErrCodeInvalidToken:
			c.AbortWithStatusJSON(401, gin.H{"error": "invalid_token", "message": "Token is invalid or revoked"})
		case agentadmit.ErrCodeInsufficientScopes:
			c.AbortWithStatusJSON(403, insufficientScopePayload(aaErr))
		case agentadmit.ErrCodeCallRefused:
			// Active-response refusal (e.g. bound_exceeded): the semantics and
			// body shape live in the core package.
			c.AbortWithStatusJSON(403, agentadmit.CallRefusedPayload(aaErr))
		case agentadmit.ErrCodeServiceUnavailable:
			c.AbortWithStatusJSON(503, gin.H{"error": "service_unavailable", "message": "AgentAdmit service unavailable"})
		default:
			c.AbortWithStatusJSON(500, gin.H{"error": "internal_error", "message": "Token validation failed"})
		}
		return
	}
	c.AbortWithStatusJSON(500, gin.H{"error": "internal_error", "message": "Token validation failed"})
}

// bearerToken extracts the Bearer token from the Authorization header.
// The scheme match is case-insensitive per RFC 7235.
func bearerToken(c *gin.Context) string {
	auth := c.GetHeader("Authorization")
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

// insufficientScopePayload builds the spec §6.4 403 body for a scope
// enforcement failure. It names the unmet scope (required_scope) and the
// scopes the token actually carries (granted_scopes) so the agent can relay
// a precise step-up request to the user, who can grant the additional scope
// through a new user-mediated connection flow.
func insufficientScopePayload(aaErr *agentadmit.AgentAdmitError) gin.H {
	granted := aaErr.GrantedScopes
	if granted == nil {
		granted = []string{}
	}
	payload := gin.H{
		"error":          "insufficient_scope",
		"granted_scopes": granted,
		"message":        "Token lacks required scopes. The user can grant additional scopes through the AgentAdmit connection settings.",
	}
	if len(aaErr.RequiredScopes) > 0 {
		rs := strings.Join(aaErr.RequiredScopes, " ")
		payload["required_scope"] = rs
		payload["message"] = fmt.Sprintf("This action requires %s scope. The user can grant additional scopes through the AgentAdmit connection settings.", rs)
	}
	return payload
}
