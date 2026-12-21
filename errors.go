package agentadmit

import (
	"encoding/json"
	"errors"
	"fmt"
)

// ErrorCode classifies AgentAdmit errors so callers can respond appropriately.
type ErrorCode string

const (
	// ErrCodeInvalidToken is returned when the token does not exist, has
	// expired, or has been revoked.
	ErrCodeInvalidToken ErrorCode = "invalid_token"

	// ErrCodeInsufficientScopes is returned when the token is valid but
	// lacks one or more of the required scopes.
	ErrCodeInsufficientScopes ErrorCode = "insufficient_scopes"

	// ErrCodeServiceUnavailable is returned when the AgentAdmit introspection
	// endpoint is unreachable or returns a 5xx response.
	ErrCodeServiceUnavailable ErrorCode = "service_unavailable"

	// ErrCodeConfig is returned when the SDK is misconfigured (e.g., missing
	// API key or invalid URL).
	ErrCodeConfig ErrorCode = "config_error"

	// ErrCodeRateLimit is returned when the AgentAdmit introspection endpoint
	// returns HTTP 429 and all retry attempts are exhausted.
	ErrCodeRateLimit ErrorCode = "rate_limit_exceeded"

	// ErrCodeCallRefused is returned when the introspection response reports
	// active: true but ALSO carries an error field — the hosted service is
	// refusing this specific call (e.g. bound_exceeded on a bounded
	// capability). This is always a denial, never a pass-through; middleware
	// maps it to HTTP 403. Note: an active insufficient_scope refusal maps
	// to ErrCodeInsufficientScopes instead, so the step-up shape is uniform.
	ErrCodeCallRefused ErrorCode = "call_refused"
)

// AgentAdmitError is the structured error type returned by all SDK methods.
// Use errors.As to extract it:
//
//	var aaErr *agentadmit.AgentAdmitError
//	if errors.As(err, &aaErr) {
//	    switch aaErr.Code {
//	    case agentadmit.ErrCodeInvalidToken:
//	        // return 401
//	    case agentadmit.ErrCodeInsufficientScopes:
//	        // return 403
//	    }
//	}
type AgentAdmitError struct {
	// Code classifies the error.
	Code ErrorCode

	// Message is a human-readable description of the error.
	Message string

	// Cause is the underlying error, if any.
	Cause error

	// RequiredScopes lists the scopes the operation required but the token
	// did not carry. Populated when Code is ErrCodeInsufficientScopes and
	// the unmet scopes are known locally, so the agent can tell the user
	// exactly which scope to grant through a new connection flow (step-up
	// authorization).
	RequiredScopes []string

	// GrantedScopes lists the scopes the token actually carries, when known.
	GrantedScopes []string

	// VerifyError is the hosted error code carried on an active-but-refused
	// introspection response (e.g. "bound_exceeded"). Populated when Code is
	// ErrCodeCallRefused.
	VerifyError string

	// ErrorDescription is the human-readable refusal description. For a
	// bound_exceeded refusal it is the hosted service's description passed
	// through verbatim; for unknown refusal codes it is a generic
	// fail-closed message. Populated when Code is ErrCodeCallRefused.
	ErrorDescription string

	// Bound is the hosted "bound" object from a bound_exceeded refusal,
	// passed through verbatim. Nil otherwise.
	Bound json.RawMessage

	// Renewal is the hosted "renewal" object from a bound_exceeded or
	// confirmation_required refusal, passed through verbatim. Nil otherwise.
	Renewal json.RawMessage

	// Confirmation is the confirm-each-time ceremony the hosted service
	// staged for exactly this action, on a confirmation_required refusal.
	// Nil when there was none or the wire block did not parse strictly (the
	// refusal then fails closed with no link). See ConfirmationRequiredError.
	Confirmation *ActionConfirmation

	// Declined is the human's explicit no for exactly this action, on a
	// confirmation_declined refusal (1.12.0). Nil when there was none or the
	// wire block did not parse strictly (the refusal then fails closed with
	// no block). See ConfirmationDeclinedError.
	Declined *ActionDecline

	// AttestationStatus explains why an attestation the agent presented was
	// not accepted — e.g. already_consumed, action_mismatch, expired,
	// not_confirmed, declined. Empty when none was presented.
	AttestationStatus string

	// AttestationDescription is the hosted human-readable companion to
	// AttestationStatus. Empty when absent.
	AttestationDescription string
}

// Error implements the error interface.
func (e *AgentAdmitError) Error() string {
	// 1.17.0: the cause of an action-money failure is the app's own error,
	// which can hold invoice or customer details: it stays on Cause and out
	// of the text, also when a caller formats the embedded *AgentAdmitError.
	// The same holds for an unreadable request body (the read error).
	if e.Cause != nil && e.Code != ErrCodeActionMoneyOption && e.Code != ErrCodeRequestBodyUnreadable {
		return fmt.Sprintf("agentadmit [%s]: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("agentadmit [%s]: %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause, enabling errors.Is / errors.As chains.
// For an action-money failure and an unreadable request body the cause is
// the app's own error or a read error, not part of this verify call: the
// chain stops here (1.17.0), so an SDK error the app's function returned
// (another call's confirmation or decline) never reads as this call's. The
// cause stays on Cause.
func (e *AgentAdmitError) Unwrap() error {
	if e.Code == ErrCodeActionMoneyOption || e.Code == ErrCodeRequestBodyUnreadable {
		return nil
	}
	return e.Cause
}

// newError creates an AgentAdmitError with the given code, message, and cause.
func newError(code ErrorCode, message string, cause error) *AgentAdmitError {
	return &AgentAdmitError{
		Code:    code,
		Message: message,
		Cause:   cause,
	}
}

// IsInvalidToken returns true if err represents a token validation failure.
func IsInvalidToken(err error) bool {
	var aaErr *AgentAdmitError
	return errors.As(err, &aaErr) && aaErr.Code == ErrCodeInvalidToken
}

// IsInsufficientScopes returns true if err represents a scope enforcement
// failure (token is valid but lacks required scopes).
func IsInsufficientScopes(err error) bool {
	var aaErr *AgentAdmitError
	return errors.As(err, &aaErr) && aaErr.Code == ErrCodeInsufficientScopes
}

// IsCallRefused returns true if err represents an active-response refusal
// (the token is active but the hosted service refused this specific call,
// e.g. a bounded capability's bound is exhausted).
func IsCallRefused(err error) bool {
	var aaErr *AgentAdmitError
	return errors.As(err, &aaErr) && aaErr.Code == ErrCodeCallRefused
}

// IsServiceUnavailable returns true if err represents a failure to reach
// the AgentAdmit introspection service.
func IsServiceUnavailable(err error) bool {
	var aaErr *AgentAdmitError
	return errors.As(err, &aaErr) && aaErr.Code == ErrCodeServiceUnavailable
}

// RateLimitError is returned when the AgentAdmit introspection endpoint
// responds with HTTP 429 and all retry attempts have been exhausted.
//
// Use errors.As to extract it and inspect the rate-limit headers:
//
//	var rlErr *agentadmit.RateLimitError
//	if errors.As(err, &rlErr) {
//	    // rlErr.RetryAfter, rlErr.Limit, rlErr.Remaining, rlErr.Reset
//	}
type RateLimitError struct {
	// RetryAfter is the value of the Retry-After header in seconds, or -1 if absent.
	RetryAfter float64
	// Limit is the X-RateLimit-Limit header value, or -1 if absent.
	Limit int
	// Remaining is the X-RateLimit-Remaining header value, or -1 if absent.
	Remaining int
	// Reset is the X-RateLimit-Reset header value (Unix timestamp), or -1 if absent.
	Reset int64
	// MaxRetries is the number of retry attempts that were made before giving up.
	MaxRetries int
}

// Error implements the error interface.
func (e *RateLimitError) Error() string {
	return fmt.Sprintf("agentadmit [%s]: rate limit exceeded after %d retries (retry_after=%.0fs)",
		ErrCodeRateLimit, e.MaxRetries, e.RetryAfter)
}

// IsRateLimit returns true if err is a *RateLimitError.
func IsRateLimit(err error) bool {
	var rlErr *RateLimitError
	return errors.As(err, &rlErr)
}

// APIError is returned by the management API calls (Revoke, ConfigureAlerts,
// CheckConsent, CreateOwnerLink, ...) when the hosted service answers with an
// HTTP status of 400 or above (1.15.0; earlier versions returned an untyped
// error with the same message text). Use errors.As to read the status and
// the hosted error code:
//
//	var apiErr *agentadmit.APIError
//	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusGone {
//	    // the action session expired
//	}
type APIError struct {
	// StatusCode is the HTTP status the hosted service answered with.
	StatusCode int

	// Code is the hosted "error" field (for example "not_found" or
	// "already_consumed"), or "" when the body carried none.
	Code string

	// Description is the hosted "error_description" or "message" field, or "".
	Description string

	body string
}

// Error implements the error interface. The text is the one earlier versions
// returned for a management API error.
func (e *APIError) Error() string {
	return fmt.Sprintf("agentadmit: management API returned %d: %s", e.StatusCode, e.body)
}

// newAPIError builds an *APIError from an error response body, reading the
// error code leniently (a body that is not JSON leaves Code empty).
func newAPIError(status int, body []byte) *APIError {
	apiErr := &APIError{StatusCode: status, body: string(body)}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) == nil {
		if code, ok := rawString(fields["error"]); ok {
			apiErr.Code = code
		}
		if description, ok := rawString(fields["error_description"]); ok {
			apiErr.Description = description
		} else if message, ok := rawString(fields["message"]); ok {
			apiErr.Description = message
		}
	}
	return apiErr
}
