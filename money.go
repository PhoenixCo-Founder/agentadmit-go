package agentadmit

// Amount, currency and payee on a confirm-each-time call (1.17.0).
//
// When a confirm-each-time call moves money, the app gives the SDK the
// amount, its currency and (optionally) the payee. The SDK sends them as
// action_amount, action_currency and action_payee on the verify call; the
// hosted confirmation page shows them in a block of their own above the
// app's summary, and they are part of what the person's passkey signs.
// The amount is the one the app reports: AgentAdmit does not check it
// against the payment the app then makes.
//
// The values are sent exactly as the app gives them: nothing is trimmed,
// re-cased, rounded or converted, and the SDK applies no form check of its
// own (the hosted service is the one judge of the form and answers HTTP 400
// invalid_fields, surfaced as *ActionFieldsRejectedError). What the SDK does
// refuse, before any request, is money it cannot send unchanged or that is
// incomplete: a money field the app meant to sign must never vanish, so the
// call fails instead of going out as an action without money.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"
)

// ActionMoney is the money of THIS action: Amount and Currency together,
// Payee only with them.
//
//   - Amount: a decimal string with exactly the currency's number of decimals,
//     greater than zero ("50.00" USD, "5000" JPY, "1.250" KWD).
//   - Currency: a capital ISO 4217 code ("USD").
//   - Payee: the payee as the app names it, 1 to 140 characters; nil for none.
//
// Amount and Currency must not be empty, and every value must be valid UTF-8
// (encoding/json would otherwise replace the invalid bytes and send a
// different value); either fails the call with *ActionMoneyOptionError.
type ActionMoney struct {
	Amount   string
	Currency string
	Payee    *string
}

// ErrCodeActionMoneyOption is the Code of *ActionMoneyOptionError.
const ErrCodeActionMoneyOption ErrorCode = "action_money_option"

// ErrCodeActionFieldsRejected is the Code of *ActionFieldsRejectedError.
const ErrCodeActionFieldsRejected ErrorCode = "action_fields_rejected"

// Reasons carried on ActionMoneyOptionError.Reason.
const (
	ActionMoneyReasonError     = "error"      // the app's function returned an error
	ActionMoneyReasonPanic     = "panic"      // the app's function panicked
	ActionMoneyReasonMissing   = "missing"    // Amount or Currency empty
	ActionMoneyReasonBadValue  = "bad_value"  // a value that is not valid UTF-8
	ActionMoneyReasonNoRequest = "no_request" // a function and no request to call it on
	ActionMoneyReasonNoBody    = "no_body"    // the request body could not be read
)

var actionMoneyMessages = map[string]string{
	ActionMoneyReasonError:     "The app could not give the amount for this action, so the call was not sent.",
	ActionMoneyReasonPanic:     "The app could not give the amount for this action, so the call was not sent.",
	ActionMoneyReasonMissing:   "The app gave the money of this action without an amount or a currency, so the call was not sent.",
	ActionMoneyReasonBadValue:  "The app gave an amount, currency or payee of a kind that cannot be sent unchanged, so the call was not sent.",
	ActionMoneyReasonNoRequest: "The app gave the amount for this action as a function, but there was no request to call it on, so the call was not sent.",
	ActionMoneyReasonNoBody:    "The request body could not be read, so the call was not sent.",
}

// ActionMoneyOptionError reports that the app's money for this action could
// not be used (1.17.0): ScopeOptions.ActionMoney returned an error or
// panicked, the request body it needs could not be read, or the money is
// incomplete or cannot be sent unchanged. Nothing was sent to the hosted
// service. Message is fixed text, so an error from the app's own function
// (which can hold invoice or customer details) never reaches the agent; the
// app's error is kept on Cause for the app's own logs. The middleware
// answers HTTP 500 server_error.
type ActionMoneyOptionError struct {
	*AgentAdmitError
	// Reason is one of the ActionMoneyReason* constants.
	Reason string
}

// Unwrap exposes the embedded *AgentAdmitError to errors.As / errors.Is.
func (e *ActionMoneyOptionError) Unwrap() error {
	if e == nil || e.AgentAdmitError == nil {
		return nil // a literal nil, never a typed nil *AgentAdmitError
	}
	return e.AgentAdmitError
}

// Error is the fixed text only: the app's own error (Cause) can hold invoice
// or customer details, so it is left out of the string and stays on Cause.
func (e *ActionMoneyOptionError) Error() string {
	return fmt.Sprintf("agentadmit [%s]: %s", e.Code, e.Message)
}

func newActionMoneyOptionError(reason string, cause error) *ActionMoneyOptionError {
	return &ActionMoneyOptionError{
		AgentAdmitError: newError(ErrCodeActionMoneyOption, actionMoneyMessages[reason], cause),
		Reason:          reason,
	}
}

// ActionFieldsRejectedError is the hosted service's refusal of the form of
// an action field the app sent on the verify call (1.17.0): HTTP 400
// invalid_request with an invalid_fields list, for example an amount with
// the wrong number of decimals for its currency. The fields are stored and
// shown exactly as sent, so nothing is corrected: fix the value in the app.
// The agent's token was never looked at, so this is not an invalid-token
// condition; the middleware answers HTTP 500 server_error naming the fields.
type ActionFieldsRejectedError struct {
	*AgentAdmitError
	// InvalidFields are the refused field names as the hosted service named them.
	InvalidFields []string
	// Description is the hosted service's description of the accepted form,
	// or "".
	Description string
}

// Unwrap exposes the embedded *AgentAdmitError to errors.As / errors.Is.
func (e *ActionFieldsRejectedError) Unwrap() error {
	if e == nil || e.AgentAdmitError == nil {
		return nil // a literal nil, never a typed nil *AgentAdmitError
	}
	return e.AgentAdmitError
}

// actionFieldNames are the names the hosted verify route can list in
// invalid_fields for an action field: its own three, and the action-sessions
// names it refuses on verify. A 400 naming anything else keeps the earlier
// path (an invalid-token error).
var actionFieldNames = map[string]bool{
	"action_amount": true, "action_currency": true, "action_payee": true,
	"amount": true, "currency": true, "payee": true,
}

// parseActionFieldsRejected returns the typed error for a hosted 400 body
// {"error":"invalid_request","invalid_fields":[...]} whose list is non-empty
// and names only action fields, or nil.
func parseActionFieldsRejected(respBytes []byte) *ActionFieldsRejectedError {
	var fields map[string]json.RawMessage
	if json.Unmarshal(respBytes, &fields) != nil || fields == nil {
		return nil
	}
	if code, ok := rawString(fields["error"]); !ok || code != "invalid_request" {
		return nil
	}
	var list []interface{}
	if json.Unmarshal(fields["invalid_fields"], &list) != nil || len(list) == 0 {
		return nil
	}
	names := make([]string, 0, len(list))
	for _, item := range list {
		name, ok := item.(string)
		if !ok || !actionFieldNames[name] {
			return nil
		}
		names = append(names, name)
	}
	description, _ := rawString(fields["error_description"])
	// Fixed words and the field names only: this text is the answer to the
	// agent. The hosted description stays on Description for the app.
	message := "The authorization service refused action field(s) " + strings.Join(names, ", ")
	return &ActionFieldsRejectedError{
		AgentAdmitError: newError(ErrCodeActionFieldsRejected, message, nil),
		InvalidFields:   names,
		Description:     description,
	}
}

// ErrCodeRequestTooLarge is the Code of *RequestTooLargeError (1.17.0).
const ErrCodeRequestTooLarge ErrorCode = "request_too_large"

// RequestTooLargeError reports that the request body on a route with
// ActionSummary or ActionMoney was larger than ScopeOptions.MaxBodyBytes
// (default DefaultMaxActionBodyBytes) (1.17.0). Nothing was sent to the
// hosted service and no callback was called. Every middleware answers HTTP
// 413 request_too_large.
type RequestTooLargeError struct {
	*AgentAdmitError
	// Limit is the limit in bytes that the body went over.
	Limit int64
}

// Unwrap exposes the embedded *AgentAdmitError to errors.As / errors.Is.
func (e *RequestTooLargeError) Unwrap() error {
	if e == nil || e.AgentAdmitError == nil {
		return nil // a literal nil, never a typed nil *AgentAdmitError
	}
	return e.AgentAdmitError
}

func newRequestTooLargeError(limit int64) *RequestTooLargeError {
	return &RequestTooLargeError{
		AgentAdmitError: newError(ErrCodeRequestTooLarge, requestTooLargeMessage, nil),
		Limit:           limit,
	}
}

// ErrCodeRequestBodyUnreadable is the Code of *RequestBodyUnreadableError
// (1.17.0).
const ErrCodeRequestBodyUnreadable ErrorCode = "request_body_unreadable"

// RequestBodyUnreadableError reports that the request body on a
// summary-only confirm-each-time route could not be read (1.17.0; a money
// route reports *ActionMoneyOptionError with reason no_body). Nothing was
// sent to the hosted service and the handler is not run: a body cut short
// must never reach it as if whole. Every middleware answers HTTP 400
// invalid_request. The read error is on Cause and out of the text.
type RequestBodyUnreadableError struct {
	*AgentAdmitError
}

// Unwrap exposes the embedded *AgentAdmitError to errors.As / errors.Is.
func (e *RequestBodyUnreadableError) Unwrap() error {
	if e == nil || e.AgentAdmitError == nil {
		return nil // a literal nil, never a typed nil *AgentAdmitError
	}
	return e.AgentAdmitError
}

// Error is the fixed text only.
func (e *RequestBodyUnreadableError) Error() string {
	return fmt.Sprintf("agentadmit [%s]: %s", e.Code, e.Message)
}

const requestBodyUnreadableMessage = "The request body could not be read, so the call was not sent."

const requestTooLargeMessage = "The request body is larger than this route accepts, so the call was not sent."

// RequestBodyErrorPayload returns the status and body for a request-body
// failure the SDK itself produced: 413 request_too_large for
// *RequestTooLargeError, 400 invalid_request for *RequestBodyUnreadableError,
// or (0, nil) for any other error. It looks at the error itself only, never
// at its causes (an error the app wrapped is not an SDK size refusal), and
// the text is fixed. The net/http, gin and echo middleware use it, so the
// body is the same in all three.
func RequestBodyErrorPayload(err error) (int, map[string]interface{}) {
	switch err.(type) {
	case *RequestTooLargeError:
		return 413, map[string]interface{}{"error": "request_too_large", "error_description": requestTooLargeMessage}
	case *RequestBodyUnreadableError:
		return 400, map[string]interface{}{"error": "invalid_request", "error_description": requestBodyUnreadableMessage}
	}
	return 0, nil
}

// ActionFieldErrorPayload returns the HTTP 500 server_error body for an
// *ActionMoneyOptionError or *ActionFieldsRejectedError (the app's own action
// fields, not the agent's token), or nil for any other error. The net/http,
// gin and echo middleware use it, so the body is the same in all three. An
// error of either type that the SDK did not build (a zero value or a typed
// nil) gets a fixed text.
func ActionFieldErrorPayload(err error) map[string]interface{} {
	var moneyErr *ActionMoneyOptionError
	if errors.As(err, &moneyErr) {
		text := actionMoneyMessages[ActionMoneyReasonError]
		if moneyErr != nil && moneyErr.AgentAdmitError != nil {
			text = moneyErr.Message
		}
		return map[string]interface{}{"error": "server_error", "error_description": text}
	}
	var fieldsErr *ActionFieldsRejectedError
	if errors.As(err, &fieldsErr) {
		text := "The authorization service refused an action field this app sent."
		if fieldsErr != nil && fieldsErr.AgentAdmitError != nil {
			text = fieldsErr.Message
		}
		return map[string]interface{}{"error": "server_error", "error_description": text}
	}
	return nil
}

// readActionMoney calls the app's function once, inside one protected step:
// an error or a panic fails the call, a nil result with no error means "no
// money", and the result is copied (the Payee string too) so the value
// checked is the value sent on every retry, whatever the app does with its
// own struct afterwards.
func readActionMoney(fn func(*http.Request, []byte) (*ActionMoney, error), r *http.Request, body []byte) (money *ActionMoney, failure *ActionMoneyOptionError) {
	// Completion is tracked apart from the recovered value: under
	// GODEBUG=panicnil=1 a panic(nil) recovers as nil, and must still fail
	// the call, never read as "no money".
	completed := false
	defer func() {
		if completed {
			return
		}
		v := recover()
		money = nil
		failure = newActionMoneyOptionError(ActionMoneyReasonPanic, fmt.Errorf("panic: %v", v))
	}()
	got, err := fn(r, body)
	completed = true
	if err != nil {
		return nil, newActionMoneyOptionError(ActionMoneyReasonError, err)
	}
	if got == nil {
		return nil, nil
	}
	return copyActionMoney(got), nil
}

func copyActionMoney(m *ActionMoney) *ActionMoney {
	out := &ActionMoney{Amount: m.Amount, Currency: m.Currency}
	if m.Payee != nil {
		payee := *m.Payee
		out.Payee = &payee
	}
	return out
}

// checkActionMoney is the wire boundary, shared by the middleware and by
// direct callers who set VerifyTelemetry.ActionMoney themselves: incomplete
// money, or a value encoding/json would change, is refused before any
// request. No form check of our own beyond that.
func checkActionMoney(m *ActionMoney) *ActionMoneyOptionError {
	if m == nil {
		return nil
	}
	if m.Amount == "" || m.Currency == "" {
		return newActionMoneyOptionError(ActionMoneyReasonMissing, nil)
	}
	if !utf8.ValidString(m.Amount) || !utf8.ValidString(m.Currency) || (m.Payee != nil && !utf8.ValidString(*m.Payee)) {
		return newActionMoneyOptionError(ActionMoneyReasonBadValue, nil)
	}
	return nil
}
