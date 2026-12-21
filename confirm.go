package agentadmit

// Confirm-each-time (1.11.0): exercise-time human confirmation.
//
// Some actions should never run on a standing grant alone: moving money,
// sending or publishing on the user's behalf, deleting data, touching
// production. Scopes registered with confirm_each_time require a FRESH human
// confirmation for every call that exercises them, even inside a valid
// connection.
//
// The SDK's part of the contract:
//
//  1. Every verify carries the agent's X-AgentAdmit-Action-Attestation header
//     when the inbound request has one (always forwarded, with or without a
//     summary).
//  2. A confirm-each-time route additionally carries a sha256 digest of the
//     raw request body and the app's plain-language action summary, so the
//     confirmation covers the exact payload and the human sees what they are
//     approving (see ScopeOptions).
//  3. The hosted service answers active: true with error
//     "confirmation_required" and a staged ceremony. The middleware turns
//     that into 403 with the confirmation block so the agent can hand
//     confirmation.action_session_url to the human, then retry the same
//     request with X-AgentAdmit-Action-Attestation: <action_session_id>.
//  4. When the retry is accepted, TokenInfo.ActionConfirmation names the
//     confirmation that was consumed.
//
// AgentAdmit does not verify the summary against the request; it proves what
// the human was shown.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
)

// ActionAttestationHeader is the request header an agent sets on its retry
// after the human completed the hosted confirmation ceremony. Its value is
// the action_session_id from the confirmation_required refusal. Header
// lookups are case-insensitive.
const ActionAttestationHeader = "X-AgentAdmit-Action-Attestation"

// Hosted verify BodySchema caps for the confirm-each-time fields.
const (
	maxActionAttestationChars = 120
	maxRequestDigestChars     = 128
	maxActionSummaryChars     = 200
)

// DefaultMaxActionBodyBytes (1.17.0) is the largest request body the SDK
// reads on a route with ActionSummary or ActionMoney when
// ScopeOptions.MaxBodyBytes is not set: 10 MiB, the cap net/http's own
// Request.ParseForm puts on an application/x-www-form-urlencoded body
// (net/http/request.go, parsePostForm: "10 MB is a lot of text"). The body is
// read before the agent's token is checked (the digest goes on the verify
// call), so it is bounded before it is buffered.
const DefaultMaxActionBodyBytes int64 = 10 << 20

// confirmationRequiredDescription is the fixed fallback description written
// when the hosted service does not supply its own.
const confirmationRequiredDescription = "This action requires a fresh human confirmation. " +
	"Give the confirmation link to the user, then retry with the X-AgentAdmit-Action-Attestation header."

// confirmationEnrollmentRequiredDescription is the description written on a
// confirmation_required refusal whose confirmation block states
// enrollment_required: true (1.15.0). It replaces both the hosted
// description and the fallback above, because the link alone cannot be used:
// the user has no passkey on file for the app yet, and only the app can open
// the confirmation for its signed-in user (Client.CreateOwnerLink).
const confirmationEnrollmentRequiredDescription = "This action requires a fresh human confirmation, " +
	"and this user has no passkey on file for the app yet, so the confirmation link alone cannot be used. " +
	"Ask the user to open the request from inside the app. " +
	"After they confirm, retry with the X-AgentAdmit-Action-Attestation header."

// confirmationDeclinedDescription is the fixed fallback description written
// when the hosted service does not supply its own on a confirmation_declined
// refusal.
const confirmationDeclinedDescription = "The user declined this action on the hosted confirmation page. " +
	"Do not retry it unless the user asks you to."

// ActionDecline is the human's explicit no (1.12.0): the user declined
// exactly this action on the hosted confirmation page, and the hosted
// service holds that answer until HoldUntil. It is carried on a
// confirmation_declined refusal; no new ceremony is staged and the user is
// not notified again while the hold runs. Agents should relay the decline to
// the user and not retry unless the user asks. Only the user can lift a
// decline; after the hold ends, a retry stages a fresh confirmation.
//
// Method, Endpoint, RequestDigest, and Summary are nullable on the wire and
// are marshalled back out as JSON null when absent, so the 403 body an agent
// receives has the same shape across every AgentAdmit SDK.
type ActionDecline struct {
	ActionSessionID string  `json:"action_session_id"`
	DeclinedAt      string  `json:"declined_at"`
	HoldUntil       string  `json:"hold_until"`
	Scope           string  `json:"scope"`
	Method          *string `json:"method"`
	Endpoint        *string `json:"endpoint"`
	RequestDigest   *string `json:"request_digest"`
	Summary         *string `json:"summary"`
	// Amount, Currency and Payee (1.17.0) are set only when the hosted block
	// has them as JSON strings, and left out of the 403 body otherwise.
	Amount   *string `json:"amount,omitempty"`
	Currency *string `json:"currency,omitempty"`
	Payee    *string `json:"payee,omitempty"`
}

// ActionConfirmation is the hosted confirm-each-time ceremony staged for one
// exact action, carried on a confirmation_required refusal. The agent hands
// ActionSessionURL to the human; only a user-verified passkey on that page
// produces an attestation, so the agent cannot complete it. The agent then
// retries the same request with the ActionAttestationHeader set to
// ActionSessionID.
//
// Method, Endpoint, RequestDigest, and Summary are nullable on the wire and
// are marshalled back out as JSON null when absent, so the 403 body an agent
// receives has the same shape across every AgentAdmit SDK.
//
// EnrollmentRequired (1.15.0) is the hosted service's statement that this
// user has no passkey on file for the app yet, so the link alone cannot be
// used: the app has to open the confirmation for its signed-in user with
// Client.CreateOwnerLink. It is nil when the hosted service did not state it
// (or sent anything other than a JSON boolean) and is then left out of the
// 403 body.
type ActionConfirmation struct {
	ActionSessionID    string  `json:"action_session_id"`
	ActionSessionURL   string  `json:"action_session_url"`
	EnrollmentRequired *bool   `json:"enrollment_required,omitempty"`
	ExpiresAt          string  `json:"expires_at"`
	Scope              string  `json:"scope"`
	Method             *string `json:"method"`
	Endpoint           *string `json:"endpoint"`
	RequestDigest      *string `json:"request_digest"`
	Summary            *string `json:"summary"`
	// Amount, Currency and Payee (1.17.0) are set only when the hosted block
	// has them as JSON strings, and left out of the 403 body otherwise, so
	// the body of an action without money is unchanged.
	Amount   *string `json:"amount,omitempty"`
	Currency *string `json:"currency,omitempty"`
	Payee    *string `json:"payee,omitempty"`
}

// ActionConfirmationConsumed reports that THIS call was accepted because the
// hosted service consumed a human confirmation for exactly this action. It is
// present on TokenInfo only when the wire block is strictly a string session
// id with consumed: true; anything else is dropped. Apps that run their own
// transaction step-up can treat it as that confirmation instead of asking the
// human twice.
type ActionConfirmationConsumed struct {
	ActionSessionID string `json:"action_session_id"`
	Consumed        bool   `json:"consumed"`
}

// ConfirmationRequiredError is the typed refusal for confirmation_required:
// the scope is granted, but this call needs a fresh human confirmation. It
// wraps the standard *AgentAdmitError (Code ErrCodeCallRefused, VerifyError
// "confirmation_required"), so errors.As still finds *AgentAdmitError and
// existing middleware keeps mapping it to 403; custom gates can match this
// type directly to relay the link:
//
//	var confErr *agentadmit.ConfirmationRequiredError
//	if errors.As(err, &confErr) {
//	    link := confErr.Confirmation.ActionSessionURL
//	}
//
// Confirmation and AttestationStatus are promoted from the embedded error.
// It is only returned when the hosted confirmation block parsed strictly; a
// malformed block fails closed as a plain refusal with no link.
type ConfirmationRequiredError struct {
	*AgentAdmitError
}

// Unwrap exposes the embedded *AgentAdmitError to errors.As / errors.Is.
func (e *ConfirmationRequiredError) Unwrap() error {
	if e == nil || e.AgentAdmitError == nil {
		return nil // a literal nil, never a typed nil *AgentAdmitError
	}
	return e.AgentAdmitError
}

// IsConfirmationRequired reports whether err is a confirm-each-time refusal
// carrying a staged confirmation ceremony.
func IsConfirmationRequired(err error) bool {
	var confErr *ConfirmationRequiredError
	return errors.As(err, &confErr)
}

// ConfirmationDeclinedError is the typed confirmation_declined refusal
// (1.12.0): the user declined exactly this action on the hosted page and the
// hold still runs. It wraps the *AgentAdmitError (Code ErrCodeCallRefused,
// VerifyError "confirmation_declined") so existing errors.As gates keep
// working; Declined is the strictly parsed block. Only produced when the
// block parsed; a malformed block stays a plain refusal with no block.
type ConfirmationDeclinedError struct {
	*AgentAdmitError
}

// Unwrap exposes the embedded *AgentAdmitError to errors.As / errors.Is.
func (e *ConfirmationDeclinedError) Unwrap() error {
	if e == nil || e.AgentAdmitError == nil {
		return nil // a literal nil, never a typed nil *AgentAdmitError
	}
	return e.AgentAdmitError
}

// IsConfirmationDeclined reports whether err is a confirm-each-time refusal
// carrying the user's decline for this exact action.
func IsConfirmationDeclined(err error) bool {
	var declErr *ConfirmationDeclinedError
	return errors.As(err, &declErr)
}

// ScopeOptions configures a confirm-each-time route. The zero value behaves
// exactly like the plain middleware: the attestation header is still
// forwarded, but no body digest or summary is computed.
type ScopeOptions struct {
	// ActionSummary returns the plain-language description of THIS action for
	// the human ("Pay Alex $50"), given the inbound request and its raw body
	// bytes (nil when there is no body). Return "" to omit the summary.
	//
	// Setting it opts the route into confirm-each-time telemetry: the
	// middleware reads the request body once (re-buffering it so the handler
	// still reads it in full), sends "sha256:<hex>" over those exact bytes as
	// the request digest, and sends the summary, trimmed and capped at 200
	// characters. The summary is shown as the headline of the hosted
	// confirmation page and committed into the passkey signature; AgentAdmit
	// does not verify it against the request.
	ActionSummary func(r *http.Request, body []byte) string

	// ActionMoney (1.17.0) returns the amount, currency and optional payee of
	// THIS action, given the inbound request and its raw body bytes. The
	// hosted confirmation page shows them in a block of their own above the
	// summary, and they are part of what the person's passkey signs. The
	// amount is the one the app reports.
	//
	// Return (nil, nil) for an action without money. A returned error, a
	// panic, incomplete money (empty Amount or Currency) or a value that is
	// not valid UTF-8 fails the call with *ActionMoneyOptionError (middleware:
	// HTTP 500 server_error, nothing sent to verify), never a call without
	// the money. The values are sent exactly as returned. Setting it also
	// reads the body once (re-buffered for the handler) and sends its digest,
	// as ActionSummary does; a body that cannot be read fails the call.
	ActionMoney func(r *http.Request, body []byte) (*ActionMoney, error)

	// MaxBodyBytes (1.17.0) is the largest request body read on a route with
	// ActionSummary or ActionMoney; zero or less means
	// DefaultMaxActionBodyBytes (10 MiB). The body is read before the agent's
	// token is checked, so a larger body is refused before it is buffered:
	// the call fails with *RequestTooLargeError (every middleware: HTTP 413
	// request_too_large), no callback is called and the handler is not run.
	// Routes without ActionSummary or ActionMoney do not read the body and
	// are not limited.
	MaxBodyBytes int64

	// ReportOutcome enables the post-handler outcome hook. When true, the
	// middleware reports only after the app handler returns with a valid HTTP
	// status and the request context was not canceled. Aborted responses are
	// left unreported; use ReportOutcome directly if your app must record
	// OutcomeUnknown.
	ReportOutcome bool
}

// RequestDigest returns "sha256:<hex>" over the raw request body bytes, or ""
// for an empty body (the digest is then omitted from the verify call). The
// agent's retry re-sends the same bytes, so the confirmation covers the exact
// payload and not merely the route.
func RequestDigest(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ActionAttestation returns the trimmed X-AgentAdmit-Action-Attestation
// header value from an inbound request (first value when repeated, capped at
// 120 characters), or "" when absent. Middleware forwards it automatically.
func ActionAttestation(r *http.Request) string {
	if r == nil || r.Header == nil {
		return ""
	}
	values := r.Header.Values(ActionAttestationHeader)
	if len(values) == 0 {
		return ""
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		return ""
	}
	return truncateRunes(value, maxActionAttestationChars)
}

// RequestTelemetryWithOptions is RequestTelemetry plus the confirm-each-time
// fields from opts. When opts.ActionSummary or opts.ActionMoney is set it
// reads r.Body, restores it so the downstream handler reads the same bytes,
// and carries the request digest, the summary and the money on the verify
// call. Each callback gets its own copy of the body bytes and of the request
// (with a reader over that copy), so a callback that changes its bytes or
// reads its request body changes neither the digest, the other callback's
// input nor what the handler reads. The attestation header is forwarded
// either way (RequestTelemetry already does that).
//
// Returns nil for a nil request, except when opts.ActionMoney is set: then it
// returns telemetry carrying an *ActionMoneyOptionError (reason no_request),
// which validation returns before any request, so the call cannot go out
// without the money. A failed ActionMoney option is carried the same way.
func RequestTelemetryWithOptions(r *http.Request, opts ScopeOptions, requiredScopes ...string) *VerifyTelemetry {
	tel := RequestTelemetry(r, requiredScopes...)
	if tel == nil {
		if opts.ActionMoney != nil {
			// A money function with no request to call it on: the call fails
			// at validation instead of going out without the money.
			return &VerifyTelemetry{optionErr: newActionMoneyOptionError(ActionMoneyReasonNoRequest, nil)}
		}
		return tel
	}
	if opts.ActionSummary == nil && opts.ActionMoney == nil {
		return tel
	}
	limit := opts.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxActionBodyBytes
	}
	body, readErr := readAndRestoreBodyLimited(r, limit)
	// The SDK's own size refusal is returned as is; an error a custom body
	// reader wraps is a read error like any other.
	if tooLarge, ok := readErr.(*RequestTooLargeError); ok {
		// Fail closed: no digest, no callback, and the handler (which the
		// middleware does not run) gets no prefix of the body.
		tel.optionErr = tooLarge
		return tel
	}
	if readErr != nil {
		// A body cut short (an upstream http.MaxBytesReader, a dropped
		// connection) never reaches the callbacks, the verify call or the
		// handler as if it were whole.
		if opts.ActionMoney != nil {
			tel.optionErr = newActionMoneyOptionError(ActionMoneyReasonNoBody, readErr)
		} else {
			tel.optionErr = &RequestBodyUnreadableError{AgentAdmitError: newError(ErrCodeRequestBodyUnreadable, requestBodyUnreadableMessage, readErr)}
		}
		return tel
	}
	tel.RequestDigest = RequestDigest(body)
	// The handler's reader is restored over the private bytes again after the
	// callbacks, whatever they did.
	defer func() {
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
	}()
	if opts.ActionSummary != nil {
		withCallbackInput(r, body, func(cr *http.Request, cb []byte) {
			if summary := strings.TrimSpace(safeActionSummary(opts.ActionSummary, cr, cb)); summary != "" {
				tel.ActionSummary = truncateRunes(summary, maxActionSummaryChars)
			}
		})
	}
	if opts.ActionMoney != nil {
		var money *ActionMoney
		var failure *ActionMoneyOptionError
		withCallbackInput(r, body, func(cr *http.Request, cb []byte) {
			money, failure = readActionMoney(opts.ActionMoney, cr, cb)
		})
		if failure == nil {
			failure = checkActionMoney(money)
		}
		if failure != nil {
			tel.optionErr = failure
			return tel
		}
		tel.ActionMoney = money
	}
	return tel
}

// safeActionSummary keeps app-supplied display telemetry from taking the
// endpoint down. The hosted service still enforces the scope and confirmation
// policy without a summary, so omitting a callback that panicked weakens
// nothing. This matches the Node, Python, Java, PHP, and Ruby adapters.
func safeActionSummary(summary func(*http.Request, []byte) string, r *http.Request, body []byte) (value string) {
	defer func() {
		if recover() != nil {
			value = ""
		}
	}()
	return summary(r, body)
}

// readAndRestoreBody reads the whole request body and puts it back on the
// request, so computing the digest never costs the handler its body. Returns
// nil when there is no body or it could not be read (no digest is then sent —
// the hosted service refuses the call rather than confirming a payload the
// SDK could not see).
func readAndRestoreBody(r *http.Request) []byte {
	raw, _ := readAndRestoreBodyErr(r)
	return raw
}

// withCallbackInput gives an app callback its own copy of the body bytes
// (one copy: the callback's slice and its request's reader share it) and a
// shallow clone of the request whose body reads that copy (1.17.0). A
// multipart form the callback parses on its clone (ParseMultipartForm,
// FormValue, FormFile) can spill file parts to temporary files that net/http
// would never clean (it cleans only the server's own request): such a form is
// removed when the callback returns, also after an error or a recovered
// panic. A form the request already had is inherited, belongs to the server
// request and is left alone.
func withCallbackInput(r *http.Request, body []byte, fn func(cr *http.Request, cb []byte)) {
	var own []byte
	if body != nil {
		own = append([]byte(nil), body...)
	}
	inherited := r.MultipartForm != nil
	cr := r.Clone(r.Context())
	if own != nil {
		cr.Body = io.NopCloser(bytes.NewReader(own))
	} else {
		cr.Body = http.NoBody
	}
	defer func() {
		if !inherited && cr.MultipartForm != nil {
			_ = cr.MultipartForm.RemoveAll()
		}
	}()
	fn(cr, own)
}

// readAndRestoreBodyErr is readAndRestoreBody that also reports a read error
// (1.17.0: a money route whose body cannot be read fails the call).
func readAndRestoreBodyErr(r *http.Request) ([]byte, error) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	raw, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// readAndRestoreBodyLimited reads at most limit bytes of the body (1.17.0).
// A declared Content-Length over the limit is refused without reading; a
// body that turns out longer is refused after limit+1 bytes. On refusal the
// request's body is replaced by a reader that returns the same
// *RequestTooLargeError, so nothing downstream reads a prefix of it. A body
// shorter than a declared Content-Length (already read by an earlier
// middleware, or cut short) is a read error, never an empty or partial body.
func readAndRestoreBodyLimited(r *http.Request, limit int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		if r.ContentLength > 0 {
			// A declared body that is not there (taken by someone else).
			return nil, errBodyShort
		}
		return nil, nil
	}
	if r.ContentLength > limit {
		_ = r.Body.Close()
		tooLarge := newRequestTooLargeError(limit)
		r.Body = io.NopCloser(errReader{tooLarge})
		return nil, tooLarge
	}
	// One byte past the limit tells "longer" from "exactly the limit"; at
	// math.MaxInt64 no body can be longer, and limit+1 would wrap.
	lookahead := limit
	if limit < math.MaxInt64 {
		lookahead = limit + 1
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, lookahead))
	_ = r.Body.Close()
	var upstream *http.MaxBytesError
	if int64(len(raw)) > limit || errors.As(err, &upstream) {
		tooLarge := newRequestTooLargeError(limit)
		if upstream != nil {
			tooLarge.Limit = upstream.Limit
		}
		r.Body = io.NopCloser(errReader{tooLarge})
		return nil, tooLarge
	}
	if err == nil && r.ContentLength > 0 && int64(len(raw)) != r.ContentLength {
		// A clean end before the declared length: an earlier reader (a
		// middleware that called ParseForm or ParseMultipartForm) took the
		// body, or it was cut short. The digest would bind what is left, not
		// the request.
		err = errBodyShort
	}
	if err != nil {
		// No prefix is installed: whoever reads the body sees the error.
		r.Body = io.NopCloser(errReader{err})
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	return raw, nil
}

// errBodyShort is the read error for a body shorter than its declared
// Content-Length (1.17.0).
var errBodyShort = errors.New("request body shorter than its Content-Length (already read, or cut short)")

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// ActionConfirmationFromContext returns the confirmation the hosted service
// consumed for this call, as stored by middleware, or nil when this call did
// not consume one.
func ActionConfirmationFromContext(ctx context.Context) *ActionConfirmationConsumed {
	if info := TokenFromContext(ctx); info != nil {
		return info.ActionConfirmation
	}
	return nil
}

// ---------------------------------------------------------------------------
// Wire parsing (strict)
// ---------------------------------------------------------------------------

// parseActionConfirmation returns a strictly typed copy of the wire
// confirmation block, or nil. The four identity fields must be strings;
// method/endpoint/request_digest/summary are nullable strings and anything
// else becomes nil. A block that does not parse is dropped entirely, and the
// refusal falls back to the generic fail-closed 403 with no link.
func parseActionConfirmation(raw json.RawMessage) *ActionConfirmation {
	if len(raw) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil
	}
	id, okID := rawString(fields["action_session_id"])
	url, okURL := rawString(fields["action_session_url"])
	expires, okExpires := rawString(fields["expires_at"])
	scope, okScope := rawString(fields["scope"])
	if !okID || !okURL || !okExpires || !okScope {
		return nil
	}
	return &ActionConfirmation{
		ActionSessionID:    id,
		ActionSessionURL:   url,
		EnrollmentRequired: strictBool(fields["enrollment_required"]),
		ExpiresAt:          expires,
		Scope:              scope,
		Method:             nullableString(fields["method"]),
		Endpoint:           nullableString(fields["endpoint"]),
		RequestDigest:      nullableString(fields["request_digest"]),
		Summary:            nullableString(fields["summary"]),
		Amount:             nullableString(fields["amount"]),
		Currency:           nullableString(fields["currency"]),
		Payee:              nullableString(fields["payee"]),
	}
}

// parseActionDecline returns the strictly typed declined block from a
// confirmation_declined refusal, or nil. Strict on the four identifying
// fields (all must be JSON strings); the four binding fields are nullable.
func parseActionDecline(raw json.RawMessage) *ActionDecline {
	if len(raw) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil
	}
	id, okID := rawString(fields["action_session_id"])
	declinedAt, okDeclined := rawString(fields["declined_at"])
	holdUntil, okHold := rawString(fields["hold_until"])
	scope, okScope := rawString(fields["scope"])
	if !okID || !okDeclined || !okHold || !okScope {
		return nil
	}
	return &ActionDecline{
		ActionSessionID: id,
		DeclinedAt:      declinedAt,
		HoldUntil:       holdUntil,
		Scope:           scope,
		Method:          nullableString(fields["method"]),
		Endpoint:        nullableString(fields["endpoint"]),
		RequestDigest:   nullableString(fields["request_digest"]),
		Summary:         nullableString(fields["summary"]),
		Amount:          nullableString(fields["amount"]),
		Currency:        nullableString(fields["currency"]),
		Payee:           nullableString(fields["payee"]),
	}
}

// parseActionConfirmationConsumed returns the consumed-confirmation block
// from an ACCEPTED verify response, or nil. Strict: a string session id and
// consumed exactly true, else absent.
func parseActionConfirmationConsumed(raw json.RawMessage) *ActionConfirmationConsumed {
	if len(raw) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil
	}
	id, ok := rawString(fields["action_session_id"])
	if !ok || id == "" {
		return nil
	}
	var consumed bool
	if err := json.Unmarshal(fields["consumed"], &consumed); err != nil || !consumed {
		return nil
	}
	return &ActionConfirmationConsumed{ActionSessionID: id, Consumed: true}
}

// rawString decodes a JSON string, reporting whether the value was present
// and actually a string.
func rawString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	// Unmarshalling JSON null directly into a string succeeds and leaves the
	// zero value, which would incorrectly turn a nullable wire field into an
	// empty string. Decode generically first so only an actual JSON string is
	// accepted.
	var value interface{}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	s, ok := value.(string)
	return s, ok
}

// strictBool decodes a JSON boolean; anything else (absent, null, a string,
// a number, an object, an array) is nil, never coerced.
func strictBool(raw json.RawMessage) *bool {
	if len(raw) == 0 {
		return nil
	}
	var value interface{}
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	b, ok := value.(bool)
	if !ok {
		return nil
	}
	return &b
}

// nullableString decodes a nullable JSON string; anything else is nil.
func nullableString(raw json.RawMessage) *string {
	s, ok := rawString(raw)
	if !ok {
		return nil
	}
	return &s
}
