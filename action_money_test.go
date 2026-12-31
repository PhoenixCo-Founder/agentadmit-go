package agentadmit

// Amount, currency and payee (1.17.0). The SDK must send the app's money
// exactly as given, fail the call (never send it without the money) when the
// app's option fails or the money is incomplete or cannot be sent unchanged,
// type the hosted 400 invalid_fields as the app's error (500, not 401), and
// carry the three members on the confirmation and declined blocks only when
// the hosted service sent them as strings.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type scriptedReply struct {
	status int
	body   string
}

// newScriptedClient answers the verify calls in order (the last reply
// repeats) and records every request body as raw bytes.
func newScriptedClient(t *testing.T, replies []scriptedReply, captured *[][]byte, maxRetries int) *Client {
	t.Helper()
	var n atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		*captured = append(*captured, raw)
		i := int(n.Add(1)) - 1
		if i >= len(replies) {
			i = len(replies) - 1
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(replies[i].status)
		_, _ = w.Write([]byte(replies[i].body))
	}))
	t.Cleanup(server.Close)
	client, err := New(Config{APIKey: "aa_test_dummy", VerifyURL: server.URL, APIURL: server.URL, MaxRetries: maxRetries})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.sleep = func(context.Context, time.Duration) error { return nil }
	return client
}

const moneyOKResponse = `{"active":true,"scopes":["write:payments"],"app_id":"app_1","user_id":"user_1"}`

func strp(s string) *string { return &s }

func moneyOf(amount, currency string, payee *string) func(*http.Request, []byte) (*ActionMoney, error) {
	return func(*http.Request, []byte) (*ActionMoney, error) {
		return &ActionMoney{Amount: amount, Currency: currency, Payee: payee}, nil
	}
}

func payRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer ag_at_tok")
	return req
}

func decodeMap(t *testing.T, raw []byte) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, raw)
	}
	return m
}

func TestActionMoney_SentExactlyAsGivenWithDigestAndBodyKept(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	var invoked bool
	var seen string
	// No summary: money alone still reads the body and sends its digest.
	handler := client.MiddlewareWithOptions(ScopeOptions{ActionMoney: moneyOf(" 50.00", "usd", strp(" Alex Rivera "))}, "write:payments")(echoBodyHandler(&invoked, &seen))
	payload := `{"trainer":"alex"}`
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, payRequest(payload))
	if rec.Code != 200 || !invoked || seen != payload {
		t.Fatalf("status=%d invoked=%v seen=%q", rec.Code, invoked, seen)
	}
	body := decodeMap(t, captured[0])
	if body["action_amount"] != " 50.00" || body["action_currency"] != "usd" || body["action_payee"] != " Alex Rivera " {
		t.Errorf("money not sent as given: %v", body)
	}
	if body["request_digest"] != sha256Of(payload) {
		t.Errorf("request_digest = %v", body["request_digest"])
	}
	if _, ok := body["action_summary"]; ok {
		t.Errorf("summary sent without a summary option: %v", body)
	}
}

func TestActionMoney_NilPayeeLeftOutEmptyPayeeSent(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	for _, payee := range []*string{nil, strp("")} {
		h := client.MiddlewareWithOptions(ScopeOptions{ActionMoney: moneyOf("5000", "JPY", payee)}, "write:payments")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		h.ServeHTTP(httptest.NewRecorder(), payRequest(`{}`))
	}
	if _, ok := decodeMap(t, captured[0])["action_payee"]; ok {
		t.Errorf("nil payee was sent: %s", captured[0])
	}
	if v, ok := decodeMap(t, captured[1])["action_payee"]; !ok || v != "" {
		t.Errorf("empty payee not sent as given: %s", captured[1])
	}
}

func TestActionMoney_NoMoneyIsUnchanged(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	opts := ScopeOptions{ActionSummary: paySummary, ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) { return nil, nil }}
	rec := httptest.NewRecorder()
	client.MiddlewareWithOptions(opts, "write:payments")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).ServeHTTP(rec, payRequest(`{"trainer":"alex"}`))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	body := decodeMap(t, captured[0])
	for _, k := range []string{"action_amount", "action_currency", "action_payee"} {
		if _, ok := body[k]; ok {
			t.Errorf("%s sent for an action without money: %v", k, body)
		}
	}
	if body["action_summary"] != "Pay alex $50" {
		t.Errorf("summary regressed: %v", body)
	}
}

// Every way the app's money can fail stops the call before verify, with a
// fixed message that holds nothing from the app's own error.
func TestActionMoney_FailuresStopBeforeVerify(t *testing.T) {
	cases := map[string]struct {
		fn     func(*http.Request, []byte) (*ActionMoney, error)
		reason string
	}{
		"error": {func(*http.Request, []byte) (*ActionMoney, error) {
			return nil, errors.New("invoice INV-SECRET-42 not found")
		}, ActionMoneyReasonError},
		"error and value": {func(*http.Request, []byte) (*ActionMoney, error) {
			return &ActionMoney{Amount: "1.00", Currency: "USD"}, errors.New("INV-SECRET-42")
		}, ActionMoneyReasonError},
		"panic":           {func(*http.Request, []byte) (*ActionMoney, error) { panic("customer INV-SECRET-42") }, ActionMoneyReasonPanic},
		"no amount":       {moneyOf("", "USD", nil), ActionMoneyReasonMissing},
		"no currency":     {moneyOf("50.00", "", strp("Alex")), ActionMoneyReasonMissing},
		"bad amount utf8": {moneyOf("50.0\xff", "USD", nil), ActionMoneyReasonBadValue},
		"bad payee utf8":  {moneyOf("50.00", "USD", strp("Al\xc3")), ActionMoneyReasonBadValue},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var captured [][]byte
			client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
			var invoked bool
			var seen string
			for variant, mw := range map[string]func(ScopeOptions, ...string) func(http.Handler) http.Handler{
				"Middleware": client.MiddlewareWithOptions, "RequireAgent": client.RequireAgentMiddlewareWithOptions,
			} {
				rec := httptest.NewRecorder()
				mw(ScopeOptions{ActionSummary: paySummary, ActionMoney: tc.fn}, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, payRequest(`{"trainer":"alex"}`))
				if rec.Code != http.StatusInternalServerError {
					t.Fatalf("%s: status = %d, want 500: %s", variant, rec.Code, rec.Body.String())
				}
				body := decodeMap(t, rec.Body.Bytes())
				if body["error"] != "server_error" || body["error_description"] != actionMoneyMessages[tc.reason] {
					t.Errorf("%s: body = %v", variant, body)
				}
				if strings.Contains(rec.Body.String(), "SECRET") {
					t.Errorf("%s: the app's error text reached the agent: %s", variant, rec.Body.String())
				}
			}
			if invoked || len(captured) != 0 {
				t.Errorf("handler ran (%v) or verify was called (%d)", invoked, len(captured))
			}
			// The typed error, with the app's error kept on Cause.
			_, err := client.ValidateContextWithTelemetry(context.Background(), "ag_at_tok", nil,
				RequestTelemetryWithOptions(payRequest(`{}`), ScopeOptions{ActionMoney: tc.fn}))
			var moneyErr *ActionMoneyOptionError
			if !errors.As(err, &moneyErr) || moneyErr.Reason != tc.reason {
				t.Fatalf("err = %v, want ActionMoneyOptionError %s", err, tc.reason)
			}
			if (tc.reason == ActionMoneyReasonError || tc.reason == ActionMoneyReasonPanic) && (moneyErr.Cause == nil || !strings.Contains(moneyErr.Cause.Error(), "SECRET")) {
				t.Errorf("app error not kept on Cause: %v", moneyErr.Cause)
			}
			if IsInvalidToken(err) {
				t.Error("an app money failure reads as an invalid token")
			}
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestActionMoney_UnreadableBodyFailsTheCall(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	called := false
	fn := func(*http.Request, []byte) (*ActionMoney, error) {
		called = true
		return &ActionMoney{Amount: "1.00", Currency: "USD"}, nil
	}
	req := httptest.NewRequest(http.MethodPost, "/api/payments", io.NopCloser(failingReader{}))
	req.Header.Set("Authorization", "Bearer ag_at_tok")
	rec := httptest.NewRecorder()
	client.MiddlewareWithOptions(ScopeOptions{ActionMoney: fn}, "write:payments")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler ran") })).ServeHTTP(rec, req)
	if rec.Code != 500 || called || len(captured) != 0 {
		t.Fatalf("status=%d called=%v verify=%d", rec.Code, called, len(captured))
	}
	if decodeMap(t, rec.Body.Bytes())["error_description"] != actionMoneyMessages[ActionMoneyReasonNoBody] {
		t.Errorf("body = %s", rec.Body.String())
	}
}

func TestActionMoney_NoRequestFailsTheCall(t *testing.T) {
	tel := RequestTelemetryWithOptions(nil, ScopeOptions{ActionMoney: moneyOf("1.00", "USD", nil)})
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	_, err := client.ValidateWithTelemetry("ag_at_tok", nil, tel)
	var moneyErr *ActionMoneyOptionError
	if !errors.As(err, &moneyErr) || moneyErr.Reason != ActionMoneyReasonNoRequest || len(captured) != 0 {
		t.Fatalf("err = %v, verify calls = %d", err, len(captured))
	}
	if RequestTelemetryWithOptions(nil, ScopeOptions{ActionSummary: paySummary}) != nil {
		t.Error("nil request without money must still give nil telemetry")
	}
}

// The function is called once, its value copied, and the same bytes go out
// on every 429 retry even if the app changes its own struct afterwards.
func TestActionMoney_ReadOnceSameBodyOnEveryRetry(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{429, `{}`}, {429, `{}`}, {200, moneyOKResponse}}, &captured, 3)
	calls := 0
	shared := &ActionMoney{Amount: "50.00", Currency: "USD", Payee: strp("Alex")}
	fn := func(*http.Request, []byte) (*ActionMoney, error) { calls++; return shared, nil }
	tel := RequestTelemetryWithOptions(payRequest(`{}`), ScopeOptions{ActionMoney: fn}, "write:payments")
	shared.Amount = "9999.00"
	*shared.Payee = "Mallory"
	if _, err := client.ValidateWithTelemetry("ag_at_tok", []string{"write:payments"}, tel); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if calls != 1 || len(captured) != 3 {
		t.Fatalf("calls=%d verify=%d", calls, len(captured))
	}
	for i, raw := range captured {
		if string(raw) != string(captured[0]) {
			t.Errorf("retry %d body differs: %s vs %s", i, raw, captured[0])
		}
	}
	body := decodeMap(t, captured[0])
	if body["action_amount"] != "50.00" || body["action_payee"] != "Alex" {
		t.Errorf("sent the app's later value: %v", body)
	}
}

// A direct caller sets VerifyTelemetry.ActionMoney: a plain value applies
// without a request, and the same wire boundary refuses bad money.
func TestActionMoney_DirectTelemetry(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	money := &ActionMoney{Amount: "1.250", Currency: "KWD", Payee: strp("Fatima")}
	if _, err := client.ValidateWithTelemetry("ag_at_tok", nil, &VerifyTelemetry{ActionMoney: money}); err != nil {
		t.Fatalf("validate: %v", err)
	}
	body := decodeMap(t, captured[0])
	if body["action_amount"] != "1.250" || body["action_currency"] != "KWD" || body["action_payee"] != "Fatima" {
		t.Errorf("direct money not sent: %v", body)
	}
	for _, bad := range []*ActionMoney{{Amount: "1.00"}, {Currency: "USD"}, {Amount: "1\xff", Currency: "USD"}} {
		_, err := client.ValidateWithTelemetry("ag_at_tok", nil, &VerifyTelemetry{ActionMoney: bad})
		var moneyErr *ActionMoneyOptionError
		if !errors.As(err, &moneyErr) {
			t.Errorf("bad money %+v: err = %v", bad, err)
		}
	}
	if len(captured) != 1 {
		t.Errorf("bad money reached verify: %d calls", len(captured))
	}
}

func TestActionMoney_HostedInvalidFieldsIsTheAppsError(t *testing.T) {
	rejected := `{"error":"invalid_request","error_description":"action_amount must have exactly 2 decimals for USD","invalid_fields":["action_amount"]}`
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{400, rejected}}, &captured, 0)
	_, err := client.ValidateWithTelemetry("ag_at_tok", nil, &VerifyTelemetry{ActionMoney: &ActionMoney{Amount: "50", Currency: "USD"}})
	var fieldsErr *ActionFieldsRejectedError
	if !errors.As(err, &fieldsErr) {
		t.Fatalf("err = %v, want ActionFieldsRejectedError", err)
	}
	if len(fieldsErr.InvalidFields) != 1 || fieldsErr.InvalidFields[0] != "action_amount" || !strings.Contains(fieldsErr.Description, "decimals") {
		t.Errorf("fields error = %+v", fieldsErr)
	}
	if IsInvalidToken(err) {
		t.Error("invalid_fields reads as an invalid token")
	}
	rec := httptest.NewRecorder()
	client.MiddlewareWithOptions(ScopeOptions{ActionMoney: moneyOf("50", "USD", nil)}, "write:payments")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler ran") })).ServeHTTP(rec, payRequest(`{}`))
	if rec.Code != 500 {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := decodeMap(t, rec.Body.Bytes())
	if body["error"] != "server_error" || body["error_description"] != "The authorization service refused action field(s) action_amount" {
		t.Errorf("body = %v, want the fixed words and the field name only", body)
	}
}

// A custom error handler can hand over an error the SDK did not build.
func TestActionFieldErrorPayload_ZeroValueAndTypedNil(t *testing.T) {
	for name, err := range map[string]error{
		"money zero value":  &ActionMoneyOptionError{},
		"money typed nil":   (*ActionMoneyOptionError)(nil),
		"fields zero value": &ActionFieldsRejectedError{},
		"fields typed nil":  (*ActionFieldsRejectedError)(nil),
	} {
		payload := ActionFieldErrorPayload(err)
		if text, _ := payload["error_description"].(string); payload["error"] != "server_error" || text == "" {
			t.Errorf("%s: payload = %v", name, payload)
		}
	}
}

// The hosted limit counts UTF-16 code units; the cut is between characters.
func TestActionSummary_CutInTheHostedUnit(t *testing.T) {
	a, emoji := strings.Repeat("a", 199), "\U0001F600"
	for name, c := range map[string][2]string{
		"an emoji across the boundary":  {a + emoji + "z", a},
		"an emoji that ends at the cut": {a[1:] + emoji + "z", a[1:] + emoji},
		"emoji only":                    {strings.Repeat(emoji, 150), strings.Repeat(emoji, 100)},
		"accents only":                  {strings.Repeat("\u00e9", 201), strings.Repeat("\u00e9", 200)},
		"a space at the cut":            {a + " next", a},
		"short text":                    {"  Pay invoice 1042  ", "Pay invoice 1042"},
	} {
		if got := capSummary(c[0]); got != c[1] || capSummary(got) != got {
			t.Errorf("%s: capSummary = %q, want %q", name, got, c[1])
		}
		var captured [][]byte
		client := newScriptedClient(t, []scriptedReply{{400, `{}`}, {400, `{}`}}, &captured, 0)
		_, _ = client.ValidateWithTelemetry("ag_at_tok", nil, &VerifyTelemetry{ActionSummary: c[0]})
		opts := ScopeOptions{ActionSummary: func(*http.Request, []byte) string { return c[0] }}
		client.MiddlewareWithOptions(opts, "write:payments")(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), payRequest(`{}`))
		if len(captured) != 2 {
			t.Fatalf("%s: %d verify calls, want 2", name, len(captured))
		}
		for _, sent := range captured {
			if got := decodeMap(t, sent)["action_summary"]; got != c[1] {
				t.Errorf("%s: sent %q, want %q", name, got, c[1])
			}
		}
	}
}

// Any other 400 keeps the earlier path (401 invalid_token).
func TestActionMoney_Other400sUnchanged(t *testing.T) {
	for _, reply := range []string{
		`not json`, `null`, `{}`,
		`{"error":"invalid_request"}`,
		`{"error":"invalid_request","invalid_fields":[]}`,
		`{"error":"invalid_request","invalid_fields":["token"]}`,
		`{"error":"invalid_request","invalid_fields":["action_amount",3]}`,
		`{"error":"invalid_request","invalid_fields":"action_amount"}`,
		`{"error":"other","invalid_fields":["action_amount"]}`,
	} {
		var captured [][]byte
		client := newScriptedClient(t, []scriptedReply{{400, reply}}, &captured, 0)
		_, err := client.ValidateWithTelemetry("ag_at_tok", nil, nil)
		var fieldsErr *ActionFieldsRejectedError
		if errors.As(err, &fieldsErr) || !IsInvalidToken(err) {
			t.Errorf("reply %s: err = %v, want the plain invalid-token error", reply, err)
		}
	}
}

const moneyConfirmationResponse = `{"active":true,"error":"confirmation_required","confirmation":{
  "action_session_id":"asess_abc","action_session_url":"https://agentadmit.com/confirm/action/asess_abc",
  "expires_at":"e","scope":"write:payments","method":"POST","endpoint":"/api/payments",
  "request_digest":null,"summary":null,%s}}`

const moneyDeclinedResponse = `{"active":true,"error":"confirmation_declined","declined":{
  "action_session_id":"asess_abc","declined_at":"d","hold_until":"h","scope":"write:payments",
  "method":"POST","endpoint":"/api/payments","request_digest":null,"summary":null,%s}}`

func refusalBlock(t *testing.T, response, key string) map[string]interface{} {
	t.Helper()
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, response}}, &captured, 0)
	rec := httptest.NewRecorder()
	client.MiddlewareWithOptions(ScopeOptions{}, "write:payments")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler ran") })).ServeHTTP(rec, payRequest(`{}`))
	if rec.Code != 403 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	block, _ := decodeMap(t, rec.Body.Bytes())[key].(map[string]interface{})
	if block == nil {
		t.Fatalf("no %s block: %s", key, rec.Body.String())
	}
	return block
}

func TestActionMoney_RefusalBlocksCarryStringMembersOnly(t *testing.T) {
	for _, tc := range []struct{ response, key string }{{moneyConfirmationResponse, "confirmation"}, {moneyDeclinedResponse, "declined"}} {
		with := refusalBlock(t, strings.Replace(tc.response, "%s", `"amount":"50.00","currency":"USD","payee":"Alex Rivera"`, 1), tc.key)
		if with["amount"] != "50.00" || with["currency"] != "USD" || with["payee"] != "Alex Rivera" {
			t.Errorf("%s: money members = %v", tc.key, with)
		}
		// Without money, or with members that are not strings, the block has
		// no money keys at all, and the older nullable members stay null.
		for _, members := range []string{`"x":1`, `"amount":50,"currency":null,"payee":{"n":"Alex"}`} {
			block := refusalBlock(t, strings.Replace(tc.response, "%s", members, 1), tc.key)
			for _, k := range []string{"amount", "currency", "payee"} {
				if _, ok := block[k]; ok {
					t.Errorf("%s with %s: %s present: %v", tc.key, members, k, block)
				}
			}
			if v, ok := block["summary"]; !ok || v != nil {
				t.Errorf("%s: summary should stay null: %v", tc.key, block)
			}
		}
		if _, err := json.Marshal(ActionConfirmation{}); err != nil {
			t.Fatal(err)
		}
	}
	// Typed access for custom gates.
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, strings.Replace(moneyConfirmationResponse, "%s", `"amount":"5000","currency":"JPY"`, 1)}}, &captured, 0)
	_, err := client.ValidateWithTelemetry("ag_at_tok", nil, nil)
	var confErr *ConfirmationRequiredError
	if !errors.As(err, &confErr) || confErr.Confirmation.Amount == nil || *confErr.Confirmation.Amount != "5000" || confErr.Confirmation.Payee != nil {
		t.Fatalf("typed confirmation = %v", err)
	}
}

// A callback that changes its bytes or reads its request body changes
// neither the digest, the other callback's input nor the handler's body.
func TestActionMoney_CallbacksGetTheirOwnBody(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	payload := `{"amount":"50.00"}`
	var summarySaw, moneySaw string
	opts := ScopeOptions{
		ActionSummary: func(r *http.Request, body []byte) string {
			summarySaw = string(body)
			for i := range body {
				body[i] = 'x'
			}
			_, _ = io.ReadAll(r.Body)
			return "Pay"
		},
		ActionMoney: func(r *http.Request, body []byte) (*ActionMoney, error) {
			moneySaw = string(body)
			streamed, _ := io.ReadAll(r.Body)
			if string(streamed) != payload {
				t.Errorf("money callback's request body = %q", streamed)
			}
			body[12] = '9'
			return &ActionMoney{Amount: "50.00", Currency: "USD"}, nil
		},
	}
	var invoked bool
	var seen string
	rec := httptest.NewRecorder()
	client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, payRequest(payload))
	if rec.Code != 200 || !invoked {
		t.Fatalf("status = %d", rec.Code)
	}
	if summarySaw != payload || moneySaw != payload {
		t.Errorf("callbacks saw %q / %q, want %q", summarySaw, moneySaw, payload)
	}
	if seen != payload {
		t.Errorf("handler read %q, want the original %q", seen, payload)
	}
	if decodeMap(t, captured[0])["request_digest"] != sha256Of(payload) {
		t.Errorf("digest is not of the original bytes")
	}
}

// Error() is fixed text; the app's error stays on Cause.
func TestActionMoneyOptionError_ErrorStringHoldsNoCause(t *testing.T) {
	tel := RequestTelemetryWithOptions(payRequest(`{}`), ScopeOptions{ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) {
		return nil, errors.New("customer INV-SECRET-42")
	}})
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	_, err := client.ValidateWithTelemetry("ag_at_tok", nil, tel)
	var moneyErr *ActionMoneyOptionError
	if !errors.As(err, &moneyErr) || moneyErr.Cause == nil || !strings.Contains(moneyErr.Cause.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(fmt.Sprintf("%v", err), "SECRET") {
		t.Errorf("Error() holds the app's error: %q", err.Error())
	}
}
