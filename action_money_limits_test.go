package agentadmit

// Go read 2 of #19 (1.17.0): the body is bounded before it is buffered, a
// multipart form a callback parses on its clone is removed when the callback
// returns, and the embedded *AgentAdmitError of an action-money failure does
// not print the app's error.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func multipartPayRequest(t *testing.T) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("invoice", "invoice.pdf")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(bytes.Repeat([]byte("x"), 4096))
	_ = mw.WriteField("amount", "50.00")
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/payments", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer ag_at_tok")
	return req
}

func tempEntries(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// A file part spilled to disk by a callback's own ParseMultipartForm is gone
// when the callback returns: after success, after an error, after a panic,
// for the summary and for the money callback.
func TestCallbackMultipartFormRemoved(t *testing.T) {
	var spillDir string
	var entered, spilled bool
	parse := func(r *http.Request) {
		entered = true
		if err := r.ParseMultipartForm(0); err != nil { // 0: every file part to disk
			t.Errorf("ParseMultipartForm: %v", err)
		}
		if entries, _ := os.ReadDir(spillDir); len(entries) > 0 {
			spilled = true
		}
	}
	cases := map[string]ScopeOptions{
		"summary":       {ActionSummary: func(r *http.Request, _ []byte) string { parse(r); return "Pay" }},
		"summary panic": {ActionSummary: func(r *http.Request, _ []byte) string { parse(r); panic("boom") }},
		"money ok": {ActionMoney: func(r *http.Request, _ []byte) (*ActionMoney, error) {
			parse(r)
			return &ActionMoney{Amount: "50.00", Currency: "USD"}, nil
		}},
		"money error": {ActionMoney: func(r *http.Request, _ []byte) (*ActionMoney, error) {
			parse(r)
			return nil, errors.New("no invoice")
		}},
		"money panic": {ActionMoney: func(r *http.Request, _ []byte) (*ActionMoney, error) { parse(r); panic("boom") }},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			setTempDir(t, dir)
			spillDir, entered, spilled = dir, false, false
			req := multipartPayRequest(t)
			_ = RequestTelemetryWithOptions(req, opts)
			if !entered || !spilled {
				t.Fatalf("callback entered=%v file spilled=%v", entered, spilled)
			}
			if n := tempEntries(t, dir); n != 0 {
				t.Errorf("%d temporary file(s) left after the callback", n)
			}
		})
	}
}

// A form the server request already parsed belongs to the server request:
// the SDK leaves its files alone. The body is restored after the parse (as
// a middleware that buffers would), so the callback really runs.
func TestCallbackInheritedMultipartFormKept(t *testing.T) {
	dir := t.TempDir()
	setTempDir(t, dir)
	req := multipartPayRequest(t)
	raw, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(raw))
	if err := req.ParseMultipartForm(0); err != nil {
		t.Fatal(err)
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	t.Cleanup(func() { _ = req.MultipartForm.RemoveAll() })
	if tempEntries(t, dir) == 0 {
		t.Fatal("setup: no file spilled")
	}
	ran := false
	tel := RequestTelemetryWithOptions(req, ScopeOptions{ActionSummary: func(r *http.Request, _ []byte) string {
		ran = true
		if f, _, err := r.FormFile("invoice"); err == nil {
			_ = f.Close()
		} else {
			t.Errorf("callback FormFile: %v", err)
		}
		return "Pay"
	}})
	if !ran || tel.optionErr != nil {
		t.Fatalf("callback ran=%v err=%v", ran, tel.optionErr)
	}
	f, err := req.MultipartForm.File["invoice"][0].Open()
	if err != nil {
		t.Fatalf("the server request's own form file was removed: %v", err)
	}
	_ = f.Close()
}

type unsizedReader struct{ r io.Reader }

func (u unsizedReader) Read(p []byte) (int, error) { return u.r.Read(p) }

// Over the limit: no verify call, no callback, no handler, HTTP 413, and no
// prefix of the body left on the request. Declared and undeclared lengths.
// Exactly the limit passes. Summary-only routes are limited too.
func TestBodyLimit(t *testing.T) {
	if DefaultMaxActionBodyBytes != 10<<20 {
		t.Fatalf("default = %d", DefaultMaxActionBodyBytes)
	}
	for _, declared := range []bool{true, false} {
		for _, route := range []string{"money", "summary"} {
			name := fmt.Sprintf("%s declared=%v", route, declared)
			t.Run(name, func(t *testing.T) {
				var captured [][]byte
				client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
				called := 0
				opts := ScopeOptions{MaxBodyBytes: 10}
				if route == "money" {
					opts.ActionMoney = func(*http.Request, []byte) (*ActionMoney, error) {
						called++
						return &ActionMoney{Amount: "50.00", Currency: "USD"}, nil
					}
				} else {
					opts.ActionSummary = func(*http.Request, []byte) string { called++; return "Pay" }
				}
				build := func(body string) *http.Request {
					req := payRequest("")
					if declared {
						req = payRequest(body)
					} else {
						req.Body = io.NopCloser(unsizedReader{strings.NewReader(body)})
						req.ContentLength = -1
					}
					return req
				}
				var invoked bool
				var seen string
				rec := httptest.NewRecorder()
				client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, build("01234567890"))
				var body map[string]interface{}
				_ = decodeInto(rec.Body.Bytes(), &body)
				if rec.Code != http.StatusRequestEntityTooLarge || body["error"] != "request_too_large" || invoked || called != 0 || len(captured) != 0 {
					t.Fatalf("over: status=%d body=%s handler=%v callbacks=%d verify=%d", rec.Code, rec.Body.String(), invoked, called, len(captured))
				}
				// A direct caller of RequestTelemetryWithOptions gets the error
				// and no prefix on the request.
				req := build("01234567890")
				tel := RequestTelemetryWithOptions(req, opts)
				var tooLarge *RequestTooLargeError
				if !errors.As(tel.optionErr, &tooLarge) || tooLarge.Limit != 10 || tel.RequestDigest != "" {
					t.Fatalf("telemetry: %+v", tel)
				}
				if rest, err := io.ReadAll(req.Body); len(rest) != 0 || !errors.As(err, &tooLarge) {
					t.Errorf("request body after refusal: %q, %v", rest, err)
				}
				// Exactly the limit passes, whole.
				invoked = false
				rec = httptest.NewRecorder()
				client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, build("0123456789"))
				if rec.Code != 200 || !invoked || seen != "0123456789" || called != 1 {
					t.Errorf("at limit: status=%d handler=%v seen=%q callbacks=%d", rec.Code, invoked, seen, called)
				}
			})
		}
	}
}

// Without a token the middleware passes through and reads nothing.
func TestBodyLimitNoTokenPassesThrough(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader("01234567890"))
	var invoked bool
	var seen string
	rec := httptest.NewRecorder()
	client.MiddlewareWithOptions(ScopeOptions{MaxBodyBytes: 10, ActionSummary: func(*http.Request, []byte) string { return "Pay" }}, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, req)
	if rec.Code != 200 || seen != "01234567890" {
		t.Errorf("status=%d seen=%q", rec.Code, seen)
	}
}

// The embedded *AgentAdmitError, reached with the documented errors.As
// pattern, does not print the app's error either; Cause still holds it.
func TestActionMoneyOptionError_EmbeddedErrorHoldsNoCause(t *testing.T) {
	tel := RequestTelemetryWithOptions(payRequest(`{}`), ScopeOptions{ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) {
		return nil, errors.New("customer INV-SECRET-42")
	}})
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	_, err := client.ValidateWithTelemetry("ag_at_tok", nil, tel)
	var base *AgentAdmitError
	if !errors.As(err, &base) || base.Cause == nil || !strings.Contains(base.Cause.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(base.Error(), "SECRET") || strings.Contains(fmt.Sprintf("%v", base), "SECRET") {
		t.Errorf("embedded Error() holds the app's error: %q", base.Error())
	}
	// Other codes still print their cause.
	other := newError(ErrCodeServiceUnavailable, "down", errors.New("dial tcp"))
	if !strings.Contains(other.Error(), "dial tcp") {
		t.Errorf("other codes lost their cause: %q", other.Error())
	}
}

func decodeInto(raw []byte, v interface{}) error { return json.Unmarshal(raw, v) }

// Go read 3 of #19: an app error that wraps an SDK size error is still the
// app's money failure (fixed 500, no app text); a zero-value nested size
// error does not panic.
func TestWrappedSizeErrorIsTheAppsMoneyFailure(t *testing.T) {
	nested := map[string]error{
		"with message": &RequestTooLargeError{AgentAdmitError: &AgentAdmitError{Code: ErrCodeRequestTooLarge, Message: "INV-SECRET-7"}},
		"zero value":   &RequestTooLargeError{},
	}
	for name, inner := range nested {
		t.Run(name, func(t *testing.T) {
			var captured [][]byte
			client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
			opts := ScopeOptions{ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) {
				return nil, fmt.Errorf("lookup: %w", inner)
			}}
			var invoked bool
			var seen string
			rec := httptest.NewRecorder()
			client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, payRequest(`{}`))
			if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"server_error"`) || strings.Contains(rec.Body.String(), "SECRET") || invoked || len(captured) != 0 {
				t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

type prefixThenError struct {
	data []byte
	err  error
	done bool
}

func (p *prefixThenError) Read(b []byte) (int, error) {
	if p.done {
		return 0, p.err
	}
	p.done = true
	return copy(b, p.data), nil
}

// Go read 3 of #19: a body cut short upstream never reaches the verify call
// or the handler as if whole, summary-only routes included, even when the
// hosted service would answer active.
func TestBodyCutShortFailsLocally(t *testing.T) {
	summary := func(*http.Request, []byte) string { return "Pay" }
	cases := []struct {
		name   string
		body   func(w http.ResponseWriter) io.ReadCloser
		status int
		code   string
	}{
		{"upstream MaxBytesReader", func(w http.ResponseWriter) io.ReadCloser {
			return http.MaxBytesReader(w, io.NopCloser(unsizedReader{strings.NewReader("0123456789")}), 4)
		}, 413, "request_too_large"},
		{"read error after a prefix", func(http.ResponseWriter) io.ReadCloser {
			return io.NopCloser(&prefixThenError{data: []byte(`{"amo`), err: io.ErrUnexpectedEOF})
		}, 400, "invalid_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var captured [][]byte
			client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
			var invoked bool
			var seen string
			rec := httptest.NewRecorder()
			req := payRequest("")
			req.ContentLength = -1
			req.Body = c.body(rec)
			client.MiddlewareWithOptions(ScopeOptions{ActionSummary: summary}, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, req)
			var body map[string]interface{}
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != c.status || body["error"] != c.code || invoked || len(captured) != 0 {
				t.Errorf("status=%d body=%s handler=%v verify=%d", rec.Code, rec.Body.String(), invoked, len(captured))
			}
		})
	}
}

// Go read 3 of #19: MaxBodyBytes at math.MaxInt64 reads the body whole
// (limit+1 would wrap).
func TestBodyLimitMaxInt64(t *testing.T) {
	var captured [][]byte
	client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
	payload := `{"amount":"50.00"}`
	var cbSaw string
	opts := ScopeOptions{MaxBodyBytes: math.MaxInt64, ActionSummary: func(_ *http.Request, b []byte) string { cbSaw = string(b); return "Pay" }}
	for _, declared := range []bool{true, false} {
		req := payRequest(payload)
		if !declared {
			req.Body = io.NopCloser(unsizedReader{strings.NewReader(payload)})
			req.ContentLength = -1
		}
		var invoked bool
		var seen string
		rec := httptest.NewRecorder()
		client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, req)
		if rec.Code != 200 || seen != payload || cbSaw != payload || decodeMap(t, captured[len(captured)-1])["request_digest"] != sha256Of(payload) {
			t.Errorf("declared=%v: status=%d handler=%q callback=%q", declared, rec.Code, seen, cbSaw)
		}
	}
}

// Go read 4 of #19: a body an earlier middleware already read (ParseForm,
// ParseMultipartForm) or one that ends cleanly before its Content-Length is
// never taken as an empty or partial body: no verify, no handler, both
// options.
func TestBodyAlreadyReadOrShortFailsLocally(t *testing.T) {
	summary := func(*http.Request, []byte) string { return "Pay" }
	money := func(*http.Request, []byte) (*ActionMoney, error) {
		return &ActionMoney{Amount: "50.00", Currency: "USD"}, nil
	}
	builds := map[string]func(t *testing.T) *http.Request{
		"multipart parsed earlier": func(t *testing.T) *http.Request {
			setTempDir(t, t.TempDir())
			req := multipartPayRequest(t)
			if err := req.ParseMultipartForm(1 << 20); err != nil {
				t.Fatal(err)
			}
			return req
		},
		"form parsed earlier": func(t *testing.T) *http.Request {
			req := payRequest("amount=50.00&currency=USD")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			return req
		},
		"clean EOF before Content-Length": func(t *testing.T) *http.Request {
			req := payRequest("")
			req.Body = io.NopCloser(strings.NewReader(`{"amo`))
			req.ContentLength = 18
			return req
		},
		"declared length, no body": func(t *testing.T) *http.Request {
			req := payRequest("")
			req.Body = http.NoBody
			req.ContentLength = 18
			return req
		},
	}
	for name, build := range builds {
		for route, opts := range map[string]ScopeOptions{"summary": {ActionSummary: summary}, "money": {ActionMoney: money}} {
			t.Run(name+" "+route, func(t *testing.T) {
				var captured [][]byte
				client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
				var invoked bool
				var seen string
				rec := httptest.NewRecorder()
				client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, build(t))
				want := 400
				if route == "money" {
					want = 500
				}
				if rec.Code != want || invoked || len(captured) != 0 {
					t.Errorf("status=%d body=%s handler=%v verify=%d", rec.Code, rec.Body.String(), invoked, len(captured))
				}
			})
		}
	}
}

// Go read 4 of #19: the embedded error of an unreadable body holds no read
// error text either; Cause keeps it.
func TestRequestBodyUnreadableError_EmbeddedErrorHoldsNoCause(t *testing.T) {
	req := payRequest("")
	req.ContentLength = -1
	req.Body = io.NopCloser(&prefixThenError{data: []byte("x"), err: errors.New("SECRET-READ")})
	tel := RequestTelemetryWithOptions(req, ScopeOptions{ActionSummary: func(*http.Request, []byte) string { return "Pay" }})
	var outer *RequestBodyUnreadableError
	var base *AgentAdmitError
	if !errors.As(tel.optionErr, &outer) || !errors.As(tel.optionErr, &base) || base.Cause == nil || !strings.Contains(base.Cause.Error(), "SECRET") {
		t.Fatalf("err = %v", tel.optionErr)
	}
	if strings.Contains(outer.Error(), "SECRET") || strings.Contains(base.Error(), "SECRET") {
		t.Errorf("Error() holds the read error: %q / %q", outer.Error(), base.Error())
	}
}

type wrappingErrorReader struct{}

func (wrappingErrorReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("proxy: %w", newRequestTooLargeError(5))
}

// Go read 5 of #19: an error a custom reader wraps around a size error is a
// read error (400 on a summary-only route), not the SDK's own 413.
func TestWrappedReaderSizeErrorIsAReadError(t *testing.T) {
	req := payRequest("")
	req.ContentLength = -1
	req.Body = io.NopCloser(wrappingErrorReader{})
	tel := RequestTelemetryWithOptions(req, ScopeOptions{ActionSummary: func(*http.Request, []byte) string { return "Pay" }})
	if _, ok := tel.optionErr.(*RequestBodyUnreadableError); !ok {
		t.Fatalf("err = %T %v", tel.optionErr, tel.optionErr)
	}
	if status, _ := RequestBodyErrorPayload(tel.optionErr); status != 400 {
		t.Errorf("status = %d", status)
	}
}

type wrappingZeroReader struct{}

func (wrappingZeroReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("proxy: %w", &RequestTooLargeError{})
}

// Go read 6 of #19: a reader error wrapping a zero-value SDK error does not
// panic on either path (summary 400, money 500).
func TestWrappedZeroValueReaderError(t *testing.T) {
	for route, opts := range map[string]ScopeOptions{
		"summary": {ActionSummary: func(*http.Request, []byte) string { return "Pay" }},
		"money": {ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) {
			return &ActionMoney{Amount: "50.00", Currency: "USD"}, nil
		}},
	} {
		t.Run(route, func(t *testing.T) {
			var captured [][]byte
			client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
			req := payRequest("")
			req.ContentLength = -1
			req.Body = io.NopCloser(wrappingZeroReader{})
			var invoked bool
			var seen string
			rec := httptest.NewRecorder()
			client.MiddlewareWithOptions(opts, "write:payments")(echoBodyHandler(&invoked, &seen)).ServeHTTP(rec, req)
			want := 400
			if route == "money" {
				want = 500
			}
			if rec.Code != want || invoked || len(captured) != 0 {
				t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
	var zero error = &ActionMoneyOptionError{}
	if errors.Unwrap(zero) != nil {
		t.Error("zero-value Unwrap is not a literal nil")
	}
}

// setTempDir points os.TempDir at dir on every platform (TMPDIR on Unix,
// TMP and TEMP on Windows) and checks it took.
func setTempDir(t *testing.T, dir string) {
	t.Helper()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
	if os.TempDir() != dir {
		t.Skipf("os.TempDir() = %q, not the test folder", os.TempDir())
	}
}

// Go read 7 of #19: an SDK error the app's money function returned (another
// call's confirmation or decline) does not read as this call's; the outer and
// base errors still match, and Cause keeps the app's error.
func TestNestedSDKErrorDoesNotReadAsThisCall(t *testing.T) {
	nested := map[string]error{
		"confirmation": &ConfirmationRequiredError{AgentAdmitError: newError(ErrCodeCallRefused, "other", nil)},
		"decline":      &ConfirmationDeclinedError{AgentAdmitError: newError(ErrCodeCallRefused, "other", nil)},
	}
	for name, inner := range nested {
		t.Run(name, func(t *testing.T) {
			var captured [][]byte
			client := newScriptedClient(t, []scriptedReply{{200, moneyOKResponse}}, &captured, 0)
			tel := RequestTelemetryWithOptions(payRequest(`{}`), ScopeOptions{ActionMoney: func(*http.Request, []byte) (*ActionMoney, error) {
				return nil, fmt.Errorf("charge: %w", inner)
			}})
			_, err := client.ValidateWithTelemetry("ag_at_tok", nil, tel)
			if IsConfirmationRequired(err) || IsConfirmationDeclined(err) {
				t.Errorf("nested %s reads as this call's", name)
			}
			var cr *ConfirmationRequiredError
			var cd *ConfirmationDeclinedError
			if errors.As(err, &cr) || errors.As(err, &cd) {
				t.Errorf("errors.As reaches the nested %s", name)
			}
			var outer *ActionMoneyOptionError
			var base *AgentAdmitError
			if !errors.As(err, &outer) || !errors.As(err, &base) || base.Cause == nil || !errors.Is(base.Cause, inner) {
				t.Errorf("outer/base/Cause lost: %v", err)
			}
		})
	}
}
