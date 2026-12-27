// Package gatetest runs the consent gate and the scope gate through net/http,
// Gin and Echo against a stand-in hosted service that counts every request.
package gatetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	aa "github.com/PhoenixCo-Founder/agentadmit-go"
	agecho "github.com/PhoenixCo-Founder/agentadmit-go/echo"
	aggin "github.com/PhoenixCo-Founder/agentadmit-go/gin"
	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

const scope = "write:x"

type hosted struct {
	sync.Mutex
	consent  string // the inline block, "" when absent
	group    string // the Ledger's answer; "" is a 503
	outcome  int
	verifies []map[string]any
	checks   []map[string]any
	outcomes []string
	log      bytes.Buffer
}

func (h *hosted) Write(b []byte) (int, error) { h.Lock(); defer h.Unlock(); return h.log.Write(b) }
func (h *hosted) logged() string              { h.Lock(); defer h.Unlock(); return h.log.String() }

func newHosted(t *testing.T) (*hosted, *aa.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := &hosted{consent: `{"granted":true,"source":"setting"}`, group: `{"granted":true,"source":"scope_setting"}`, outcome: 201}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Lock()
		defer h.Unlock()
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/consent/check"):
			h.checks = append(h.checks, body)
			if h.group == "" {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, h.group)
		case strings.HasSuffix(r.URL.Path, "/outcome"):
			row := strings.Split(r.URL.Path, "/")
			h.outcomes = append(h.outcomes, fmt.Sprint(row[len(row)-2], " ", body["outcome"], " ", body["status_class"]))
			w.WriteHeader(h.outcome)
			io.WriteString(w, "{}")
		default:
			h.verifies = append(h.verifies, body)
			consent := ""
			if h.consent != "" {
				consent = `,"consent":` + h.consent
			}
			fmt.Fprintf(w, `{"active":true,"user_id":"u1","connection_id":"c1","app_id":"a","scopes":["%s","delete:x"],"audit_row_id":"row-%d"%s}`,
				scope, len(h.verifies), consent)
		}
	}))
	t.Cleanup(server.Close)
	client, err := aa.New(aa.Config{APIKey: "aa_test_dummy", APIURL: server.URL, VerifyURL: server.URL, ErrorLog: log.New(h, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	return h, client
}

func (h *hosted) counts() (int, int) {
	h.Lock()
	defer h.Unlock()
	return len(h.verifies), len(h.checks)
}

// reported waits for the background reports and returns them.
func (h *hosted) reported() []string {
	last, still := -1, 0
	for still < 3 {
		time.Sleep(10 * time.Millisecond)
		h.Lock()
		n := len(h.outcomes)
		h.Unlock()
		if n == last {
			still++
		} else {
			last, still = n, 0
		}
	}
	h.Lock()
	defer h.Unlock()
	return append([]string{}, h.outcomes...)
}

type gateSpec struct {
	consent   *aa.CallerConsentOptions
	scopes    []string
	opts      aa.ScopeOptions
	agentOnly bool
}

func consentGate(more ...func(*aa.CallerConsentOptions)) gateSpec {
	o := &aa.CallerConsentOptions{RequiredScope: scope, ReportOutcome: true}
	for _, f := range more {
		f(o)
	}
	return gateSpec{consent: o}
}
func quiet(o *aa.CallerConsentOptions) { o.ReportOutcome = false }
func group(name string) func(*aa.CallerConsentOptions) {
	return func(o *aa.CallerConsentOptions) { o.ScopeGroup = &name }
}
func scopeGate(scopes ...string) gateSpec {
	return gateSpec{scopes: scopes, opts: aa.ScopeOptions{ReportOutcome: true}}
}

type view struct {
	ctx   context.Context
	info  *aa.TokenInfo
	write func(status int)
}
type handler func(v view) error

func answer(status int) handler { return func(v view) error { v.write(status); return nil } }

type kit struct {
	name  string
	serve func(c *aa.Client, gates []gateSpec, h handler, w http.ResponseWriter, r *http.Request)
}

var kits = []kit{
	{"net/http", func(c *aa.Client, gates []gateSpec, h handler, w http.ResponseWriter, r *http.Request) {
		var next http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := h(view{r.Context(), aa.TokenFromContext(r.Context()), w.WriteHeader}); err != nil {
				w.WriteHeader(500)
			}
		})
		for i := len(gates) - 1; i >= 0; i-- {
			switch g := gates[i]; {
			case g.consent != nil:
				next = c.CallerConsentMiddleware(*g.consent)(next)
			case g.agentOnly:
				next = c.RequireAgentMiddlewareWithOptions(g.opts, g.scopes...)(next)
			default:
				next = c.MiddlewareWithOptions(g.opts, g.scopes...)(next)
			}
		}
		next.ServeHTTP(w, r)
	}},
	{"gin", func(c *aa.Client, gates []gateSpec, h handler, w http.ResponseWriter, r *http.Request) {
		e := gin.New()
		chain := []gin.HandlerFunc{}
		for _, g := range gates {
			switch {
			case g.consent != nil:
				chain = append(chain, aggin.CallerConsent(c, *g.consent))
			case g.agentOnly:
				chain = append(chain, aggin.RequireAgentWithOptions(c, g.opts, g.scopes...))
			default:
				chain = append(chain, aggin.MiddlewareWithOptions(c, g.opts, g.scopes...))
			}
		}
		e.POST("/x", append(chain, func(gc *gin.Context) {
			if err := h(view{gc.Request.Context(), aggin.GetTokenInfo(gc), func(s int) { gc.AbortWithStatus(s) }}); err != nil {
				gc.AbortWithStatus(500)
			}
		})...)
		e.ServeHTTP(w, r)
	}},
	{"echo", func(c *aa.Client, gates []gateSpec, h handler, w http.ResponseWriter, r *http.Request) {
		e := echo.New()
		chain := []echo.MiddlewareFunc{}
		for _, g := range gates {
			switch {
			case g.consent != nil:
				chain = append(chain, agecho.CallerConsent(c, *g.consent))
			case g.agentOnly:
				chain = append(chain, agecho.RequireAgentWithOptions(c, g.opts, g.scopes...))
			default:
				chain = append(chain, agecho.MiddlewareWithOptions(c, g.opts, g.scopes...))
			}
		}
		e.POST("/x", func(ec echo.Context) error {
			return h(view{ec.Request().Context(), agecho.GetTokenInfo(ec), ec.Response().WriteHeader})
		}, chain...)
		e.ServeHTTP(w, r)
	}},
}

func each(t *testing.T, run func(t *testing.T, h *hosted, c *aa.Client, serve func(h handler, authorization string, gates ...gateSpec) int)) {
	for _, k := range kits {
		t.Run(k.name, func(t *testing.T) {
			h, c := newHosted(t)
			run(t, h, c, func(fn handler, authorization string, gates ...gateSpec) int {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("POST", "/x", strings.NewReader(`{"n":1}`))
				if authorization != "" {
					r.Header.Set("Authorization", authorization)
				}
				k.serve(c, gates, fn, w, r)
				return w.Code
			})
		})
	}
}

const agent = "Bearer ag_at_x"

func want[T any](t *testing.T, what string, got, expected T) {
	t.Helper()
	if !reflect.DeepEqual(got, expected) {
		t.Errorf("%s: got %v, want %v", what, got, expected)
	}
}

func TestReportsTheStatusSentOnce(t *testing.T) {
	for status, outcome := range map[int]string{200: "executed 2xx", 302: "executed 3xx", 409: "failed 4xx", 499: "failed 4xx", 500: "unknown 5xx", 503: "unknown 5xx"} {
		for name, gates := range map[string][]gateSpec{
			"consent": {consentGate()}, "scope": {scopeGate(scope)}, "both": {consentGate(), scopeGate(scope)},
			"scope only reports": {consentGate(quiet), scopeGate(scope)},
			"agent only":         {consentGate(), {scopes: []string{scope}, agentOnly: true, opts: aa.ScopeOptions{ReportOutcome: true}}},
			"who is calling":     {consentGate(), scopeGate()},
		} {
			t.Run(fmt.Sprint(status, " ", name), func(t *testing.T) {
				each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
					want(t, "status", serve(answer(status), agent, gates...), status)
					verifies, _ := h.counts()
					want(t, "verifies", verifies, 1)
					want(t, "outcomes", h.reported(), []string{"row-1 " + outcome})
				})
			})
		}
	}
}

func TestAReturnedErrorIsReportedByTheStatusSent(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		want(t, "status", serve(func(view) error { return errors.New("after the write") }, agent, consentGate(), scopeGate(scope)), 500)
		want(t, "outcomes", h.reported(), []string{"row-1 unknown 5xx"})
	})
}

func TestNothingIsReported(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		never := func(v view) error { t.Error("a refused call reached the handler"); return nil }
		serve(answer(200), agent, consentGate(quiet))
		serve(answer(200), "Bearer session", consentGate())
		serve(answer(200), "", consentGate())
		want(t, "missing scope", serve(never, agent, consentGate(func(o *aa.CallerConsentOptions) { o.RequiredScope = "other:x" })), 403)
		h.consent = `{"granted":false}`
		want(t, "denied", serve(never, agent, consentGate()), 403)
		want(t, "outcomes", h.reported(), []string{})
	})
}

func TestACallerThatLeftIsNotReported(t *testing.T) {
	for _, gate := range []gateSpec{consentGate(), scopeGate(scope)} {
		for _, k := range kits {
			h, c := newHosted(t)
			ctx, cancel := context.WithCancel(context.Background())
			r := httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
			r.Header.Set("Authorization", agent)
			k.serve(c, []gateSpec{gate}, func(v view) error { cancel(); v.write(200); return nil }, httptest.NewRecorder(), r)
			want(t, k.name, h.reported(), []string{})
		}
	}
}

func TestAFailedReportIsOneLogLine(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		h.outcome = 409
		want(t, "status", serve(answer(200), agent, consentGate()), 200)
		h.reported()
		got := h.logged()
		if strings.Count(got, "\n") != 1 || !strings.Contains(got, "row-1") || !strings.Contains(got, "409") || strings.Contains(got, "aa_test") {
			t.Errorf("log: %q", got)
		}
	})
}

func TestWithoutAnErrorLogTheStandardLoggerIsUsed(t *testing.T) {
	h := &hosted{}
	log.SetOutput(h)
	defer log.SetOutput(io.Discard)
	c, err := aa.New(aa.Config{APIKey: "aa_test_dummy", APIURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	c.ReportOutcomeForStatus("row-9", 200)
	c.ReportOutcomeForStatus("", 200)
	c.ReportOutcomeForStatus("row-8", 0)
	for i := 0; i < 100 && h.logged() == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.logged(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "row-9") {
		t.Errorf("log: %q", got)
	}
}

func TestOnlyExactlyTheSameCallIsReused(t *testing.T) {
	summary := scopeGate(scope)
	summary.opts.ActionSummary = func(*http.Request, []byte) string { return "Pay Alex $50" }
	for name, inner := range map[string]gateSpec{
		"another scope": scopeGate("delete:x"), "two scopes": scopeGate(scope, "delete:x"), "a summary": summary, "another consent gate": consentGate(),
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
				want(t, "status", serve(answer(200), agent, consentGate(quiet), inner), 200)
				verifies, _ := h.counts()
				want(t, "verifies", verifies, 2)
				want(t, "outcomes", h.reported(), []string{"row-2 executed 2xx"})
			})
		})
	}
}

func TestTheHandlersOwnVerifyIsAlwaysNew(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, c *aa.Client, serve func(handler, string, ...gateSpec) int) {
		serve(func(v view) error {
			_, err := c.ValidateContextWithTelemetry(v.ctx, "ag_at_x", []string{scope}, &aa.VerifyTelemetry{ScopeUsed: scope, Endpoint: "/x", Method: "POST"})
			want(t, "error", err, nil)
			v.write(200)
			return nil
		}, agent, consentGate())
		verifies, _ := h.counts()
		want(t, "verifies", verifies, 2)
	})
}

func TestARecordEndsWithItsCall(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, c *aa.Client, serve func(handler, string, ...gateSpec) int) {
		var kept context.Context
		serve(func(v view) error { kept = v.ctx; v.write(200); return nil }, agent, consentGate(quiet))
		r := httptest.NewRequest("POST", "/x", nil).WithContext(kept)
		r.Header.Set("Authorization", agent)
		c.Middleware(scope)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), r)
		verifies, _ := h.counts()
		want(t, "verifies", verifies, 2)
	})
}

func TestAnotherClientVerifiesItself(t *testing.T) {
	first, c1 := newHosted(t)
	second, c2 := newHosted(t)
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Authorization", agent)
	c1.CallerConsentMiddleware(*consentGate(quiet).consent)(c2.Middleware(scope)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))).
		ServeHTTP(httptest.NewRecorder(), r)
	a, _ := first.counts()
	b, _ := second.counts()
	want(t, "verifies", []int{a, b}, []int{1, 1})
}

func TestAChangedTokenIsVerifiedByEveryGate(t *testing.T) {
	for _, scopes := range [][]string{{scope}, nil} {
		h, c := newHosted(t)
		inner := c.Middleware(scopes...)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		swap := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Set("Authorization", "Bearer ag_at_other")
			inner.ServeHTTP(w, r)
		})
		r := httptest.NewRequest("POST", "/x", nil)
		r.Header.Set("Authorization", agent)
		c.CallerConsentMiddleware(*consentGate(quiet).consent)(swap).ServeHTTP(httptest.NewRecorder(), r)
		verifies, _ := h.counts()
		want(t, "verifies", verifies, 2)
	}
}

func TestAnEditedTokenInfoDoesNotSteerTheNextGate(t *testing.T) {
	h, c := newHosted(t)
	seen := []string{}
	edit := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := aa.TokenFromContext(r.Context())
			seen = append(seen, fmt.Sprint(info.AuditRowID, info.Scopes, info.Consent.Granted))
			info.AuditRowID, info.Consent.Granted = "another-row", false
			info.Scopes[0] = "gone"
			next.ServeHTTP(w, r)
		})
	}
	gate := c.MiddlewareWithOptions(aa.ScopeOptions{ReportOutcome: true}, scope)
	end := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Authorization", agent)
	c.CallerConsentMiddleware(*consentGate().consent)(edit(gate(edit(gate(edit(end)))))).ServeHTTP(httptest.NewRecorder(), r)
	same := "row-1[write:x delete:x] true"
	want(t, "seen", seen, []string{same, same, same})
	want(t, "outcomes", h.reported(), []string{"row-1 executed 2xx"})
}

func TestANamedGroupIsAskedFor(t *testing.T) {
	yes, no := `{"granted":true}`, `{"granted":false}`
	for _, tc := range []struct {
		inline, own string
		status      int
		asked       int
	}{{yes, yes, 200, 1}, {yes, no, 403, 1}, {yes, "", 503, 1}, {yes, "null", 403, 1}, {yes, `[]`, 503, 1}, {no, yes, 403, 0}, {"", yes, 200, 1}, {"", no, 403, 1}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
				h.consent, h.group = tc.inline, tc.own
				want(t, "status", serve(answer(200), agent, consentGate(group("g"))), tc.status)
				_, checks := h.counts()
				want(t, "checks", checks, tc.asked)
				if checks > 0 {
					want(t, "asked", h.checks[0], map[string]any{"app_user_id": "u1", "caller_class": "external_agent", "scope_group": "g"})
				}
			})
		})
	}
}

func TestWithoutAGroupNothingMoreIsAsked(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		serve(answer(200), agent, consentGate())
		serve(answer(200), agent, consentGate(group("")))
		_, checks := h.counts()
		want(t, "checks", checks, 0)
	})
}

func TestTheSchemeNameAndItsSpaces(t *testing.T) {
	for _, header := range []string{"bearer ag_at_x", "BEARER ag_at_x", "Bearer  ag_at_x"} {
		each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
			h.consent = `{"granted":false}`
			want(t, header, serve(answer(200), header, consentGate()), 403)
			serve(answer(200), header, scopeGate(scope))
			want(t, "token", h.verifies[1]["token"], any("ag_at_x"))
		})
	}
}

// The recorder is only in the way of a net/http handler; Gin and Echo keep
// their own writer.
func TestTheRecorderKeepsTheWriterWhole(t *testing.T) {
	serve := func(fn http.HandlerFunc) []string {
		h, c := newHosted(t)
		server := httptest.NewServer(c.CallerConsentMiddleware(*consentGate().consent)(fn))
		defer server.Close()
		r, _ := http.NewRequest("POST", server.URL+"/x", nil)
		r.Header.Set("Authorization", agent)
		if res, err := http.DefaultClient.Do(r); err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		return h.reported()
	}
	executed := []string{"row-1 executed 2xx"}
	want(t, "flush", serve(func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush()
		w.WriteHeader(500) // too late: 200 is sent
	}), executed)
	want(t, "controller", serve(func(w http.ResponseWriter, _ *http.Request) {
		want(t, "deadline", http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute)), nil)
		io.WriteString(w, "a")
	}), executed)
	want(t, "early hints", serve(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(103)
		w.WriteHeader(409)
		w.WriteHeader(200)
	}), []string{"row-1 failed 4xx"})
	want(t, "write then header", serve(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "a")
		w.WriteHeader(500)
	}), executed)
	want(t, "hijack", serve(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		want(t, "hijack error", err, nil)
		conn.Close()
	}), []string{})
	want(t, "panic", serve(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }), []string{})
}
