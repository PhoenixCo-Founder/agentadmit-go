// Package gatetest runs the consent gate and the scope gate through net/http,
// Gin and Echo against a stand-in hosted service that counts every request.
package gatetest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	aa "github.com/PhoenixCo-Founder/agentadmit-go"
	agecho "github.com/PhoenixCo-Founder/agentadmit-go/echo"
	aggin "github.com/PhoenixCo-Founder/agentadmit-go/gin"
	"github.com/PhoenixCo-Founder/agentadmit-go/internal/gate"
	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

const scope = "write:x"

// reports counts the outcome reports still on their way.
var reports sync.WaitGroup

func TestMain(m *testing.M) {
	gate.Background = func(report func()) {
		reports.Add(1)
		go func() { defer reports.Done(); report() }()
	}
	os.Exit(m.Run())
}

type hosted struct {
	sync.Mutex
	consent  string // the inline block, "" when absent
	group    string // the Ledger's answer; "" is a 503
	outcome  int
	receipt  string
	verifies []map[string]any
	checks   []map[string]any
	outcomes []string
	refuse   int    // the verify call the service refuses, by number
	then     string // the whole verify answer from the second call on, "" for the usual one
	log      bytes.Buffer
}

func (h *hosted) Write(b []byte) (int, error) { h.Lock(); defer h.Unlock(); return h.log.Write(b) }
func (h *hosted) logged() string              { h.Lock(); defer h.Unlock(); return h.log.String() }

func newHosted(t *testing.T) (*hosted, *aa.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := &hosted{consent: `{"granted":true,"source":"setting"}`, group: `{"granted":true,"source":"scope_setting"}`, outcome: 201, receipt: `{"outcome_row_id":"o1","outcome":"%s","status_class":null}`}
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
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(h.outcome)
			io.WriteString(w, strings.Replace(h.receipt, "%s", fmt.Sprint(body["outcome"]), 1))
		default:
			h.verifies = append(h.verifies, body)
			if h.refuse == len(h.verifies) {
				io.WriteString(w, `{"active":true,"error":"insufficient_scope"}`)
				return
			}
			if h.then != "" && len(h.verifies) > 1 {
				io.WriteString(w, h.then)
				return
			}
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
	reports.Wait()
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
	r     *http.Request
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
			if err := h(view{r.Context(), aa.TokenFromContext(r.Context()), w.WriteHeader, r}); err != nil {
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
			if err := h(view{gc.Request.Context(), aggin.GetTokenInfo(gc), func(s int) { gc.AbortWithStatus(s) }, gc.Request}); err != nil {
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
			return h(view{ec.Request().Context(), agecho.GetTokenInfo(ec), ec.Response().WriteHeader, ec.Request()})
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
			"two scope gates":    {consentGate(quiet), scopeGate(), scopeGate(scope)},
			"agent only":         {consentGate(), {scopes: []string{scope}, agentOnly: true, opts: aa.ScopeOptions{ReportOutcome: true}}},
			"who is calling":     {consentGate(), scopeGate()},
		} {
			t.Run(fmt.Sprint(status, " ", name), func(t *testing.T) {
				each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
					want(t, "status", serve(answer(status), agent, gates...), status)
					verifies, _ := h.counts()
					want(t, "verifies", verifies, 1)
					want(t, "outcomes", h.reported(), []string{"row-1 " + outcome})
					want(t, "log", h.logged(), "") // its receipt was read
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
	for _, g := range []gateSpec{consentGate(), scopeGate(scope)} {
		for _, k := range kits {
			h, c := newHosted(t)
			ctx, cancel := context.WithCancel(context.Background())
			r := httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
			r.Header.Set("Authorization", agent)
			k.serve(c, []gateSpec{g}, func(v view) error { cancel(); v.write(200); return nil }, httptest.NewRecorder(), r)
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
	defer log.SetOutput(log.Writer())
	log.SetOutput(h)
	c, err := aa.New(aa.Config{APIKey: "aa_test_dummy", APIURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	c.ReportOutcomeForStatus("row-9", 200)
	c.ReportOutcomeForStatus("", 200)
	c.ReportOutcomeForStatus("row-8", 0)
	reports.Wait()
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
		var kept *http.Request
		serve(func(v view) error { kept = v.r; v.write(200); return nil }, agent, consentGate(quiet))
		c.Middleware(scope)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), kept)
		verifies, _ := h.counts()
		want(t, "verifies", verifies, 2)
	})
}

// uncomparable is a body two of which cannot be compared with ==.
type uncomparable struct {
	io.Reader
	_ []int
}

func (uncomparable) Close() error { return nil }

// While the handler still runs it serves more requests itself, with its own
// context and credential: each is a call of its own, with a report of its own.
func TestAnotherRequestInsideTheHandlerIsItsOwnCall(t *testing.T) {
	odd := uncomparable{Reader: strings.NewReader("a")}
	for name, tc := range map[string]struct {
		prepare, other func(r *http.Request) *http.Request
		verifies       int
	}{
		"a new request": {nil, func(r *http.Request) *http.Request {
			n := httptest.NewRequest("POST", "/x", nil).WithContext(r.Context())
			n.Header.Set("Authorization", agent)
			return n
		}, 2},
		"a new request that borrows the headers, both without a body": {func(r *http.Request) *http.Request { r.Body = http.NoBody; return r }, func(r *http.Request) *http.Request {
			n, _ := http.NewRequestWithContext(r.Context(), "POST", "/x", nil)
			n.Header, n.Body = r.Header, http.NoBody
			return n
		}, 2},
		"a copy with headers of its own": {nil, func(r *http.Request) *http.Request {
			n := r.WithContext(r.Context())
			n.Header = r.Header.Clone()
			return n
		}, 2},
		"the URL edited in place": {nil, func(r *http.Request) *http.Request { r.URL.RawQuery = "id=2"; return r }, 2},
		"a clone":                 {nil, func(r *http.Request) *http.Request { return r.Clone(r.Context()) }, 2},
		"a copy with another body": {nil, func(r *http.Request) *http.Request {
			n := r.WithContext(r.Context())
			n.Body = io.NopCloser(strings.NewReader("b"))
			return n
		}, 2},
		"a copy without a body": {nil, func(r *http.Request) *http.Request {
			n := r.WithContext(r.Context())
			n.Body = nil
			return n
		}, 2},
		"a copy with another query": {nil, func(r *http.Request) *http.Request {
			n := r.WithContext(r.Context())
			u := *r.URL
			u.RawQuery = "id=2"
			n.URL = &u
			return n
		}, 2},
		"bodies that cannot be compared": {func(r *http.Request) *http.Request { r.Body = odd; return r },
			func(r *http.Request) *http.Request { return r.WithContext(r.Context()) }, 2},
		"the same request passed on":       {nil, func(r *http.Request) *http.Request { return r.WithContext(r.Context()) }, 1},
		"the same request, without a body": {func(r *http.Request) *http.Request { r.Body = nil; return r }, func(r *http.Request) *http.Request { return r.WithContext(r.Context()) }, 1},
	} {
		for _, k := range kits {
			t.Run(name+" "+k.name, func(t *testing.T) {
				h, c := newHosted(t)
				r := httptest.NewRequest("POST", "/x", strings.NewReader("a"))
				if tc.prepare != nil {
					r = tc.prepare(r)
				}
				r.Header.Set("Authorization", agent)
				k.serve(c, []gateSpec{consentGate()}, func(v view) error {
					k.serve(c, []gateSpec{scopeGate(scope)}, answer(409), httptest.NewRecorder(), tc.other(v.r))
					v.write(200)
					return nil
				}, httptest.NewRecorder(), r)
				verifies, _ := h.counts()
				want(t, "verifies", verifies, tc.verifies)
				expected := []string{"row-1 executed 2xx"}
				if tc.verifies == 2 {
					expected = append(expected, "row-2 failed 4xx")
				}
				got := h.reported()
				sort.Strings(got)
				want(t, "outcomes", got, expected)
			})
		}
	}
}

func TestACanceledCallIsNotReportedAfterItsRequestWasReplaced(t *testing.T) {
	for _, g := range []gateSpec{consentGate(), scopeGate(scope)} {
		for _, k := range kits {
			h, c := newHosted(t)
			ctx, cancel := context.WithCancel(context.Background())
			r := httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
			r.Header.Set("Authorization", agent)
			k.serve(c, []gateSpec{g}, func(v view) error {
				*v.r = *v.r.WithContext(context.Background())
				cancel()
				v.write(200)
				return nil
			}, httptest.NewRecorder(), r)
			want(t, k.name, h.reported(), []string{})
		}
	}
}

func TestAnUnreadableReceiptIsAFailedReport(t *testing.T) {
	for _, body := range []string{"", `{"outcome_row_id":"o`, "<html>", "null", `[]`, "{}", `{"error":"not stored"}`, `{"outcome_row_id":"o1"}`, `{"outcome_row_id":"  ","outcome":"executed"}`, `{"outcome":"executed"}`,
		`{"outcome_row_id":"o1","outcome":"failed"}`, `{"outcome_row_id":"o1","outcome":"executed"}<html>`, `{"outcome_row_id":"o1","outcome":"executed","chain_seq":"x"}`} {
		h, c := newHosted(t)
		h.receipt = body
		c.ReportOutcomeForStatus("row-1", 200)
		want(t, "sent once", h.reported(), []string{"row-1 executed 2xx"})
		if got := h.logged(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "201") || !strings.Contains(got, "may have been stored") {
			t.Errorf("%q: log: %q", body, got)
		}
		if out, err := c.ReportOutcome(context.Background(), "row-1", aa.OutcomeExecuted, nil); err == nil || out != nil {
			t.Errorf("%q was taken for a receipt: %v", body, out)
		}
	}
	h, c := newHosted(t)
	h.receipt = `{"outcome_row_id":"o1","outcome":"executed"}`
	out, err := c.ReportOutcome(context.Background(), "row-1", aa.OutcomeExecuted, nil)
	if err != nil || out.OutcomeRowID != "o1" {
		t.Errorf("receipt: %+v %v", out, err)
	}
}

func TestAnotherClientVerifiesItself(t *testing.T) {
	first, c1 := newHosted(t)
	second, c2 := newHosted(t)
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Authorization", agent)
	c1.CallerConsentMiddleware(*consentGate().consent)(c2.MiddlewareWithOptions(aa.ScopeOptions{ReportOutcome: true}, scope)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))).
		ServeHTTP(httptest.NewRecorder(), r)
	a, _ := first.counts()
	b, _ := second.counts()
	want(t, "verifies", []int{a, b}, []int{1, 1})
	want(t, "outcomes", [][]string{first.reported(), second.reported()}, [][]string{{"row-1 executed 2xx"}, {"row-1 executed 2xx"}})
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

const later = `{"active":true,"user_id":"%s","connection_id":"c1","app_id":"a","scopes":[%s],"audit_row_id":"row-2"%s}`

// firsts returns consent_first of every verify call.
func (h *hosted) firsts() []any {
	h.Lock()
	defer h.Unlock()
	got := []any{}
	for _, v := range h.verifies {
		got = append(got, v["consent_first"])
	}
	return got
}

func TestAGateBehindEndsTheCallBeforeAScopeAnswer(t *testing.T) {
	all, no := `"write:x","delete:x"`, `,"consent":{"granted":false,"source":"late"}`
	agentOnly := scopeGate("delete:x")
	agentOnly.agentOnly = true
	for name, tc := range map[string]struct {
		then   string
		status int
	}{
		"another owner":                   {fmt.Sprintf(later, "u2", all, ""), 401},
		"another owner without the scope": {fmt.Sprintf(later, "u2", "", ""), 401},
		"a refusal":                       {fmt.Sprintf(later, "u1", all, no), 403},
		"a refusal without the scope":     {fmt.Sprintf(later, "u1", "", no), 403},
		"a refusal with a malformed rest": {fmt.Sprintf(later, "u1", all, `,"consent":{"granted":false,"source":42}`), 403},
		"the same user of another app":    {strings.Replace(fmt.Sprintf(later, "u1", all, ""), `"app_id":"a"`, `"app_id":"b"`, 1), 401},
	} {
		for _, inner := range []gateSpec{scopeGate("delete:x"), agentOnly, scopeGate(scope, "delete:x")} {
			t.Run(name, func(t *testing.T) {
				for _, k := range kits {
					h, c := newHosted(t)
					h.then = tc.then
					ran := false
					w := httptest.NewRecorder()
					r := httptest.NewRequest("POST", "/x", nil)
					r.Header.Set("Authorization", agent)
					k.serve(c, []gateSpec{consentGate(quiet, group("g")), inner}, func(v view) error { ran = true; return nil }, w, r)
					body := w.Body.String()
					want(t, k.name+" status", w.Code, tc.status)
					want(t, k.name+" ran", ran, false)
					want(t, k.name+" consent_first", h.firsts(), []any{true, true})
					if strings.Contains(body, "scope") {
						t.Errorf("%s tells about scopes: %s", k.name, body)
					}
					if tc.status == 403 && (!strings.Contains(body, `"error":"consent_not_granted"`) || !strings.Contains(body, `"caller_class":"external_agent"`)) {
						t.Errorf("%s: %s", k.name, body)
					}
				}
			})
		}
	}
}

func TestAGateBehindKeepsTheGroupsVerdict(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		for _, consent := range []string{"", `,"consent":{"granted":true,"source":"late"}`} {
			h.verifies = nil
			h.then = fmt.Sprintf(later, "u1", `"write:x","delete:x"`, consent)
			got := ""
			want(t, "status", serve(func(v view) error {
				got = v.info.Consent.Source + " " + v.info.AuditRowID + " " + aa.CallerClassFromContext(v.ctx)
				v.write(200)
				return nil
			}, agent, consentGate(quiet, group("g")), scopeGate("delete:x")), 200)
			want(t, "read", got, "scope_setting row-2 external_agent")
		}
	})
}

// Another request inside the handler, with the same token: held to the
// consent, but the verdict it reads is its own.
func TestAnotherRequestBehindTheGateIsHeldToConsentToo(t *testing.T) {
	for _, tc := range []struct {
		consent string
		want    string
	}{{`,"consent":{"granted":true,"source":"late"}`, "late"}, {`,"consent":{"granted":false,"source":"late"}`, ""}} {
		h, c := newHosted(t)
		h.then = fmt.Sprintf(later, "u1", `"write:x"`, tc.consent)
		got := ""
		inner := c.Middleware(scope)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = aa.TokenFromContext(r.Context()).Consent.Source
		}))
		r := httptest.NewRequest("POST", "/x", nil)
		r.Header.Set("Authorization", agent)
		c.CallerConsentMiddleware(*consentGate(quiet, group("g")).consent)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			inner.ServeHTTP(httptest.NewRecorder(), r.Clone(r.Context()))
		})).ServeHTTP(httptest.NewRecorder(), r)
		want(t, "verdict read", got, tc.want)
		want(t, "consent_first", h.firsts(), []any{true, true})
	}
}

func TestWithoutAConsentGateForTheTokenNothingChanges(t *testing.T) {
	h, c := newHosted(t)
	h.then = fmt.Sprintf(later, "u2", `"write:x"`, `,"consent":{"granted":false,"source":"late"}`)
	ran := 0
	inner := c.Middleware(scope)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ }))
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Authorization", agent)
	c.CallerConsentMiddleware(*consentGate(quiet).consent)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := c.ValidateContextWithTelemetry(r.Context(), "ag_at_x", nil, nil)
		want(t, "the handler's own verify", err, nil)
		r.Header.Set("Authorization", "Bearer ag_at_other")
		inner.ServeHTTP(w, r)
	})).ServeHTTP(httptest.NewRecorder(), r)
	inner.ServeHTTP(httptest.NewRecorder(), r)
	want(t, "ran", ran, 2)
	want(t, "consent_first", h.firsts(), []any{true, nil, nil, nil})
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
	inner := c.MiddlewareWithOptions(aa.ScopeOptions{ReportOutcome: true}, scope)
	end := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Authorization", agent)
	c.CallerConsentMiddleware(*consentGate().consent)(edit(inner(edit(inner(edit(end)))))).ServeHTTP(httptest.NewRecorder(), r)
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
	}{{yes, yes, 200, 1}, {yes, no, 403, 1}, {yes, "", 503, 1}, {yes, "null", 503, 1}, {yes, "{}", 503, 1}, {yes, `{"granted":null}`, 503, 1}, {yes, `[]`, 503, 1}, {no, yes, 403, 0}, {"", yes, 200, 1}, {"", no, 403, 1},
		{`{"granted":true,"source":42}`, yes, 200, 1}, {`{"granted":false,"source":42}`, yes, 403, 0}} {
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
		r, _ := http.NewRequest("POST", server.URL+"/x", nil)
		r.Header.Set("Authorization", agent)
		if res, err := http.DefaultClient.Do(r); err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		server.Close() // waits for the handler, so its report has started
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

// A consent gate that names no scope declares none either; that is not the
// question a gate for two scopes asks.
func TestAGateForTwoScopesAlwaysAsks(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		h.refuse = 2
		plain := consentGate(quiet, func(o *aa.CallerConsentOptions) { o.RequiredScope = "" })
		want(t, "status", serve(answer(200), agent, plain, scopeGate(scope, "delete:x")), 403)
		want(t, "outcomes", h.reported(), []string{})
	})
}

func TestAWriteFollowedByAnErrorIsReportedByTheStatusSent(t *testing.T) {
	for _, gates := range [][]gateSpec{{consentGate()}, {scopeGate(scope)}, {consentGate(), scopeGate(scope)}} {
		each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
			want(t, "status", serve(func(v view) error { v.write(409); return errors.New("late") }, agent, gates...), 409)
			want(t, "outcomes", h.reported(), []string{"row-1 failed 4xx"})
		})
	}
}

func TestEchoReportsNoErrorOfACallerThatLeft(t *testing.T) {
	for _, g := range []gateSpec{consentGate(), scopeGate(scope)} {
		h, c := newHosted(t)
		ctx, cancel := context.WithCancel(context.Background())
		e := echo.New()
		e.HTTPErrorHandler = func(err error, ec echo.Context) { cancel(); e.DefaultHTTPErrorHandler(err, ec) }
		mw := agecho.MiddlewareWithOptions(c, g.opts, g.scopes...)
		if g.consent != nil {
			mw = agecho.CallerConsent(c, *g.consent)
		}
		e.POST("/x", func(echo.Context) error { return errors.New("late") }, mw)
		r := httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
		r.Header.Set("Authorization", agent)
		e.ServeHTTP(httptest.NewRecorder(), r)
		want(t, "outcomes", h.reported(), []string{})
	}
}

func TestGinReportsWhatWasSentForAChainThatStopped(t *testing.T) {
	for name, tc := range map[string]struct {
		handler gin.HandlerFunc
		status  int
		want    []string
	}{
		"aborted, answered in front":   {func(c *gin.Context) { c.Abort() }, 500, []string{"row-1 unknown 5xx"}},
		"failed, answered in front":    {func(c *gin.Context) { _ = c.Error(errors.New("db")) }, 500, []string{"row-1 unknown 5xx"}},
		"refused by the handler":       {func(c *gin.Context) { c.AbortWithStatusJSON(409, gin.H{}) }, 409, []string{"row-1 failed 4xx"}},
		"answered, with an error kept": {func(c *gin.Context) { c.JSON(201, gin.H{}); _ = c.Error(errors.New("mail")) }, 201, []string{"row-1 executed 2xx"}},
	} {
		for _, consent := range []bool{true, false} {
			t.Run(fmt.Sprint(name, " ", consent), func(t *testing.T) {
				h, c := newHosted(t)
				mw := aggin.MiddlewareWithOptions(c, aa.ScopeOptions{ReportOutcome: true}, scope)
				if consent {
					mw = aggin.CallerConsent(c, *consentGate().consent)
				}
				e := gin.New()
				e.Use(func(c *gin.Context) {
					c.Next()
					if !c.Writer.Written() && (c.IsAborted() || len(c.Errors) > 0) {
						c.JSON(500, gin.H{})
					}
				})
				e.POST("/x", mw, tc.handler)
				r := httptest.NewRequest("POST", "/x", nil)
				r.Header.Set("Authorization", agent)
				w := httptest.NewRecorder()
				e.ServeHTTP(w, r)
				want(t, "status", w.Code, tc.status)
				want(t, "outcomes", h.reported(), tc.want)
			})
		}
	}
}

// Gin's consent gate reports its own call; a net/http gate further in, with a
// call of its own, is not taken for it.
func TestAnInnerConsentGateSpeaksForItself(t *testing.T) {
	h, c := newHosted(t)
	inner := c.CallerConsentMiddleware(*consentGate(quiet).consent)(c.MiddlewareWithOptions(aa.ScopeOptions{ReportOutcome: true}, scope)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") })))
	e := gin.New()
	become := func(c *gin.Context) { c.Request.Header.Set("Authorization", agent) }
	e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), become, gin.WrapH(inner))
	for _, tc := range []struct {
		outer string
		want  []string
	}{{agent, []string{"row-1 executed 2xx", "row-2 executed 2xx"}}, {"Bearer session", []string{"row-1 executed 2xx"}}} {
		h.verifies, h.outcomes = nil, nil
		r := httptest.NewRequest("POST", "/x", nil)
		r.Header.Set("Authorization", tc.outer)
		e.ServeHTTP(httptest.NewRecorder(), r)
		got := h.reported()
		sort.Strings(got)
		want(t, tc.outer, got, tc.want)
	}
}

func TestARedirectIsNoReceiptForAReport(t *testing.T) {
	h, c := newHosted(t)
	h.outcome = 302 // to a page that answers 200
	c.ReportOutcomeForStatus("row-1", 200)
	want(t, "sent", h.reported(), []string{"row-1 executed 2xx"})
	verifies, _ := h.counts()
	want(t, "followed", verifies, 0)
	if got := h.logged(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "302") {
		t.Errorf("log: %q", got)
	}
	if _, err := c.ReportOutcome(context.Background(), "row-1", aa.OutcomeExecuted, nil); err == nil {
		t.Error("a redirect was taken for a receipt")
	}
}

// frontServers are a net/http, a Gin and an Echo app with a middleware in front of the gate
// that runs after it, on a real server.
var frontServers = map[string]func(c *aa.Client, g gateSpec, after func(status int, write func(int))) http.Handler{
	"net/http": func(c *aa.Client, g gateSpec, after func(int, func(int))) http.Handler {
		mw := c.MiddlewareWithOptions(g.opts, g.scopes...)
		if g.consent != nil {
			mw = c.CallerConsentMiddleware(*g.consent)
		}
		gated := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gated.ServeHTTP(w, r)
			after(0, w.WriteHeader)
		})
	},
	"gin": func(c *aa.Client, g gateSpec, after func(int, func(int))) http.Handler {
		mw := aggin.MiddlewareWithOptions(c, g.opts, g.scopes...)
		if g.consent != nil {
			mw = aggin.CallerConsent(c, *g.consent)
		}
		e := gin.New()
		e.Use(func(gc *gin.Context) {
			gc.Next()
			after(gc.Writer.Status(), func(s int) { gc.JSON(s, gin.H{}) })
		})
		e.POST("/x", mw, func(gc *gin.Context) { gc.Status(204) })
		return e
	},
	"echo": func(c *aa.Client, g gateSpec, after func(int, func(int))) http.Handler {
		mw := agecho.MiddlewareWithOptions(c, g.opts, g.scopes...)
		if g.consent != nil {
			mw = agecho.CallerConsent(c, *g.consent)
		}
		e := echo.New()
		e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
			return func(ec echo.Context) error {
				err := next(ec)
				after(ec.Response().Status, func(s int) { _ = ec.JSON(s, map[string]any{}) })
				return err
			}
		})
		e.POST("/x", func(echo.Context) error { return nil }, mw)
		return e
	},
}

func TestAStatusLeftOpenIsReportedWhenItIsSent(t *testing.T) {
	for name, front := range frontServers {
		for _, g := range []gateSpec{consentGate(), scopeGate(scope)} {
			for _, failed := range []bool{true, false} {
				t.Run(fmt.Sprint(name, " consent ", g.consent != nil, " failed commit ", failed), func(t *testing.T) {
					h, c := newHosted(t)
					server := httptest.NewServer(front(c, g, func(_ int, write func(int)) {
						want(t, "too early", h.reported(), []string{})
						if failed {
							write(500)
						}
					}))
					r, _ := http.NewRequest("POST", server.URL+"/x", nil)
					r.Header.Set("Authorization", agent)
					res, err := http.DefaultClient.Do(r)
					want(t, "error", err, nil)
					res.Body.Close()
					server.Close()
					expected := []string{"row-1 unknown 5xx"}
					switch {
					case failed:
						want(t, "status", res.StatusCode, 500)
						if name == "net/http" { // written through the writer in front: not seen
							expected = []string{}
						}
					case name == "gin": // Gin sends it after every middleware: not seen
						want(t, "status", res.StatusCode, 204)
						expected = []string{}
					default: // nobody answered through Echo
						want(t, "status", res.StatusCode, 200)
						expected = []string{}
					}
					want(t, "outcomes", h.reported(), expected)
				})
			}
		}
	}
}

func TestAnUnknownClassIsAPersonAndLoggedOnce(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		as := func(class string) gateSpec {
			return consentGate(func(o *aa.CallerConsentOptions) {
				o.ClassifyNonAgent = func(*http.Request) string { return class }
				o.ResolveDataOwnerID = func(*http.Request) string { return "u1" }
			})
		}
		class := ""
		see := func(v view) error { class = aa.CallerClassFromContext(v.ctx); v.write(200); return nil }
		for _, known := range []string{aa.CallerClassHumanSession, aa.CallerClassInAppAI} {
			serve(see, "Bearer session", as(known))
			want(t, "class", class, known)
		}
		serve(see, "Bearer session")
		want(t, "log", h.logged(), "")
		for _, unknown := range []string{"robot", "", aa.CallerClassExternalAgent} {
			want(t, "status", serve(see, "Bearer session", as(unknown)), 200)
			want(t, "class", class, aa.CallerClassHumanSession)
		}
		if got := h.logged(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "ClassifyNonAgent") || strings.Contains(got, "robot") {
			t.Errorf("log: %q", got)
		}
	})
}

func TestARefusalBehindTheReportingGateIsItsFailedCall(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		h.refuse = 2
		want(t, "status", serve(answer(200), agent, consentGate(), scopeGate("delete:x")), 403)
		want(t, "outcomes", h.reported(), []string{"row-1 failed 4xx"})
	})
}

func TestAnotherCallBehindAReportingGateIsReportedToo(t *testing.T) {
	each(t, func(t *testing.T, h *hosted, _ *aa.Client, serve func(handler, string, ...gateSpec) int) {
		serve(answer(200), agent, consentGate(), scopeGate("delete:x"))
		got := h.reported()
		sort.Strings(got)
		want(t, "outcomes", got, []string{"row-1 executed 2xx", "row-2 executed 2xx"})
	})
}

func TestGinEveryWayAMiddlewareInFrontCanAnswer(t *testing.T) {
	status := func(c *gin.Context) { c.Status(204) }
	stopped := func(c *gin.Context) { c.Abort() }
	broken := func(c *gin.Context) { _ = c.Error(errors.New("db")) }
	nothing := func(*gin.Context) {}
	ended := []string{"row-1 unknown 5xx"}
	for name, tc := range map[string]struct {
		handler, front gin.HandlerFunc
		want           []string
	}{
		"a status only":      {status, func(c *gin.Context) { c.Status(500) }, []string{}},
		"stopped, a status":  {stopped, func(c *gin.Context) { c.Status(500) }, []string{}},
		"sent by itself":     {func(c *gin.Context) { c.Status(204); c.Writer.WriteHeaderNow() }, nothing, []string{"row-1 executed 2xx"}},
		"a header":           {stopped, func(c *gin.Context) { c.AbortWithStatus(500) }, ended},
		"a flush":            {stopped, func(c *gin.Context) { c.Status(500); c.Writer.Flush() }, ended},
		"a string":           {stopped, func(c *gin.Context) { c.Status(500); c.Writer.WriteString("x") }, ended},
		"bytes":              {stopped, func(c *gin.Context) { c.Status(500); c.Writer.Write([]byte("x")) }, ended},
		"in two writes":      {stopped, func(c *gin.Context) { c.Status(500); c.Writer.WriteString("x"); c.Writer.WriteString("y") }, ended},
		"stopped, no answer": {stopped, nothing, []string{}},
		"failed, no answer":  {broken, nothing, []string{}},
		"the handler's hijack": {func(c *gin.Context) {
			conn, _, err := http.NewResponseController(c.Writer).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		}, nothing, []string{}},
		"a request replaced in place": {func(c *gin.Context) {
			*c.Request = *c.Request.WithContext(context.Background())
			c.JSON(200, gin.H{})
		}, nothing, []string{"row-1 executed 2xx"}},
		"a hijack": {status, func(c *gin.Context) {
			conn, _, err := c.Writer.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			c.Writer.WriteString("x") // refused: the connection is no longer Gin's
		}, []string{}},
	} {
		for _, path := range []string{"/x", "/scope"} {
			t.Run(name+path, func(t *testing.T) {
				h, c := newHosted(t)
				e := gin.New()
				e.Use(func(c *gin.Context) { c.Next(); tc.front(c) })
				e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), tc.handler)
				e.POST("/scope", aggin.MiddlewareWithOptions(c, aa.ScopeOptions{ReportOutcome: true}, scope), tc.handler)
				done := make(chan struct{})
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(done)
					e.ServeHTTP(w, r)
				}))
				defer server.Close()
				r, _ := http.NewRequest("POST", server.URL+path, nil)
				r.Header.Set("Authorization", agent)
				if res, err := http.DefaultClient.Do(r); err == nil {
					res.Body.Close()
				}
				<-done
				want(t, "outcomes", h.reported(), tc.want)
			})
		}
	}
}

func TestGinReportsNothingWrittenAfterTheCallerLeft(t *testing.T) {
	h, c := newHosted(t)
	ctx, leave := context.WithCancel(context.Background())
	e := gin.New()
	e.Use(func(c *gin.Context) { c.Next(); leave(); c.JSON(500, gin.H{}) })
	e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), func(c *gin.Context) { c.Abort() })
	r := httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
	r.Header.Set("Authorization", agent)
	e.ServeHTTP(httptest.NewRecorder(), r)
	want(t, "outcomes", h.reported(), []string{})
}

func TestGinASavedWriterIsNotMistakenForTheHandlersStatus(t *testing.T) {
	h, c := newHosted(t)
	e := gin.New()
	e.Use(func(c *gin.Context) {
		saved := c.Writer
		c.Next()
		saved.WriteHeader(500)
		saved.WriteHeaderNow()
	})
	e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), func(c *gin.Context) { c.Status(204) })
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Authorization", agent)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	want(t, "status", w.Code, 500)
	want(t, "outcomes", h.reported(), []string{})
}

func TestGinCancelingIsNotAnAnswer(t *testing.T) {
	h, c := newHosted(t)
	ctx, leave := context.WithCancel(context.Background())
	e := gin.New()
	e.Use(func(c *gin.Context) { c.Next(); leave(); c.JSON(500, gin.H{}) })
	e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), func(c *gin.Context) { c.Status(204) })
	r := httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
	r.Header.Set("Authorization", agent)
	e.ServeHTTP(httptest.NewRecorder(), r)
	want(t, "outcomes", h.reported(), []string{})
}

func TestGinNothingIsReportedAfterARefusedHijack(t *testing.T) {
	for _, path := range []string{"/x", "/scope"} {
		for _, through := range []string{"the call's writer", "a saved writer"} {
			t.Run(path+" "+through, func(t *testing.T) {
				h, c := newHosted(t)
				e := gin.New()
				e.Use(func(c *gin.Context) {
					w := c.Writer
					c.Next()
					if through != "a saved writer" {
						w = c.Writer
					}
					if _, _, err := w.Hijack(); err == nil {
						t.Error("the hijack worked")
					}
					c.JSON(500, gin.H{})
				})
				handler := func(c *gin.Context) { c.Status(409); c.Abort() }
				e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), handler)
				e.POST("/scope", aggin.MiddlewareWithOptions(c, aa.ScopeOptions{ReportOutcome: true}, scope), handler)
				r := httptest.NewRequest("POST", path, nil)
				r.Header.Set("Authorization", agent)
				w := httptest.NewRecorder()
				e.ServeHTTP(refusingHijacker{w}, r)
				want(t, "status", w.Code, 200) // not the 409 Gin still holds
				want(t, "outcomes", h.reported(), []string{})
			})
		}
	}
}

type refusingHijacker struct{ *httptest.ResponseRecorder }

func (refusingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, errors.New("no")
}

// An agent's call, and behind it, with the credential removed, a person's.
func TestAPersonsCallInsideAnAgentsReportsNothingOfItsOwn(t *testing.T) {
	for _, outer := range []gateSpec{consentGate(), consentGate(quiet)} {
		expected := []string{}
		if outer.consent.ReportOutcome {
			expected = []string{"row-1 executed 2xx"}
		}
		t.Run(fmt.Sprint("gin ", outer.consent.ReportOutcome), func(t *testing.T) {
			h, c := newHosted(t)
			e := gin.New()
			e.POST("/x", aggin.CallerConsent(c, *outer.consent), func(c *gin.Context) { c.Request.Header.Del("Authorization") },
				aggin.CallerConsent(c, *consentGate().consent), func(c *gin.Context) { c.JSON(200, gin.H{}) })
			r := httptest.NewRequest("POST", "/x", nil)
			r.Header.Set("Authorization", agent)
			e.ServeHTTP(httptest.NewRecorder(), r)
			want(t, "outcomes", h.reported(), expected)
		})
		t.Run(fmt.Sprint("echo ", outer.consent.ReportOutcome), func(t *testing.T) {
			h, c := newHosted(t)
			e := echo.New()
			drop := func(next echo.HandlerFunc) echo.HandlerFunc {
				return func(c echo.Context) error { c.Request().Header.Del("Authorization"); return next(c) }
			}
			e.POST("/x", func(c echo.Context) error { return c.JSON(200, map[string]any{}) },
				agecho.CallerConsent(c, *outer.consent), drop, agecho.CallerConsent(c, *consentGate().consent))
			r := httptest.NewRequest("POST", "/x", nil)
			r.Header.Set("Authorization", agent)
			e.ServeHTTP(httptest.NewRecorder(), r)
			want(t, "outcomes", h.reported(), expected)
		})
	}
}

func TestGinAReportedCallKeepsItsResponseController(t *testing.T) {
	_, c := newHosted(t)
	e := gin.New()
	got := make(chan error, 1)
	e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), func(c *gin.Context) {
		got <- http.NewResponseController(c.Writer).SetWriteDeadline(time.Now().Add(time.Minute))
	})
	server := httptest.NewServer(e)
	defer server.Close()
	r, _ := http.NewRequest("POST", server.URL+"/x", nil)
	r.Header.Set("Authorization", agent)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	want(t, "status", res.StatusCode, 200)
	select {
	case err := <-got:
		want(t, "error", err, nil)
	default:
		t.Error("the handler did not run")
	}
}

// buffering holds everything back until its middleware decides.
type buffering struct {
	gin.ResponseWriter
	body bytes.Buffer
}

func (b *buffering) Write(p []byte) (int, error)       { return b.body.Write(p) }
func (b *buffering) WriteString(s string) (int, error) { return b.body.WriteString(s) }
func (b *buffering) WriteHeaderNow()                   {}

func TestGinABufferedAnswerIsNotSentYet(t *testing.T) {
	for _, path := range []string{"/x", "/scope"} {
		t.Run(path, func(t *testing.T) {
			h, c := newHosted(t)
			e := gin.New()
			e.Use(func(c *gin.Context) {
				under := c.Writer
				held := &buffering{ResponseWriter: under}
				c.Writer = held
				c.Next()
				want(t, "held back", held.body.String(), "{}")
				want(t, "too early", h.reported(), []string{})
				c.Writer = under // the commit failed: the buffered answer is dropped
				c.JSON(500, gin.H{})
			})
			handler := func(c *gin.Context) { c.JSON(200, gin.H{}) }
			e.POST("/x", aggin.CallerConsent(c, *consentGate().consent), handler)
			e.POST("/scope", aggin.MiddlewareWithOptions(c, aa.ScopeOptions{ReportOutcome: true}, scope), handler)
			r := httptest.NewRequest("POST", path, nil)
			r.Header.Set("Authorization", agent)
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			want(t, "status", w.Code, 500)
			want(t, "outcomes", h.reported(), []string{})
		})
	}
}
