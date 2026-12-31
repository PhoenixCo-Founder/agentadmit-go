// Package gate carries what the core middleware and the Gin and Echo adapters
// share about one verified agent call: which call it was, and who reports it.
package gate

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sync/atomic"
)

// Call is one agent call the consent gate verified and permitted. It answers
// for later gates only while the handler behind that gate runs.
type Call struct {
	// Owner is the client that made the call.
	Owner any
	// Token is the access token the call came with.
	Token string
	// Key is everything the verify call declared; AnyScopeKey is the same
	// without the scope, for a gate that only asks who is calling.
	Key, AnyScopeKey string
	// Request is the request the call was verified for.
	Request Request
	// AuditRowID is the call's row.
	AuditRowID string
	// Info returns a fresh copy of the verified token information.
	Info func() any

	claimed, ended atomic.Bool
}

// Claim says once that the asking gate reports this call.
func (c *Call) Claim() bool { return c.claimed.CompareAndSwap(false, true) }

// End stops the call from answering, for good.
func (c *Call) End() { c.ended.Store(true) }

// Background runs an outcome report; a test replaces it to wait for the end.
var Background = func(report func()) { go report() }

// Request tells the request a gate serves from another one that carries the
// same context, for example an item of a batch the handler dispatches itself.
// The copies a middleware passes on (WithContext) keep the header map, the body
// and the URL. Whatever does not keep them counts as another request: the
// gate then verifies for itself.
type Request struct {
	header http.Header
	body   io.ReadCloser
	url    *url.URL
	target url.URL // what url said then: it can be edited in place
}

// RequestOf notes what identifies r.
func RequestOf(r *http.Request) Request {
	id := Request{header: r.Header, body: r.Body, url: r.URL}
	if r.URL != nil {
		id.target = *r.URL
	}
	return id
}

func (a Request) same(b Request) bool {
	return a.url == b.url && a.target == b.target &&
		reflect.ValueOf(a.header).Pointer() == reflect.ValueOf(b.header).Pointer() &&
		sameBody(a.body, b.body)
}

func sameBody(a, b io.ReadCloser) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	// An app's own body type may not be comparable: == would panic.
	return reflect.ValueOf(a).Comparable() && a == b
}

type callKey struct{}
type reuseKey struct{}
type adapterReportsKey struct{}

// WithCall attaches the call to the request context.
func WithCall(ctx context.Context, call *Call) context.Context {
	return context.WithValue(ctx, callKey{}, call)
}

// AllowReuse marks the context of a gate's own verify call for r. Without the
// mark a verify call is always a new one: a handler that verifies again gets a
// fresh answer.
func AllowReuse(r *http.Request) context.Context {
	return context.WithValue(r.Context(), reuseKey{}, RequestOf(r))
}

// Reusable returns the live call a gate may reuse, or nil.
func Reusable(ctx context.Context) *Call {
	// Without the mark this is the zero Request, the same as no gate's.
	asking, _ := ctx.Value(reuseKey{}).(Request)
	call := live(ctx)
	if call == nil || !call.Request.same(asking) {
		return nil
	}
	return call
}

// Front returns the live call the consent gate let through for this token,
// when a gate behind it is the one asking; else nil. Unlike Reusable it does
// not ask for the same request: it answers nothing, it only makes that gate's
// own verify call stricter.
func Front(ctx context.Context, token string) *Call {
	if _, asking := ctx.Value(reuseKey{}).(Request); !asking {
		return nil
	}
	if call := live(ctx); call != nil && call.Token == token {
		return call
	}
	return nil
}

// ClaimReport tells a gate that wants to report owner's row whether it is the
// one to do it: a row shared through the consent gate has one reporter, the
// first gate that asked for it.
func ClaimReport(ctx context.Context, owner any, auditRowID string) bool {
	call := live(ctx)
	return call == nil || call.Owner != owner || call.AuditRowID != auditRowID || call.Claim()
}

func live(ctx context.Context) *Call {
	call, _ := ctx.Value(callKey{}).(*Call)
	if call == nil || call.ended.Load() {
		return nil
	}
	return call
}

// WithAdapterReports says whether a framework adapter reports the call the
// consent gate is about to verify: the framework, not the core, sees its status.
func WithAdapterReports(ctx context.Context, reports bool) context.Context {
	return context.WithValue(ctx, adapterReportsKey{}, reports)
}

// AdapterReports reads WithAdapterReports.
func AdapterReports(ctx context.Context) bool {
	reports, _ := ctx.Value(adapterReportsKey{}).(bool)
	return reports
}
