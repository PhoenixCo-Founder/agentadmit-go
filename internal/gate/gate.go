// Package gate carries what the core middleware and the Gin and Echo adapters
// share about one verified agent call: which call it was, and who reports it.
package gate

import (
	"context"
	"sync/atomic"
)

// Call is one agent call the consent gate verified and permitted. It answers
// for later gates only while the handler behind that gate runs.
type Call struct {
	// Owner is the client that made the call.
	Owner any
	// Key is everything the verify call declared; AnyScopeKey is the same
	// without the scope, for a gate that only asks who is calling.
	Key, AnyScopeKey string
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

type callKey struct{}
type reuseKey struct{}
type adapterReportsKey struct{}

// WithCall attaches the call to the request context.
func WithCall(ctx context.Context, call *Call) context.Context {
	return context.WithValue(ctx, callKey{}, call)
}

// AllowReuse marks the context of a gate's own verify call. Without the mark a
// verify call is always a new one: a handler that verifies again gets a fresh
// answer.
func AllowReuse(ctx context.Context) context.Context {
	return context.WithValue(ctx, reuseKey{}, true)
}

// Reusable returns the live call a gate may reuse, or nil.
func Reusable(ctx context.Context) *Call {
	if allowed, _ := ctx.Value(reuseKey{}).(bool); !allowed {
		return nil
	}
	return live(ctx)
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
