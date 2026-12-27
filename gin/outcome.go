package aggin

import (
	"bufio"
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/gin-gonic/gin"
)

// reportWhenSent reports the call by the status really sent. When the chain
// returned without writing, that status is still open: a middleware in front
// may write another one, for example after a failed commit. The report then
// waits for the write, or for the end of the request when Gin itself sends the
// status a handler only set (c.Status(204)).
func reportWhenSent(ctx context.Context, c *gin.Context, client *agentadmit.Client, auditRowID string) {
	if ctx.Err() != nil {
		return // the caller left
	}
	if c.Writer.Written() {
		client.ReportOutcomeForStatus(auditRowID, c.Writer.Status())
		return
	}
	w := &openWriter{ResponseWriter: c.Writer, ctx: ctx, report: func(status int) {
		client.ReportOutcomeForStatus(auditRowID, status)
	}}
	w.status.Store(int64(c.Writer.Status()))
	// A chain that stopped or failed without an answer still shows Gin's
	// default 200. Only a real write says anything about it.
	if !c.IsAborted() && len(c.Errors) == 0 {
		context.AfterFunc(ctx, func() { w.settle(int(w.status.Load())) })
	}
	c.Writer = w
}

// openWriter tells when a status that was open at the gate's return is sent.
type openWriter struct {
	gin.ResponseWriter
	ctx    context.Context
	status atomic.Int64
	once   sync.Once
	report func(status int)
}

func (w *openWriter) settle(status int) { w.once.Do(func() { w.report(status) }) }

func (w *openWriter) sent() {
	if w.ctx.Err() == nil {
		w.settle(w.ResponseWriter.Status())
	}
}

func (w *openWriter) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
	w.status.Store(int64(w.ResponseWriter.Status()))
}

func (w *openWriter) WriteHeaderNow() { w.ResponseWriter.WriteHeaderNow(); w.sent() }

func (w *openWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.sent()
	return n, err
}

func (w *openWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	w.sent()
	return n, err
}

func (w *openWriter) Flush() { w.ResponseWriter.Flush(); w.sent() }

// Hijack: what the new owner of the connection answers is not seen.
func (w *openWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.once.Do(func() {})
	return w.ResponseWriter.Hijack()
}
