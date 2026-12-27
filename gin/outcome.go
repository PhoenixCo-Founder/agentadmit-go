package aggin

import (
	"bufio"
	"context"
	"net"
	"sync"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/gin-gonic/gin"
)

// reportWhenSent reports the call by the status really sent. When the chain
// returned without writing, that status is still open: a middleware in front
// may write another one, for example after a failed commit. The report then
// waits for the write.
//
// A status that is only set and never written, c.Status(204), is sent by Gin
// itself after every middleware has returned, where no middleware can see it.
// It is not reported: what a middleware in front made of it is unknown. A
// handler that wants the report sends its status itself, with
// c.Writer.WriteHeaderNow().
func reportWhenSent(ctx context.Context, c *gin.Context, client *agentadmit.Client, auditRowID string) {
	if ctx.Err() != nil {
		return // the caller left
	}
	if c.Writer.Written() {
		client.ReportOutcomeForStatus(auditRowID, c.Writer.Status())
		return
	}
	c.Writer = &openWriter{ResponseWriter: c.Writer, ctx: ctx, report: func(status int) {
		client.ReportOutcomeForStatus(auditRowID, status)
	}}
}

// openWriter tells when a status that was open at the gate's return is sent.
type openWriter struct {
	gin.ResponseWriter
	ctx    context.Context
	once   sync.Once
	report func(status int)
}

func (w *openWriter) sent() {
	if w.ctx.Err() == nil {
		w.once.Do(func() { w.report(w.ResponseWriter.Status()) })
	}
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

// Hijack: what the new owner of the connection answers is not seen. A hijack
// that failed changed nothing.
func (w *openWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := w.ResponseWriter.Hijack()
	if err == nil {
		w.once.Do(func() {})
	}
	return conn, rw, err
}
