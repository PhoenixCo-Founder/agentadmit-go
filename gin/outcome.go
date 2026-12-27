package aggin

import (
	"bufio"
	"context"
	"net"
	"net/http"

	"github.com/PhoenixCo-Founder/agentadmit-go"
	"github.com/gin-gonic/gin"
)

// watchedWriter sees what is sent on a call its gate reports. The gate puts it
// in place before the rest of the chain runs.
type watchedWriter struct {
	gin.ResponseWriter
	ctx    context.Context
	report func(status int)
	// open: the gate has returned and no status has been sent yet.
	open bool
	// lost: a hijack was tried. What the new owner of the connection answers
	// is not seen, and after a refused hijack Gin no longer sends the status
	// it holds.
	lost bool
}

func watch(ctx context.Context, c *gin.Context, client *agentadmit.Client, auditRowID string) *watchedWriter {
	w := &watchedWriter{ResponseWriter: c.Writer, ctx: ctx, report: func(status int) {
		client.ReportOutcomeForStatus(auditRowID, status)
	}}
	c.Writer = w
	return w
}

// done reports the call by the status really sent, once the chain behind the
// gate has returned. A chain that returned without writing left that status
// open: a middleware in front may write another one, for example after a
// failed commit. The report then waits for the write.
//
// A status that is only set and never written, c.Status(204), is sent by Gin
// itself after every middleware has returned, where no middleware can see it.
// It is not reported: what a middleware in front made of it is unknown.
func (w *watchedWriter) done() {
	w.open = true
	if w.Written() {
		w.sent()
	}
}

func (w *watchedWriter) sent() {
	if !w.open || w.lost || w.ctx.Err() != nil {
		return
	}
	w.open = false
	w.report(w.Status())
}

func (w *watchedWriter) WriteHeaderNow() { w.ResponseWriter.WriteHeaderNow(); w.sent() }

func (w *watchedWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.sent()
	return n, err
}

func (w *watchedWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	w.sent()
	return n, err
}

func (w *watchedWriter) Flush() { w.ResponseWriter.Flush(); w.sent() }

func (w *watchedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.lost = true
	return w.ResponseWriter.Hijack()
}

// Unwrap lets http.ResponseController reach the writer below.
func (w *watchedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
