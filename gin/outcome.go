package aggin

import (
	"context"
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
	// open: the gate has returned and nothing has been reported yet.
	open bool
	// seen: the status was sent by a write through this writer. Gin's own
	// Written also turns true with a hijack, refused or not, and with a write
	// through a writer kept from before; the status it holds then says
	// nothing about what the caller got.
	seen bool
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
// failed commit. The report then waits for the write. That needs a Written
// that says whether the response was sent; a buffering writer in front that
// answers true for bytes it still holds is reported too early.
//
// A status that is only set and never written, c.Status(204), is sent by Gin
// itself after every middleware has returned, where no middleware can see it.
// It is not reported: what a middleware in front made of it is unknown.
func (w *watchedWriter) done() {
	w.open = true
	w.settle()
}

func (w *watchedWriter) settle() {
	if !w.open || !w.seen || w.ctx.Err() != nil {
		return
	}
	w.open = false
	w.report(w.Status())
}

func (w *watchedWriter) send(write func()) {
	before := w.Written()
	write()
	// A writer in front that buffers takes the bytes and has sent nothing yet.
	w.seen = w.seen || !before && w.Written()
	w.settle()
}

func (w *watchedWriter) WriteHeaderNow() { w.send(w.ResponseWriter.WriteHeaderNow) }

func (w *watchedWriter) Flush() { w.send(w.ResponseWriter.Flush) }

func (w *watchedWriter) Write(b []byte) (n int, err error) {
	w.send(func() { n, err = w.ResponseWriter.Write(b) })
	return n, err
}

func (w *watchedWriter) WriteString(s string) (n int, err error) {
	w.send(func() { n, err = w.ResponseWriter.WriteString(s) })
	return n, err
}

// Unwrap lets http.ResponseController reach the writer below.
func (w *watchedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
