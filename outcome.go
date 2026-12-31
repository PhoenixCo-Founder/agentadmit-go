package agentadmit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/PhoenixCo-Founder/agentadmit-go/internal/gate"
)

type OutcomeReport struct {
	OutcomeRowID string       `json:"outcome_row_id"`
	Outcome      Outcome      `json:"outcome"`
	StatusClass  *StatusClass `json:"status_class"`
	ChainSeq     *int64       `json:"chain_seq"`
	RowHash      *string      `json:"row_hash"`
	ReportedAt   string       `json:"reported_at"`
}

func StatusClassFor(statusCode int) *StatusClass {
	if statusCode < 100 || statusCode > 599 {
		return nil
	}
	klass := StatusClass(fmt.Sprintf("%dxx", statusCode/100))
	return &klass
}

// OutcomeForStatus maps a response status to the outcome the middleware
// reports: below 400 executed, 400 to 499 failed, 500 to 599 unknown (1.17.0;
// failed before): a server error does not say whether the action took effect.
func OutcomeForStatus(statusCode int) *Outcome {
	if StatusClassFor(statusCode) == nil {
		return nil
	}
	outcome := OutcomeExecuted
	if statusCode >= 500 {
		outcome = OutcomeUnknown
	} else if statusCode >= 400 {
		outcome = OutcomeFailed
	}
	return &outcome
}

// ReportOutcomeForStatus (1.17.0) reports a verified call by the HTTP status
// the app answered with, in the background: it returns at once and never
// changes the response. A failed report is one line in Config.ErrorLog. It is
// what ReportOutcome: true does, for an app whose own gate calls Validate. It
// does nothing without an audit row id or with a status outside 100 to 599.
func (c *Client) ReportOutcomeForStatus(auditRowID string, statusCode int) {
	statusClass, outcome := StatusClassFor(statusCode), OutcomeForStatus(statusCode)
	if auditRowID == "" || statusClass == nil || outcome == nil {
		return
	}
	gate.Background(func() {
		if _, err := c.ReportOutcome(context.Background(), auditRowID, *outcome, statusClass); err != nil {
			c.logf("agentadmit: outcome report for audit row %s failed: %v", auditRowID, err)
		}
	})
}

func (c *Client) logf(format string, args ...any) {
	if c.errorLog != nil {
		c.errorLog.Printf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// ReportOutcome appends what the app observed to the audit row of a verified
// call. An error after a 2xx answer means the answer was no receipt for it; the
// report may have been stored.
func (c *Client) ReportOutcome(ctx context.Context, auditRowID string, outcome Outcome, statusClass *StatusClass) (*OutcomeReport, error) {
	if auditRowID == "" {
		return nil, newError(ErrCodeConfig, "auditRowID is required", nil)
	}
	if outcome != OutcomeExecuted && outcome != OutcomeFailed && outcome != OutcomeUnknown {
		return nil, newError(ErrCodeConfig, "outcome must be executed, failed, or unknown", nil)
	}
	if statusClass != nil {
		switch *statusClass {
		case Status1xx, Status2xx, Status3xx, Status4xx, Status5xx:
		default:
			return nil, newError(ErrCodeConfig, "statusClass must be 1xx, 2xx, 3xx, 4xx, 5xx, or nil", nil)
		}
	}
	body, err := json.Marshal(struct {
		Outcome     Outcome      `json:"outcome"`
		StatusClass *StatusClass `json:"status_class"`
	}{Outcome: outcome, StatusClass: statusClass})
	if err != nil {
		return nil, newError(ErrCodeConfig, "failed to marshal outcome request", err)
	}
	url := strings.TrimRight(c.apiURLStr, "/") + "/api/v1/audit/" + auditRowID + "/outcome"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, newError(ErrCodeConfig, "failed to build outcome request", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.withoutRedirects().Do(req)
	if err != nil {
		return nil, newError(ErrCodeServiceUnavailable, "outcome report failed", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, newError(ErrCodeServiceUnavailable, fmt.Sprintf("outcome report returned %d", resp.StatusCode), nil)
	}
	var out OutcomeReport
	receipt, err := io.ReadAll(resp.Body)
	if err == nil {
		err = json.Unmarshal(receipt, &out)
	}
	// The hosted service names the row it stored and repeats the outcome.
	if err != nil || strings.TrimSpace(out.OutcomeRowID) == "" || out.Outcome != outcome {
		return nil, newError(ErrCodeServiceUnavailable, fmt.Sprintf("outcome report returned %d with an unreadable receipt; it may have been stored", resp.StatusCode), err)
	}
	return &out, nil
}

// withoutRedirects is the client's HTTP client, following no redirect: a
// followed one can turn the POST into a GET and another page into the answer.
func (c *Client) withoutRedirects() *http.Client {
	direct := *c.http
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &direct
}
