package agentadmit

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 1.16.0: the revoke answer's signed revocation receipt (and the reason when
// none came back) is kept on RevokeResponse; before, json.Unmarshal into the
// four-field struct dropped it.

func revokeAgainst(t *testing.T, body string) *RevokeResponse {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/revoke" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	client, err := New(Config{APIKey: "aa_test_dummy", VerifyURL: server.URL, APIURL: server.URL, MaxRetries: 0})
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Revoke(RevokeRequest{ConnectionID: "conn_abc"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRevoke_KeepsReceipt(t *testing.T) {
	res := revokeAgainst(t, `{"ok":true,"connection_id":"conn_abc","revoked_at":"2026-12-15T21:00:00.000Z","tokens_revoked":true,"revocation_receipt":"aaa.bbb.ccc"}`)
	if res.RevocationReceipt != "aaa.bbb.ccc" || res.RevocationReceiptUnavailable != "" {
		t.Fatalf("receipt = %q, unavailable = %q", res.RevocationReceipt, res.RevocationReceiptUnavailable)
	}
	if !res.OK || res.ConnectionID != "conn_abc" || !res.TokensRevoked || res.RevokedAt == "" {
		t.Fatalf("existing fields changed: %+v", res)
	}
}

func TestRevoke_ReceiptUnavailableReason(t *testing.T) {
	res := revokeAgainst(t, `{"ok":true,"connection_id":"conn_abc","revoked_at":"t","tokens_revoked":true,"revocation_receipt":null,"revocation_receipt_unavailable":"ledger_write_failed"}`)
	if res.RevocationReceipt != "" || res.RevocationReceiptUnavailable != "ledger_write_failed" {
		t.Fatalf("receipt = %q, unavailable = %q", res.RevocationReceipt, res.RevocationReceiptUnavailable)
	}
}

func TestRevoke_AlreadyRevokedAndOlderServer(t *testing.T) {
	res := revokeAgainst(t, `{"ok":true,"already_revoked":true,"revocation_receipt":"x.y.z"}`)
	if !res.AlreadyRevoked || res.RevocationReceipt != "x.y.z" {
		t.Fatalf("%+v", res)
	}
	old := revokeAgainst(t, `{"ok":true,"connection_id":"conn_abc","revoked_at":"t","tokens_revoked":true}`)
	if old.RevocationReceipt != "" || old.AlreadyRevoked {
		t.Fatalf("an answer without the fields must leave them empty: %+v", old)
	}
}
