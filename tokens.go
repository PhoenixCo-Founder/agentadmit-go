package agentadmit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"
)

// DurationSeconds expresses the tri-state `duration_seconds` field on
// IssueTokenRequest:
//
//   - nil (field left unset)         → omitted from the JSON; the hosted
//     service applies its default (30 days)
//   - DurationUntilRevoked()         → explicit JSON null; the connection
//     lasts until revoked
//   - Duration(n)                    → explicit duration in seconds
//     (60–31536000)
type DurationSeconds struct {
	value *int64
}

// Duration returns a DurationSeconds carrying an explicit duration in seconds.
func Duration(seconds int64) *DurationSeconds {
	return &DurationSeconds{value: &seconds}
}

// DurationUntilRevoked returns a DurationSeconds that marshals as explicit
// JSON null — the connection lasts until revoked.
func DurationUntilRevoked() *DurationSeconds {
	return &DurationSeconds{}
}

// MarshalJSON implements json.Marshaler.
func (d *DurationSeconds) MarshalJSON() ([]byte, error) {
	if d == nil || d.value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*d.value)
}

// IssueTokenRequest is the body for POST /api/v1/apps/{app_id}/token.
type IssueTokenRequest struct {
	// UserID is your app's identifier for the user the connection belongs to.
	UserID string `json:"user_id"`

	// Scopes the connection grants (must be registered on the app when any are).
	Scopes []string `json:"scopes"`

	// Role is the user's role granted on the connection. Optional.
	Role string `json:"role,omitempty"`

	// DurationSeconds controls the connection lifetime. Leave nil for the
	// hosted default (30 days), DurationUntilRevoked() for until-revoked,
	// or Duration(n) for an explicit duration. See DurationSeconds.
	DurationSeconds *DurationSeconds `json:"duration_seconds,omitempty"`

	// Purpose is the declared purpose: the user-facing reason recorded on
	// the grant at the consent moment. Optional; max 300 characters. It is
	// a review-time record only, never an enforcement input; authorization
	// decisions ride scopes, connection status, and consent.
	Purpose string `json:"purpose,omitempty"`

	// UserIntent is the user-declared intent: the user's own words, typed
	// at the consent moment (distinct from Purpose, which is the app's
	// words). Optional; max 300 characters. It is a review-time record
	// only, never an enforcement input; authorization decisions ride
	// scopes, connection status, and consent.
	UserIntent string `json:"user_intent,omitempty"`

	// Presence is an app-attested ceremony fact: set it AFTER verifying and
	// consuming your app's own fresh, purpose-bound WebAuthn/passkey
	// attestation for this mint. Optional; nil means no ceremony fact. See
	// AppAttestedPresence for the contract and honesty ceiling.
	Presence *AppAttestedPresence `json:"presence,omitempty"`
}

// AppAttestedPresence is a ceremony fact your app attests at token issuance.
//
// The SDK forwards it to the hosted mint as
// presence {verified: true, uv: true, method, verified_at}; the hosted
// service stores it method-prefixed "app:<method>" — the provenance marker
// that keeps app-attested facts distinct from hosted-witnessed ceremonies.
//
// Honesty ceiling: this is YOUR attestation, recorded and provenance-marked,
// not witnessed by AgentAdmit and not independently verifiable. Only attest
// a ceremony that verified the user with UV (biometric or PIN user
// verification); verified/uv serialize as literal true and cannot represent
// anything else — a ceremony without UV carries no presence fact, so leave
// IssueTokenRequest.Presence nil.
//
// VerifiedAt must be set (non-zero) and recent: the hosted service enforces
// a 10-minute freshness window with 60 seconds of future clock-skew slack.
// time.Time marshals RFC 3339 with an explicit offset, which the hosted
// contract requires.
type AppAttestedPresence struct {
	// Method is your ceremony mechanism, 1-60 lowercase
	// alphanumeric/underscore characters (e.g. "my_webauthn").
	Method string

	// VerifiedAt is when the ceremony completed.
	VerifiedAt time.Time
}

// MarshalJSON implements json.Marshaler, emitting the literal-true
// verified/uv fields of the hosted contract.
func (p AppAttestedPresence) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Verified   bool      `json:"verified"`
		UV         bool      `json:"uv"`
		Method     string    `json:"method"`
		VerifiedAt time.Time `json:"verified_at"`
	}{true, true, p.Method, p.VerifiedAt})
}

// presenceMethodRE is the hosted contract for AppAttestedPresence.Method.
var presenceMethodRE = regexp.MustCompile(`^[a-z0-9_]+$`)

// maxPresenceMethodChars is the maximum length of a presence method,
// matching the hosted service's limit.
const maxPresenceMethodChars = 60

// maxPurposeChars is the maximum length of a declared purpose, matching the
// hosted service's limit.
const maxPurposeChars = 300

// maxUserIntentChars is the maximum length of a user-declared intent,
// matching the hosted service's limit.
const maxUserIntentChars = 300

// IssueTokenResponse is returned by POST /api/v1/apps/{app_id}/token.
type IssueTokenResponse struct {
	// Token is the self-describing connection token (ag_ct_…). Give it to
	// the user's agent; it is single-use and short-lived.
	Token        string   `json:"token"`
	ExchangeURL  string   `json:"exchange_url"`
	ExpiresAt    string   `json:"expires_at"`
	ExpiresIn    int      `json:"expires_in"`
	ConnectionID string   `json:"connection_id"`
	Scopes       []string `json:"scopes"`
}

// IssueToken issues a connection token for one of your users.
// Calls POST /api/v1/apps/{app_id}/token on the AgentAdmit hosted service.
func (c *Client) IssueToken(appID string, req IssueTokenRequest) (*IssueTokenResponse, error) {
	return c.IssueTokenContext(context.Background(), appID, req)
}

// IssueTokenContext is the context-aware variant of IssueToken.
func (c *Client) IssueTokenContext(ctx context.Context, appID string, req IssueTokenRequest) (*IssueTokenResponse, error) {
	if n := utf8.RuneCountInString(req.Purpose); n > maxPurposeChars {
		return nil, fmt.Errorf("agentadmit: purpose exceeds %d characters (got %d)", maxPurposeChars, n)
	}
	if n := utf8.RuneCountInString(req.UserIntent); n > maxUserIntentChars {
		return nil, fmt.Errorf("agentadmit: user_intent exceeds %d characters (got %d)", maxUserIntentChars, n)
	}
	if req.Presence != nil {
		// Validate against the hosted contract before any HTTP call — a
		// malformed fact would 400 at the hosted mint (and a zero VerifiedAt
		// would serialize as year 1, failing the freshness window).
		if !presenceMethodRE.MatchString(req.Presence.Method) || len(req.Presence.Method) > maxPresenceMethodChars {
			return nil, fmt.Errorf("agentadmit: presence method must be 1-%d lowercase alphanumeric/underscore characters", maxPresenceMethodChars)
		}
		if req.Presence.VerifiedAt.IsZero() {
			return nil, fmt.Errorf("agentadmit: presence verified_at must be set (the ceremony that authorized this mint just happened)")
		}
	}
	respBytes, _, err := c.callManagementAPI(ctx, http.MethodPost, "/api/v1/apps/"+appID+"/token", req)
	if err != nil {
		return nil, err
	}
	var result IssueTokenResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("agentadmit: decode issue token response: %w", err)
	}
	return &result, nil
}

// ExchangeRequest is the body for POST /api/v1/exchange.
type ExchangeRequest struct {
	// Token is the ag_ct_… connection token (preferred). Provide Token or Secret.
	Token         string                 `json:"token,omitempty"`
	Secret        string                 `json:"secret,omitempty"`
	AgentLabel    string                 `json:"agent_label,omitempty"`
	AgentID       string                 `json:"agent_id,omitempty"`
	AgentMetadata map[string]interface{} `json:"agent_metadata,omitempty"`
	// AgentPlatform is the agent app or runtime the agent says it runs in.
	// Reported by the agent, unverified; omitted when empty.
	AgentPlatform string `json:"agent_platform,omitempty"`
	// AgentModel is the AI model the agent says it runs on. Reported by the
	// agent, unverified; omitted when nil. The hosted service records both
	// and never lets them decide the outcome of the exchange.
	AgentModel *AgentReportedModel `json:"agent_model,omitempty"`
}

// ExchangeResponse is returned by POST /api/v1/exchange.
type ExchangeResponse struct {
	AccessToken  string                 `json:"access_token"`
	TokenType    string                 `json:"token_type"`
	ExpiresIn    int                    `json:"expires_in"`
	Scopes       []string               `json:"scopes"`
	Role         string                 `json:"role"`
	ConnectionID string                 `json:"connection_id"`
	App          map[string]interface{} `json:"app,omitempty"`
	Endpoints    map[string]interface{} `json:"endpoints,omitempty"`
}

// Exchange swaps a single-use connection token for an access token.
// Calls POST /api/v1/exchange — unauthenticated by design: the connection
// token itself is the credential, so the operator API key is NOT sent.
func (c *Client) Exchange(req ExchangeRequest) (*ExchangeResponse, error) {
	return c.ExchangeContext(context.Background(), req)
}

// ExchangeContext is the context-aware variant of Exchange.
func (c *Client) ExchangeContext(ctx context.Context, req ExchangeRequest) (*ExchangeResponse, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("agentadmit: marshal exchange request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL()+"/api/v1/exchange", bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("agentadmit: build request: %w", err)
	}
	// No Authorization header — the connection token is the credential.
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("agentadmit: exchange request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("agentadmit: read response body: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("agentadmit: exchange returned %d: %s", resp.StatusCode, string(respBytes))
	}

	var result ExchangeResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("agentadmit: decode exchange response: %w", err)
	}
	return &result, nil
}

// RevokeRequest is the body for POST /api/v1/revoke.
type RevokeRequest struct {
	ConnectionID string `json:"connection_id"`
	Reason       string `json:"reason,omitempty"`
}

// RevokeResponse is returned by POST /api/v1/revoke.
type RevokeResponse struct {
	OK            bool   `json:"ok"`
	ConnectionID  string `json:"connection_id"`
	RevokedAt     string `json:"revoked_at"`
	TokensRevoked bool   `json:"tokens_revoked"`
	// AlreadyRevoked is true when the connection was revoked before this call.
	AlreadyRevoked bool `json:"already_revoked,omitempty"`
	// RevocationReceipt is a signed record of when the app revoked the
	// agent's access: a compact JWS signed with the app's key, pointing at
	// the connection_revoked row of the consent trail. Hand it to the person
	// who revoked; anyone can check it with verify-revocation-receipt.mjs
	// (github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at
	// GET /api/v1/apps/{app_id}/signing-keys. It does not prove the agent
	// stopped: a call already past verification when the revoke landed still
	// finishes. On an already-revoked connection it is the receipt for the
	// original revoke. Empty when RevocationReceiptUnavailable is set.
	RevocationReceipt string `json:"revocation_receipt,omitempty"`
	// RevocationReceiptUnavailable says why no receipt came back:
	// "ledger_write_failed", "signing_key_unavailable" or "no_ledger_row".
	// The connection is revoked either way.
	RevocationReceiptUnavailable string `json:"revocation_receipt_unavailable,omitempty"`
}

// Revoke revokes a connection (and its access tokens).
// Calls POST /api/v1/revoke on the AgentAdmit hosted service.
func (c *Client) Revoke(req RevokeRequest) (*RevokeResponse, error) {
	return c.RevokeContext(context.Background(), req)
}

// RevokeContext is the context-aware variant of Revoke.
func (c *Client) RevokeContext(ctx context.Context, req RevokeRequest) (*RevokeResponse, error) {
	respBytes, _, err := c.callManagementAPI(ctx, http.MethodPost, "/api/v1/revoke", req)
	if err != nil {
		return nil, err
	}
	var result RevokeResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("agentadmit: decode revoke response: %w", err)
	}
	return &result, nil
}
