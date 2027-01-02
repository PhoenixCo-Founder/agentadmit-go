# AgentAdmit SDK for Go

User-mediated AI agent authorization for Go apps. Supports **net/http**, **Gin**, **Echo**, and **MCP servers**.

> **Get started:** Sign up at [agentadmit.com](https://agentadmit.com) → Get your test keys → Install the SDK → Build.
> Test keys are available immediately after signup. Live keys become available when you subscribe an app.

> **Where the consent step runs (live keys).** The agent grant is approved on the AgentAdmit **hosted consent page**, opened on your app's behalf: your backend creates a consent session (`POST /api/v1/apps/{app_id}/consent-sessions`) with your live key and sends the signed-in user to the returned `session_url`. Scope selection, duration, intent, existing-grant review, the passkey ceremony, and the one-time token all happen there. **Direct token issuance (`POST /api/v1/apps/{app_id}/token`, and this SDK's issue-token helpers and any SDK-mounted `generate-token` route) is a sandbox facility for `aa_test_` keys only; a live key receives `403 hosted_consent_required`.** Verification (`/verify`) is unchanged and is the core of this SDK. Full walkthrough: [App Owner Guide, Step 4](https://agentadmit.com/docs/app-owner-guide).

## Installation

```bash
go get github.com/PhoenixCo-Founder/agentadmit-go
```

## Quickstart

Three functions in this example are your app's own: `signedInUserID(r *http.Request) string` (your sign-in check, `""` when nobody is signed in), `ordersFor(owner string) []Order` and `storeOrder(owner string, body io.Reader) error`.

```go
package main

import (
    "encoding/json"
    "log"
    "net/http"
    "os"

    "github.com/PhoenixCo-Founder/agentadmit-go"
)

func main() {
    client, err := agentadmit.New(agentadmit.Config{
        APIKey: os.Getenv("AGENTADMIT_API_KEY"),
    })
    if err != nil {
        log.Fatal(err)
    }
    log.Fatal(http.ListenAndServe(":8080", routes(client)))
}

func routes(client *agentadmit.Client) http.Handler {
    mux := http.NewServeMux()

    // Agents: the data owner's consent for external agents, then the scope.
    // People: passed through, so your own sign-in check decides.
    mux.Handle("GET /api/orders",
        client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{
            RequiredScope: "read:orders",
        })(http.HandlerFunc(getOrders)))

    // A route that changes something: also report how an agent's call ended.
    mux.Handle("POST /api/orders",
        client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{
            RequiredScope: "create:orders",
            ReportOutcome: true,
        })(http.HandlerFunc(createOrder)))

    return mux
}

// Whose records: the user in the agent's token, or your own signed-in user.
func ownerID(r *http.Request) string {
    if agent := agentadmit.TokenFromContext(r.Context()); agent != nil {
        return agent.UserID
    }
    return signedInUserID(r) // "" if not signed in
}

func getOrders(w http.ResponseWriter, r *http.Request) {
    owner := ownerID(r)
    if owner == "" {
        http.Error(w, "not signed in", http.StatusUnauthorized)
        return
    }
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(ordersFor(owner))
}

func createOrder(w http.ResponseWriter, r *http.Request) {
    owner := ownerID(r)
    if owner == "" {
        http.Error(w, "not signed in", http.StatusUnauthorized)
        return
    }
    if err := storeOrder(owner, r.Body); err != nil {
        http.Error(w, "order not stored", http.StatusInternalServerError)
        return
    }
    w.WriteHeader(http.StatusCreated) // an answer that is written is reported
}
```

`CallerConsentMiddleware` is the gate for a route an agent may call; Gin and Echo have the same gate (see [Checking User Consent](#checking-user-consent)). `client.Middleware` checks the scope only: it does not read whether the data owner allows external agents, so do not use it alone on a route that serves a user's data. The gate does not sign people in; your handler does. `ReportOutcome` on the gate is new in 1.17.0 (see [Outcome Reporting](#outcome-reporting)).

To check a token yourself, call `Validate`; it checks the token and the scopes, and the consent verdict is on `info.Consent` for you to read:

```go
info, err := client.Validate(token, []string{"read:orders"})
if err != nil {
    // see Error Handling below
}
// info.UserID, info.Scopes, info.Consent, info.AuditRowID
```

## How It Works

1. **User approves the grant on the AgentAdmit hosted consent page**, opened from your app's Agent Access page (your backend creates the consent session)
2. **User gives the token to their AI agent** - it does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it.
3. **Agent presents the token** on each API request via `Authorization: Bearer ag_at_...`
4. **Your backend validates via AgentAdmit** - one SDK call enforces scopes, logs the request, and keeps access revocable

## net/http Middleware

`CallerConsentMiddleware` decides the data owner's consent for external agents, then the scope. `client.Middleware` and `client.RequireAgentMiddleware`, and their Gin and Echo forms, check the scope only: on a route that serves a user's data put the consent gate in front of them.

```go
import "github.com/PhoenixCo-Founder/agentadmit-go"

client, _ := agentadmit.New(agentadmit.Config{
    APIKey: os.Getenv("AGENTADMIT_API_KEY"),
})

mux := http.NewServeMux()

// Requests without a Bearer token pass through to your existing auth.
// For requests with an AgentAdmit token: consent, then scope.
mux.Handle("/api/workouts",
    client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{RequiredScope: "read:workouts"})(http.HandlerFunc(getWorkouts)))

mux.Handle("/api/workouts/create",
    client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{RequiredScope: "create:workouts"})(http.HandlerFunc(createWorkout)))

http.ListenAndServe(":8080", mux)
```

> **Security note:** `CallerConsentMiddleware` and `client.Middleware` serve
> both kinds of callers. Requests that carry an AgentAdmit Bearer token are
> validated and checked; requests with no token pass through to your handler unchanged. This means
> your handler will be called with `tokenInfo == nil` for regular user
> requests. **You must enforce your own user authentication** for those
> requests - either in the handler itself (check `tokenInfo != nil` else apply
> your session/JWT check) or via a separate auth middleware that runs
> alongside this one. Never expose protected data to callers who present
> neither an AgentAdmit token nor valid user credentials.
>
> If a route should only ever be accessible by AI agents (never by regular
> users), put `client.RequireAgentMiddleware` behind the consent gate - it
> always demands a valid AgentAdmit token and has no unauthenticated
> pass-through path.

Access validated token info in your handler:

```go
func getWorkouts(w http.ResponseWriter, r *http.Request) {
    owner := signedInUserID(r) // your own sign-in check, "" if not signed in
    if tokenInfo := agentadmit.TokenFromContext(r.Context()); tokenInfo != nil {
        owner = tokenInfo.UserID // agent request
    }
    if owner == "" {
        http.Error(w, "not signed in", http.StatusUnauthorized)
        return
    }
    json.NewEncoder(w).Encode(workoutsFor(owner))
}
```

## Gin Middleware

```go
import (
    "github.com/PhoenixCo-Founder/agentadmit-go"
    aggin "github.com/PhoenixCo-Founder/agentadmit-go/gin"
    "github.com/gin-gonic/gin"
)

client, _ := agentadmit.New(agentadmit.Config{
    APIKey: os.Getenv("AGENTADMIT_API_KEY"),
})

r := gin.Default()
r.GET("/api/workouts", aggin.CallerConsent(client, agentadmit.CallerConsentOptions{RequiredScope: "read:workouts"}), func(c *gin.Context) {
    owner := signedInUserID(c.Request) // your own sign-in check, "" if not signed in
    if tokenInfo := aggin.GetTokenInfo(c); tokenInfo != nil {
        owner = tokenInfo.UserID // agent request
    }
    if owner == "" {
        c.JSON(401, gin.H{"error": "not_signed_in"})
        return
    }
    c.JSON(200, gin.H{"workouts": workoutsFor(owner)})
})

r.Run(":8080")
```

## Echo Middleware

```go
import (
    "github.com/PhoenixCo-Founder/agentadmit-go"
    agecho "github.com/PhoenixCo-Founder/agentadmit-go/echo"
    "github.com/labstack/echo/v4"
)

// Note: the subpackage is named agecho to avoid collision with Echo's own package name.
// Import with alias: agecho "github.com/PhoenixCo-Founder/agentadmit-go/echo"

client, _ := agentadmit.New(agentadmit.Config{
    APIKey: os.Getenv("AGENTADMIT_API_KEY"),
})

e := echo.New()
// getWorkouts reads agecho.GetTokenInfo(c), nil for a person, and checks your own
// sign-in then, as in the Gin example.
e.GET("/api/workouts", getWorkouts, agecho.CallerConsent(client, agentadmit.CallerConsentOptions{RequiredScope: "read:workouts"}))

e.Start(":8080")
```

## MCP Server Integration

MCP servers are the primary target for the Go SDK. Go is one of the most popular languages for building MCP servers, and AgentAdmit is the natural auth layer underneath.

The pattern: extract the AgentAdmit token from the tool's `arguments`, validate it, check the data owner's consent, then execute.

```go
import "github.com/PhoenixCo-Founder/agentadmit-go"

// Initialize once at server startup
client, _ := agentadmit.New(agentadmit.Config{
    APIKey: os.Getenv("AGENTADMIT_API_KEY"),
})

// In your JSON-RPC tool/call handler:
func handleToolCall(ctx context.Context, req JSONRPCRequest) JSONRPCResponse {
    var params struct {
        Name      string                 `json:"name"`
        Arguments map[string]interface{} `json:"arguments"`
    }
    json.Unmarshal(req.Params, &params)

    // 1. Extract the token from the tool arguments
    token, _ := params.Arguments["agentadmit_token"].(string)

    // 2. The scope of this tool; a tool without one is refused
    scope := toolScopes[params.Name] // e.g. "get_workouts": "read:workouts"
    if scope == "" {
        return jsonRPCError(errors.New("unknown tool"))
    }

    // 3. Verify, declaring that scope; the hosted service decides consent
    //    first. A refused call is an error, a confirm-each-time scope included.
    //    No scope list here: it would be checked before the consent.
    tokenInfo, err := client.ValidateContextWithTelemetry(ctx, token, nil,
        &agentadmit.VerifyTelemetry{ScopeUsed: scope, ConsentFirst: true})
    if err != nil {
        return jsonRPCError(err)
    }

    // 4. The data owner's consent for external agents, then the scope. Without
    //    a verdict, ask the Consent Ledger; no answer there refuses the call.
    consent := tokenInfo.Consent
    if consent == nil {
        if tokenInfo.UserID == "" {
            return jsonRPCError(errors.New("consent_unavailable"))
        }
        if consent, err = client.CheckConsentContext(ctx, tokenInfo.UserID, agentadmit.CallerClassExternalAgent, nil); err != nil {
            return jsonRPCError(err)
        }
    }
    if !consent.Granted {
        return jsonRPCError(errors.New("consent_not_granted"))
    }
    if !slices.Contains(tokenInfo.Scopes, scope) {
        return jsonRPCError(errors.New("insufficient_scope"))
    }

    // 5. Execute the tool
    return executeTool(params.Name, params.Arguments, tokenInfo)
}
```

This example does not carry a confirmation: a tool whose scope is confirm-each-time stays refused. To offer one, also set `RequestDigest` and `ActionSummary` on the telemetry, give the agent the confirmation of the refusal without running the tool, and set its `action_session_id` as `ActionAttestationID` on the retry (see [Confirm Each Time](#confirm-each-time-exercise-time-human-confirmation)).

Your MCP tool schema should declare `agentadmit_token` as a required parameter so agents know to include it:

```go
ToolDefinition{
    Name: "get_workouts",
    InputSchema: InputSchema{
        Properties: map[string]Property{
            "agentadmit_token": {
                Type:        "string",
                Description: "AgentAdmit access token (ag_at_...). User obtains this from your app.",
            },
        },
        Required: []string{"agentadmit_token"},
    },
}
```

See [`examples/mcp-server/main.go`](examples/mcp-server/main.go) for a complete, working MCP server example with multiple tools, proper JSON-RPC error codes, and scope-per-tool mapping.

## Error Handling

```go
info, err := client.Validate(token, []string{"read:workouts"})
if err != nil {
    var aaErr *agentadmit.AgentAdmitError
    if errors.As(err, &aaErr) {
        switch aaErr.Code {
        case agentadmit.ErrCodeInvalidToken:
            // Token expired, revoked, or invalid → 401
        case agentadmit.ErrCodeInsufficientScopes:
            // Token valid but lacks required scopes → 403
        case agentadmit.ErrCodeServiceUnavailable:
            // AgentAdmit API unreachable → 503
        case agentadmit.ErrCodeConfig:
            // Misconfigured client (bad API key, etc.) → check startup
        }
    }
}

// Or use the convenience helpers:
if agentadmit.IsInvalidToken(err) { /* 401 */ }
if agentadmit.IsInsufficientScopes(err) { /* 403 */ }
if agentadmit.IsServiceUnavailable(err) { /* 503 */ }
```

## Configuration

```go
client, err := agentadmit.New(agentadmit.Config{
    APIKey:    "aa_test_...",               // Required. From agentadmit.com.
    VerifyURL: "https://api.agentadmit.com/api/v1/verify", // Optional. Default shown.
    Timeout:   5 * time.Second,             // Optional. Default: 5s.
    ErrorLog:  log.Default(),               // Optional (1.17.0). Default: the log package's standard logger.
})
```

`ErrorLog` gets one line when an outcome report that was sent in the background fails, and one when `ClassifyNonAgent` returns an unknown value. If you set `VerifyURL` or `APIURL`, give the final `https://` address: since 1.17.0 the client follows no redirect on a verify call, a consent check or an outcome report.

## Checking User Consent

AgentAdmit can host per-user consent switches for three independent caller classes: `human_session`, `in_app_ai`, and `external_agent`. No class's setting implies another's.

**External agents:** the verify response already carries the verdict on `TokenInfo.Consent` (nil when absent):

```go
info, err := client.Validate(token, nil) // nil: no scope is checked here
if err == nil && info.Consent != nil && !info.Consent.Granted {
    // the data owner has switched external agents off: return your own 403
}
```

A nil verdict is no grant: ask `CheckConsent` with `agentadmit.CallerClassExternalAgent` then, or let the gate below do it.

**Human sessions and in-app AI** never hold AgentAdmit tokens, so ask directly:

```go
verdict, err := client.CheckConsent("user_8842", agentadmit.CallerClassInAppAI, nil)
if err == nil && !verdict.Granted {
    // do not run AI over this user's data
}
```

Consent is orthogonal to revocation: a denied verdict means your app returns its own 403; the connection and token stay valid so the user can flip consent back on without re-connecting. Write switches through `PUT /api/v1/consent/settings` from your backend; export the audit trail with `GET /api/v1/consent/export` (every plan).

**One-middleware drop-in.** Instead of wiring the three paths by hand, `CallerConsentMiddleware` classifies the caller from the credential and evaluates the right independent path:

```go
mux.Handle("/api/records",
    client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{
        // derive the class from your own credential structure, never caller input
        ClassifyNonAgent: func(r *http.Request) string {
            if r.Header.Get("X-Internal-AI") == internalSecret {
                return agentadmit.CallerClassInAppAI
            }
            return agentadmit.CallerClassHumanSession
        },
        ResolveDataOwnerID: func(r *http.Request) string { return r.URL.Query().Get("owner_id") },
        RequiredScope:      "read:records",
    })(yourHandler),
)
// Downstream: agentadmit.CallerClassFromContext(ctx), agentadmit.TokenFromContext(ctx)
// on the agent path, agentadmit.ConsentVerdictFromContext(ctx) on ledger-gated paths.
```

In-app AI goes through the Consent Ledger and is refused when that gives no clear answer; the human path defers to your own permission model unless `GateHuman` is set. For an agent the data owner is the user in its token (`TokenInfo.UserID`), not the id in the address: check in your handler that the two agree. It is a consent gate, not an authenticator, so mount it after your own authentication.

What the gate does with an agent's call:

- **Consent first, then scope.** When the data owner has switched external agents off, the agent gets 403 `consent_not_granted` and learns nothing about scopes. When the verify answer carries no clear verdict, the Consent Ledger is asked; when that gives no clear answer either, the call is refused with 503 `consent_unavailable`.
- **One verify call.** Since 1.17.0, a scope middleware behind this gate on the same route uses its answer when it would ask the hosted service nothing new. It verifies again when it enforces another scope, or a scope this gate did not name, when it sends a summary, a body digest or money, or when a middleware between the two hands on another request (cloned headers, a replaced body or URL). Each successful verify counts toward the daily limit on calls the user set.
- **Scope groups.** The verdict in a verify answer covers external agents as a whole, not a single group. With `ScopeGroup` set, since 1.17.0 a permitted agent call also asks the Consent Ledger for that group: one more hosted call, counted like any consent check. Earlier versions did not ask when verify had answered, so a group the user had switched off could still be served.
- **A scope group on a confirm-each-time route.** Give the group to this gate and the scope to a scope gate behind it. The group can only be asked for after the verify call, which names the owner. With both on this gate, the user can be asked to confirm, or a confirmation can be used up, for a call the group then refuses. The refused call never reaches your handler.
- **Your own classifier.** `ClassifyNonAgent` answers `human_session` or `in_app_ai`, from the credential, never from a value the caller can set. Any other answer, `external_agent` included, is treated as a person's call, and since 1.17.0 logged once as an error, without the value.

**Gin and Echo:** the same middleware is available as framework-native adapters wrapping the identical core logic — `aggin.CallerConsent(client, opts)` (a `gin.HandlerFunc`) and `agecho.CallerConsent(client, opts)` (an `echo.MiddlewareFunc`). On permitted requests the caller class and verdict ride the request context and `GetTokenInfo` works as usual:

```go
r.GET("/api/records", aggin.CallerConsent(client, agentadmit.CallerConsentOptions{
    ResolveDataOwnerID: func(req *http.Request) string { return req.URL.Query().Get("owner_id") },
    RequiredScope:      "read:records",
}), recordsHandler)

e.GET("/api/records", recordsHandler, agecho.CallerConsent(client, agentadmit.CallerConsentOptions{
    RequiredScope: "read:records",
}))
```

## Presence Verification

The verify response can also carry a human-presence fact on `TokenInfo.Presence` (nil when absent): whether the human who authorized the connection completed a WebAuthn presence ceremony on the consent page. Gate sensitive actions with `IsPresenceVerified()`:

```go
info, err := client.Validate(token, nil)
if err == nil && !info.IsPresenceVerified() {
    // the connection was minted without a completed presence ceremony:
    // return your own 403 for actions that require a present human
}
```

`IsPresenceVerified()` is strict: it returns true only when the platform sent `presence.verified: true`. Older servers omit the block entirely, and connections minted without a ceremony report `verified: false`; both read as not verified, so presence-gated actions fail closed.

## Issuing & Exchanging Tokens

Issue a connection token for one of your users, hand it to their agent, and the agent exchanges it for an access token:

```go
// duration_seconds is tri-state:
//   unset                              → AgentAdmit default (30 days)
//   agentadmit.DurationUntilRevoked()  → until the user revokes
//   agentadmit.Duration(3600)          → explicit seconds (60–31536000)
issued, err := client.IssueToken("app_abc123", agentadmit.IssueTokenRequest{
    UserID:          "user_42",
    Scopes:          []string{"read:orders"},
    DurationSeconds: agentadmit.DurationUntilRevoked(),
})

// Agent side - no API key needed; the connection token is the credential.
granted, err := client.Exchange(agentadmit.ExchangeRequest{
    Token:      issued.Token, // ag_ct_…
    AgentLabel: "MyAssistant",
})
// granted.AccessToken (ag_at_…), granted.Scopes, granted.ConnectionID

// Revoke when the user disconnects the agent.
_, err = client.Revoke(agentadmit.RevokeRequest{ConnectionID: granted.ConnectionID})
```

Since 1.16.0 the answer carries `RevocationReceipt`: a signed record of when the app revoked the agent's access (a JWS signed with your app's key, pointing at the revoke's row on the consent trail). Give it to the person who revoked; anyone can check it with `verify-revocation-receipt.mjs` from [agentadmit-verifiers](https://github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at `GET /api/v1/apps/{app_id}/signing-keys`. It does not prove the agent stopped: a call already past verification when the revoke lands still finishes. When none came back, `RevocationReceiptUnavailable` says why; the connection is revoked either way.


## Declared Purpose

Declared purpose: the user-facing reason recorded on the grant at the consent moment. It is a review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Declare it when issuing a connection token (optional, max 300 characters — the SDK rejects longer values before calling the API):

```go
issued, err := client.IssueToken("app_abc123", agentadmit.IssueTokenRequest{
    UserID:  "user_42",
    Scopes:  []string{"read:orders"},
    Purpose: "Rebook my Tuesday class when a spot opens",
})
```

It comes back on verification as `TokenInfo.Purpose`, so your handlers and audit logs can show reviewers why the user connected the agent. An empty string means no purpose was declared:

```go
info, err := client.Validate(token, []string{"read:orders"})
if err == nil && info.Purpose != "" {
    log.Printf("request under declared purpose: %q", info.Purpose)
}
```

Do not branch authorization on `Purpose` — grant or deny with scopes, connection status, and consent, and treat the purpose as context for humans reviewing the connection later.

## User-Declared Intent

User-declared intent: the user's own words, typed at the consent moment. Where `Purpose` is the app's words (why the app wants access), `UserIntent` is what the user said they want done. It is a review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Declare it when issuing a connection token (optional, max 300 characters — the SDK rejects longer values before calling the API):

```go
issued, err := client.IssueToken("app_abc123", agentadmit.IssueTokenRequest{
    UserID:     "user_42",
    Scopes:     []string{"read:orders"},
    Purpose:    "Rebook my Tuesday class when a spot opens",
    UserIntent: "just rebook my tuesday spin class, nothing else",
})
```

It flows exactly like the declared purpose: recorded on the grant, returned on verification, and carried on the connection's audit rows and ledger events. When the hosted presence ceremony runs, it is included in the verifiable-consent-evidence commitment alongside the declared purpose. It comes back on verification as `TokenInfo.UserIntent`; an empty string means the user declared nothing:

```go
info, err := client.Validate(token, []string{"read:orders"})
if err == nil && info.UserIntent != "" {
    log.Printf("user's declared intent: %q", info.UserIntent)
}
```

Do not branch authorization on `UserIntent` — grant or deny with scopes, connection status, and consent, and treat the user's words as context for humans reviewing the connection later.

## Agent Designation

On AgentAdmit's consent page the user says which agent app a connection is for and, optionally, which AI model family it mainly uses. That is the user's statement, recorded with the grant; it is not a verified identity of the agent. Separately, an agent may report its own platform and model when it redeems the connection token; that is unverified too.

Both come back on verification as `TokenInfo.DesignatedAgent` and `TokenInfo.AgentReported`. Each is `nil` when the connection carries none:

```go
info, err := client.Validate(token, []string{"read:orders"})
if err == nil {
    if d := info.DesignatedAgent; d != nil {
        // d.AgentID, d.Name, d.Source == "user_declared", d.Model (nil when not named)
        log.Printf("named by the user: %s", d.Name)
    }
    if r := info.AgentReported; r != nil && r.Model != nil {
        log.Printf("reported by the agent: %s", r.Model.ID)
    }
}
```

Use `DesignatedAgent.Name` when you tell a user which of their connections did something: it is the name they chose. `AgentID` and `Model.ModelID` are the ids of your list entries, and are empty when the user typed a name that is not on your list. In middleware, read them from `TokenFromContext(ctx)`. The strict readers are exported as `ParseDesignatedAgent` and `ParseAgentReported`.

If your code redeems connection tokens with `Exchange`, set `AgentPlatform` and `AgentModel` on `ExchangeRequest` to pass along what the agent says it runs on (since 1.14.1).

Do not branch authorization on either field. They are records for people reviewing a connection, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs. To act on a designation, use the hosted revoke API (`designated_agent_id`, `designated_model_id`) or your list's block setting in the dashboard.

## App-Attested Presence

If your app gates token minting behind its own embedded passkey/WebAuthn ceremony, AgentAdmit never witnesses that ceremony (it is origin-bound), so by default the hosted service reports `presence.verified: false` for those connections. Attest the ceremony fact at issuance to close that gap — AFTER verifying and consuming your own fresh, purpose-bound attestation:

```go
issued, err := client.IssueToken("app_abc123", agentadmit.IssueTokenRequest{
    UserID: "user_42",
    Scopes: []string{"read:orders"},
    Presence: &agentadmit.AppAttestedPresence{
        Method:     "my_webauthn",          // lowercase alphanumeric/underscore
        VerifiedAt: attestation.CreatedAt,  // when the ceremony completed
    },
})
```

The SDK sends it as `presence: {verified: true, uv: true, method, verified_at}` — `verified`/`uv` are literal true by construction and cannot represent anything else. The hosted service validates freshness (10-minute window, 60 s future clock-skew slack) and stores the method provenance-marked `app:<method>` so app-attested facts stay distinct from ceremonies AgentAdmit witnessed itself. Introspection, the grant-event ledger, and the evidence API then carry `presence.verified: true` for the connection.

Honesty ceiling: this is your app's attestation, recorded and provenance-marked. It is not witnessed by AgentAdmit and not independently verifiable. Only attest a ceremony that verified the user with UV (biometric or PIN user verification); a ceremony without UV carries no presence fact, so leave `Presence` nil. An out-of-contract `Method` or a zero `VerifiedAt` fails client-side before any HTTP call.

## Per-Call Audit Telemetry

Every verified call can report the scope it exercised, the endpoint it hit, and the HTTP method to the app's tamper-evident audit log on the hosted service. The middleware in this package and the `gin`/`echo` subpackages does this automatically: the introspection request carries `scope_used` (the single scope the middleware is enforcing for that call), `endpoint` (the request path only — the query string is stripped before it leaves your process, since queries can carry PII), and `method` (uppercased). Each field is sent when known and omitted when not; when omitted, the audit row honestly records "not reported". Nothing new is required from you — upgrading the SDK is the whole change.

`scope_used` is only sent when the middleware enforces exactly one scope. With zero or multiple required scopes it is omitted entirely — it is never a joined list. Endpoint and method are still sent in that case. The SDK caps the fields client-side to the hosted contract: 120 characters for the scope, 500 for the path, 20 for the method.

Calling `Validate` directly (outside middleware) sends no telemetry by default. To report it from your own call sites, use the telemetry variants:

```go
info, err := client.ValidateContextWithTelemetry(ctx, token, []string{"read:orders"},
    &agentadmit.VerifyTelemetry{
        ScopeUsed: "read:orders", // the single scope this call enforces
        Endpoint:  r.URL.Path,    // path only; the SDK strips any query string
        Method:    r.Method,      // uppercased by the SDK
    })
```

`agentadmit.RequestTelemetry(r, scopes...)` builds that struct from an inbound `*http.Request` with the same sanitization the middleware uses.

`CallerConsentMiddleware` also declares its `RequiredScope` and sets the hosted
consent-first guard automatically, so consent is resolved before any scope
decision while allowed calls still receive exact per-call telemetry.

This release also closes a fail-closed gap in verification: an introspection response that reports `active: true` together with an `error` field is a refusal of that specific call, never a pass-through. The middleware maps it to HTTP 403 — `insufficient_scope` produces the same step-up body as a local scope failure (`error`, `required_scope`, `granted_scopes`), `bound_exceeded` passes the hosted `error_description`/`bound`/`renewal` fields through so the agent can relay a precise renewal request, and any unknown refusal code fails closed with a generic description. Direct callers see this as an `AgentAdmitError` with code `ErrCodeCallRefused` (or `ErrCodeInsufficientScopes` for scope refusals); use `agentadmit.IsCallRefused(err)` to detect it.

## Confirm Each Time (Exercise-Time Human Confirmation)

Some actions should never run on a standing grant alone: moving money,
sending or publishing on the user's behalf, deleting data, or touching
production. Mark those scopes `confirm_each_time: true` when you register
them. Every call that exercises one then requires a fresh human confirmation.

```go
// The consent gate in front decides the data owner's consent and names no scope.
pay := client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{})(client.MiddlewareWithOptions(agentadmit.ScopeOptions{
    ActionSummary: func(r *http.Request, body []byte) string {
        return "Pay Alex $50"
    },
}, "write:payments")(payHandler))
```

The scope middleware does not read the data owner's consent, so the consent gate
stands in front. Give the scope to the scope middleware only: the consent gate
sends no summary, and a confirmation asked for by its own scoped verify call
would not cover it. The two verify the call separately, and each successful
verify counts toward the daily limit on calls the user set.

The first call is refused with HTTP 403 and a `confirmation_required` body
that carries the staged ceremony:

```json
{
  "error": "confirmation_required",
  "error_description": "This action requires a fresh human confirmation. ...",
  "confirmation": {
    "action_session_id": "asess_abc",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_abc",
    "expires_at": "2026-09-02T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  }
}
```

The agent gives `confirmation.action_session_url` to the human. After the
human confirms on AgentAdmit's hosted page with their passkey, the agent
retries the same request with:

```http
X-AgentAdmit-Action-Attestation: asess_abc
```

The SDK always forwards that header. A route configured with
`ActionSummary` also sends a `sha256:` digest of the raw request body and the
plain-language summary, while restoring the body for the handler. The hosted
signature commits to the scope, method, endpoint, digest, and summary; a
different retry is refused. The summary is supplied by your app: AgentAdmit
shows it on the confirmation page and does not verify the description against
the request.

The net/http middleware (`MiddlewareWithOptions`,
`RequireAgentMiddlewareWithOptions`) and the `gin`/`echo` adapters
(`aggin.MiddlewareWithOptions`, `aggin.RequireAgentWithOptions`,
`agecho.MiddlewareWithOptions`, `agecho.RequireAgentWithOptions`) all write
the same 403 body. If a presented attestation is rejected, the body also
carries `attestation_status` (`already_consumed`, `action_mismatch`,
`expired`, `not_confirmed`) and `attestation_description`. A ceremony block
that does not parse strictly is dropped and the refusal stands as a generic
fail-closed 403 with no link; every other refusal class is unchanged.

Direct callers of `Validate*` see the typed refusal. It wraps
`*AgentAdmitError` (code `ErrCodeCallRefused`, `VerifyError`
`"confirmation_required"`), so existing `errors.As` gates keep working:

```go
info, err := client.ValidateContextWithTelemetry(ctx, token, []string{"write:payments"},
    agentadmit.RequestTelemetryWithOptions(r, opts, "write:payments"))
var confErr *agentadmit.ConfirmationRequiredError
if errors.As(err, &confErr) {
    // Relay confErr.Confirmation.ActionSessionURL to the human; retry with
    // X-AgentAdmit-Action-Attestation: confErr.Confirmation.ActionSessionID
}
```

`agentadmit.IsConfirmationRequired(err)` is the shorthand.

**The user can decline.** If the user taps Decline on the hosted page, the
hosted service answers the agent's retry with `confirmation_declined` and
holds that answer until `declined.hold_until`; no new ceremony is staged and
the user is not notified again. Every middleware writes a 403 with the
strictly typed `declined` block (`action_session_id`, `declined_at`,
`hold_until`, `scope`, plus nullable `method`, `endpoint`, `request_digest`,
`summary`) and `renewal`; direct callers get `*agentadmit.ConfirmationDeclinedError`
(wrapping `*AgentAdmitError`, `VerifyError` `"confirmation_declined"`, field
`Declined`), with `agentadmit.IsConfirmationDeclined(err)` as the shorthand.
Agents should relay the decline to the user and not retry unless the user
asks; only the user can lift a decline, and after the hold ends a retry stages
a fresh confirmation. A malformed `declined` block is dropped and the refusal
stands as a generic fail-closed 403 with no block.

On an accepted
retry, `agentadmit.ActionConfirmationFromContext(ctx)`,
`aggin.GetActionConfirmation(c)`, and `agecho.GetActionConfirmation(c)`
expose the strictly parsed consumed ceremony (`action_session_id`,
`consumed: true`), so an app running its own transaction step-up can treat
it as that confirmation instead of asking the human twice.

### Confirm each time: amount, currency and payee

Since 1.17.0. When a confirm-each-time call moves money, give the SDK the amount,
its currency and the payee with `ActionMoney`, next to `ActionSummary`. The SDK
sends them as `action_amount`, `action_currency` and `action_payee` on the
verify call. The hosted page shows them in a block of their own above your
summary, under the caption "Amount and payee as reported by {your app}.", and
the amount, currency and payee the person approved are part of what their
passkey signs. A call that is not a payment gives no `ActionMoney`, and no
money fields are sent for it; the body limit and read checks below are new
in 1.17.0 on every route with `ActionSummary` or `ActionMoney`.

```go
// The consent gate in front decides the data owner's consent and names no scope.
pay := client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{})(client.MiddlewareWithOptions(agentadmit.ScopeOptions{
    ActionSummary: func(r *http.Request, body []byte) string {
        return "Pay invoice 1042"
    },
    ActionMoney: func(r *http.Request, body []byte) (*agentadmit.ActionMoney, error) {
        var p struct {
            AmountText string `json:"amount_text"` // "50.00"
            Currency   string `json:"currency"`    // "USD"
            PayeeName  string `json:"payee_name"`  // "Alex Rivera" (optional)
        }
        if err := json.Unmarshal(body, &p); err != nil {
            return nil, err
        }
        money := &agentadmit.ActionMoney{Amount: p.AmountText, Currency: p.Currency}
        if p.PayeeName != "" {
            money.Payee = &p.PayeeName
        }
        return money, nil
    },
}, "write:payments")(payHandler))
```

In these notes "verify" is this middleware's own verify call. The consent gate in
front has verified the token once before it, without the scope.

- Each value is a string in one accepted form, and the SDK sends it exactly
  as you give it: nothing is trimmed, re-cased, rounded or converted. The
  currency is a capital ISO 4217 code (`USD`, `JPY`, `KWD`); the amount has
  exactly the currency's number of decimals (`"50.00"` USD, `"5000"` JPY,
  `"1.250"` KWD) and is greater than zero; the payee is 1 to 140 characters.
  `Payee` is a pointer: leave it nil when there is no payee. The App Owner
  Guide ("Amount, currency and payee") has the full rules.
- A value in another form is refused by the hosted service with HTTP 400,
  `error` `invalid_request` and an `invalid_fields` list. `Validate*` returns `*agentadmit.ActionFieldsRejectedError`
  (`InvalidFields`, `Description`), and every middleware answers the agent with
  HTTP 500 `server_error` naming the field: it is your app's value, not the
  agent's token. This middleware runs before your handler's
  validation. To answer your own 400 for a badly written amount, check it in a
  middleware between the consent gate and this one that reads the body with a
  limit (`http.MaxBytesReader`), checks a copy, and hands on exactly the bytes
  it read: `r.Body = io.NopCloser(bytes.NewReader(raw))`.
- Return `(nil, nil)` for an action without money. A returned error, a panic,
  an empty `Amount` or `Currency`, a value that is not valid UTF-8, or a body
  the SDK could not read fails the call with `*agentadmit.ActionMoneyOptionError`
  (HTTP 500 `server_error` from every middleware), and the call is not sent.
  Unlike a summary, the money is not left out silently. The answer to the
  agent is a fixed sentence, and so is the error's `Error()` text; your
  function's error is on the error's `Cause`.
- `ActionMoney` also reads the request body once (restored for your handler)
  and sends its `sha256:` digest, as `ActionSummary` does. Each callback gets
  its own copy of the body bytes and its own request to read them from, so
  nothing a callback does to those changes the digest or what your handler
  reads. The copy of the request shares its context values and a multipart form
  that was parsed earlier with the original: treat those as read-only. Your function is called
  once per call, and the same values go out on every rate-limit retry.
- On a route with `ActionSummary` or `ActionMoney` the SDK reads the body
  before the agent's token is checked (its digest goes on the verify call), so
  on a request that carries an AgentAdmit token it accepts a body of at most
  `MaxBodyBytes` (default 10 MiB, the cap `net/http` puts on a URL-encoded
  form body; it reads one byte more to tell a longer body). On the optional
  middleware (`MiddlewareWithOptions`) a request without a token passes
  through unread and unlimited, as before; the required-agent variants answer
  it with 401 without reading the body. A
  larger body is refused before it is buffered:
  the call fails with `*agentadmit.RequestTooLargeError`, every middleware
  answers HTTP 413 `request_too_large`, no callback is called and your handler
  does not run. This limit is new in 1.17.0 and applies to summary-only routes
  too; set `MaxBodyBytes` higher on a route that takes larger bodies. A
  multipart form a callback parses on its own copy of the request is removed
  when the callback returns.
- A body that cannot be read in full on such a route (an `http.MaxBytesReader`
  of your own with a lower limit, a dropped connection) is not passed on as
  if it were whole: over your own limit is HTTP 413 `request_too_large`, any
  other read error, or a body shorter than its `Content-Length` (a middleware
  ahead of this one already read it), on a summary-only route is HTTP 400
  `invalid_request`
  (`*agentadmit.RequestBodyUnreadableError`), and on a money route it is the
  money error above. Nothing is sent to verify and your handler does not run.
  Put this middleware ahead of anything that reads the body and does not put
  the same bytes back: a body read earlier and of unknown length cannot be
  told from an empty one.
- Direct callers set `VerifyTelemetry.ActionMoney` themselves; the same checks
  apply before any request.
- On the retry, give the same three values: a retry whose values differ is
  refused with `attestation_status: "action_mismatch"`.
- The `confirmation` and `declined` blocks (`Confirmation.Amount`,
  `Currency`, `Payee`) carry the three members when the action has them, and
  are unchanged when it has none.
- **The amount is the one you report.** AgentAdmit does not see the request
  itself, and the fields decide nothing: whether a call needs a confirmation
  is still the mark on the scope, and AgentAdmit sets no limit on the amount.
  Build the values from the same payload you are about to charge.

### Confirm each time: when the user has no passkey yet

A confirmation link handed to an agent can only ask a passkey that is
already on file to sign. When the user has no passkey for your app yet, the
refusal says so: `confirmation.enrollment_required` is `true`, and the 403
body tells the agent that the link alone cannot be used and that the user
should open the request from inside your app. `false` means a passkey is on
file and the link works as before. The key is left out when the hosted
service did not state it. On the typed copy it is
`ActionConfirmation.EnrollmentRequired *bool` (nil when not stated; only a
JSON boolean is kept, nothing is coerced).

Your app then opens the request for its signed-in user with
`Client.CreateOwnerLink`. The user creates a passkey and confirms on the
page it opens; on a computer that page can show a QR code to continue on the
user's phone.

```go
// Inside a route your signed-in user calls, not an agent-facing route.
func openPendingConfirmation(w http.ResponseWriter, r *http.Request) {
    user := currentUser(r) // your own session lookup
    link, err := client.CreateOwnerLink(r.Context(), r.FormValue("action_session_id"), user.ID)
    var apiErr *agentadmit.APIError
    if errors.As(err, &apiErr) {
        http.Error(w, apiErr.Code, apiErr.StatusCode) // 404, 409, 410, ...
        return
    }
    if err != nil {
        http.Error(w, "could not open the confirmation", http.StatusBadGateway)
        return
    }
    http.Redirect(w, r, link.OwnerSessionURL, http.StatusSeeOther)
}
```

Two rules:

- Call it only from a route your signed-in human uses, and pass that user's
  own id. The hosted service answers 404 when the request belongs to a
  different user than the one you name.
- Do not return `OwnerSessionURL` to an agent, and do not log it. Send it to
  the signed-in user's browser only. The SDK does not log it either.

The result is an `*agentadmit.OwnerLink` (`ActionSessionID`,
`OwnerSessionURL`, `EnrollmentRequired`, `EnrollmentReason` of `no_passkey`
or `no_eligible_authenticator` when enrollment is required, `ExpiresAt`).
An id that is not an `asess_` id of at least 20 characters, or an empty
user id or one longer than 255 characters, fails with
`ErrInvalidOwnerLinkArgument` before any request is made. A 2xx body without
a string `owner_session_url`, `action_session_id` or `expires_at`, or without a
boolean `enrollment_required`, fails with
`ErrMalformedOwnerLinkResponse`. Hosted errors (401 `invalid_api_key`, 403
`api_key_not_app_linked`, 404 `not_found`, 409 `already_consumed` or
`already_verified`, 410 `session_expired`, 429) come back as
`*agentadmit.APIError` with `StatusCode` and `Code`, and are not retried.
Calling it again for the same request is safe: a new link replaces the
previous one. Every management call (`Revoke`, `ConfigureAlerts`,
`CheckConsent`, ...) now returns `*agentadmit.APIError` for an HTTP error,
with the same message text as before.

When your app removes a user's passkeys through the API, AgentAdmit sends an
`agentadmit.passkey_removed` webhook event (it carries `removal_id` and,
under `data`, `app_user_id`, `credential_ids`, `removed`, `remaining`,
`wait_sec`, `removed_at`, `reenrollment_not_before` and `removed_by`); verify
it with the
same `VerifyWebhookSignature` helper as every other event.

## Context Support

All SDK methods accept a `context.Context` for graceful cancellation and deadline propagation:

```go
// Preferred in HTTP handlers - respects request cancellation
info, err := client.ValidateContext(r.Context(), token, scopes)
```

## Thread Safety

`*agentadmit.Client` is safe for concurrent use. Create one instance at startup and share it across all goroutines.

## Important

**Mandatory introspection.** All token validation goes through `api.agentadmit.com`. There is no self-hosted mode. No local JWT validation. No bypass. This is required for security, audit logging, and revocation that holds from the next call.

Every agent request triggers a call to AgentAdmit's introspection API. Your regular user traffic makes no such call: the HTTP middlewares send only a Bearer value that starts with `ag_at_`, so do not use that prefix for tokens of your own. The consent gate (`CallerConsentMiddleware`, `CallerConsent` in `gin` and `echo`) leaves any other Bearer value to your own authorization. The scope middleware refuses it with 401. On a route your users also call with `Authorization: Bearer`, the consent gate with `RequiredScope` does a plain scope check. Where the route needs the options of the scope middleware (`ActionSummary`, `ActionMoney`), keep that middleware and send only the agent's requests through it: those for which `ClassifyCaller` returns `CallerClassExternalAgent`.

**Admin revocation.** As the app/server operator, you can revoke any user's agent connection via `client.Revoke(RevokeRequest{ConnectionID: "..."})`, which calls `POST /api/v1/revoke` on the AgentAdmit hosted service. Your own AI agent can also trigger revocation if given the appropriate scope, enabling automated abuse detection and response.

**Embeddable admin panel.** Drop the `<AgentAdmitAdminPanel>` React component into your admin section to view all agent connections, usage metrics, billing status, and revoke any connection without leaving your app. See the React SDK for details.

**In-app AI scopes.** If your app has built-in AI features (analysis, plan generation, photo recognition), do not expose those as agent scopes. The user's AI agent can read the raw data and do the analysis itself. Exposing in-app AI endpoints to agents creates double cost: the user pays for their agent's model AND your app pays for the in-app AI call. Give agents read access to the raw data instead.

## Full Examples

| Example | Description |
|---------|-------------|
| [`examples/net-http/`](examples/net-http/) | Standard library HTTP server with middleware |
| [`examples/gin/`](examples/gin/) | Gin framework with route-level and group middleware |
| [`examples/mcp-server/`](examples/mcp-server/) | Complete MCP server with JSON-RPC, multiple tools, and token-per-call auth |

## Rate Limiting

The AgentAdmit introspection endpoint enforces rate limits. The Go SDK handles HTTP 429 responses **automatically** with exponential backoff and jitter - no changes needed in your handler or middleware code.

### Retry behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Initial delay | 1 second | First retry wait |
| Backoff multiplier | 2× | Doubles each retry |
| Cap | 30 seconds | Maximum wait per retry |
| Jitter | 0–500 ms | Random addition to each delay |
| Max retries | **3** | Configurable via `Config.MaxRetries` |

The SDK also respects the `Retry-After` response header - if present, it overrides the computed backoff delay. Context cancellation is respected during retry sleeps.

### Configuring max retries

```go
client, err := agentadmit.New(agentadmit.Config{
    APIKey:     os.Getenv("AGENTADMIT_API_KEY"),
    MaxRetries: 5, // default: 3. Set to 0 to use default (3).
})
```

### Handling exhausted retries

When all retries are exhausted, `Validate` / `ValidateContext` returns a `*RateLimitError`:

```go
info, err := client.Validate(token, requiredScopes)
if err != nil {
    var rlErr *agentadmit.RateLimitError
    if errors.As(err, &rlErr) {
        w.Header().Set("Retry-After", fmt.Sprintf("%.0f", rlErr.RetryAfter))
        http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
        return
    }
    // handle other errors...
}
```

`RateLimitError` fields:
- `RetryAfter` - seconds from `Retry-After` header (-1 if absent)
- `Limit` - `X-RateLimit-Limit` header value (-1 if absent)
- `Remaining` - `X-RateLimit-Remaining` header value (-1 if absent)
- `Reset` - `X-RateLimit-Reset` Unix timestamp (-1 if absent)
- `MaxRetries` - number of retry attempts that were made

Use `agentadmit.IsRateLimit(err)` for a quick boolean check.

## Security

- Connection Tokens are hashed (SHA-256) before storage - plaintext is never persisted (spec §5.3.1)
- All agent requests validated via mandatory introspection through AgentAdmit's hosted service
- Tokens are displayed to users once and never retrievable again
- The token is shown to the user, who gives it to the agent. It does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it

## Documentation

Full integration guide: https://agentadmit.com/docs/app-owner-guide

## Outcome Reporting

Report the calls that change something: a payment, a write, a delete. A read needs no report. The report says what your app says happened; it is not proof that the action happened.

- `executed`: the change is stored.
- `failed`: the change did not happen.
- `unknown`: your app cannot tell, for example because a service you called did not answer in time.

**Let the SDK report.** Off unless you ask for it, per route:

```go
client.CallerConsentMiddleware(agentadmit.CallerConsentOptions{
    RequiredScope: "create:orders",
    ReportOutcome: true,
})
```

The option is on the consent gate since 1.17.0 (net/http, Gin and Echo), and on the scope middlewares as `ScopeOptions{ReportOutcome: true}`. The report goes out in the background and never changes the response. By the HTTP status: below 400 is `executed`, 400 to 499 is `failed`, and since 1.17.0 500 to 599 is `unknown`, because a server error does not say whether the change was stored (before, it was `failed`, so rows written from 1.17.0 on differ). Nothing is reported for a person, for in-app AI, or when the caller left before the end, and nothing when the verify answer named no audit row. A failed report is one line in `Config.ErrorLog` (before 1.17.0 it was silent).

A report belongs to one verify call. A gate reports nothing for a call it refuses itself. Gates that share a verify call (see [Checking User Consent](#checking-user-consent)) send one report. When a gate behind the reporting gate refuses the call, the reporting gate's row is reported by the status of that refusal: `failed` for a 403, `unknown` for a 503. On a route where two gates verify for themselves, turn the option on at the last gate only.

**Write the status you mean.** Since 1.17.0 only a status that was written is reported, because a middleware further out can still answer with an error when nothing was written:

| Framework | Not reported | Reported |
|---|---|---|
| net/http | a handler that returns without writing (before: as 200) | `w.WriteHeader(http.StatusNoContent)`, or a body |
| Gin | `c.Status(204)` alone (before: reported) | `c.Status(204)` followed by `c.Writer.WriteHeaderNow()`, `c.JSON(...)`, `c.AbortWithStatus(...)` |
| Echo | a handler that never answers | `c.NoContent(204)`, `c.JSON(...)`, a returned error (by the status Echo then sends) |

**Report by hand** with the audit row id of the verified call:

```go
// In the handler. net/http: TokenFromContext(r.Context()). Behind a Gin or Echo
// gate: aggin.GetTokenInfo(c) or agecho.GetTokenInfo(c). nil for a person.
auditRowID := ""
if info := agentadmit.TokenFromContext(r.Context()); info != nil {
    auditRowID = info.AuditRowID // keep it with the job
}

// In your job, when it ends:
if auditRowID != "" { // empty: a person's call, or verify named no row
    statusClass := agentadmit.Status2xx
    if _, err := client.ReportOutcome(ctx, auditRowID, agentadmit.OutcomeExecuted, &statusClass); err != nil {
        log.Printf("outcome report failed: %v", err) // must not change the answer your app gives
    }
}
```

A job that outlives the request needs a context of its own: `r.Context()` ends with the response.

The outcome is `OutcomeExecuted`, `OutcomeFailed` or `OutcomeUnknown`; the status class is optional, `Status1xx` through `Status5xx`.

Report by hand, and leave the option off, in these cases:

- **Queued and slow work.** If the route only accepts the job, answer the agent "accepted" and keep the audit row id with the job. Report when the job ends. Never report `executed` for work that is only queued: the first report stands, and a different one for the same call is refused with 409.
- **A route that can fail after its write is stored.** The option can only say `unknown` for a server error. Your app may know that the change is stored: then report `executed` yourself.
- **A gate of your own.** If your code calls `Validate` itself, report with `info.AuditRowID`. `client.ReportOutcomeForStatus(info.AuditRowID, status)` (1.17.0) does what the option does: it returns at once and reports by the status, or not at all when the audit row id is empty.

`ReportOutcome` returns an error when the report fails: log it and go on. Since 1.17.0 a report also fails when the hosted service answers with a success status but does not name the stored row: the report may have been stored then. Sending the same outcome and status class again is safe, because it returns the row that is already there. The SDK sends a report once and does not retry it.

A hosted `already_consumed` replay diagnostic is exposed as `ConsumedReceipt`; it is review data, not authorization to run the action again.

## Data Collection & Privacy

The AgentAdmit Go SDK runs server-side and does not interact with app stores or end-user devices directly.

### What the SDK does
- Validates AgentAdmit tokens by calling AgentAdmit's hosted introspection endpoint (`https://api.agentadmit.com/api/v1/verify`) on every agent request - this is mandatory introspection; there is no local or offline validation mode
- Enforces scope-based access control on your API routes
- Manages connection lifecycle (create, revoke) via the AgentAdmit hosted service

### What the SDK does NOT do
- Does not collect end-user PII (such as name, email, or device identifiers) on its own - each introspection request sends the opaque access token and your API key, plus what the SDK reads from the request (endpoint path, method, a digest of the body when a route sets `ActionSummary` or `ActionMoney`) and the values your app chooses to give it: the `ActionSummary` text (trimmed and cut to at most 200 UTF-16 code units, the unit the hosted limit is counted in; many emoji count as two) and the `ActionMoney` amount, currency and payee (sent unchanged), both of which can name a person
- Does not perform passive background telemetry or analytics - network calls occur only when an agent's token is validated, a consent switch is checked, an outcome is reported, or your own code calls one of the SDK's clients
- Does not maintain its own persistent storage - all connection state and audit logs are managed by the AgentAdmit hosted service

### What the AgentAdmit hosted service records
On every token validation, AgentAdmit's `/api/v1/verify` endpoint receives the access token and API key, resolves the token to its `user_id`, `connection_id`, granted `scopes`, and `agent_label`, and records per-call metadata (including the endpoint and timestamp) for billing, audit logging, the security alerts engine, and usage metering. This is integral to how AgentAdmit works and applies to both test and live keys. See the "Mandatory introspection" notes above and the [compliance guide](https://agentadmit.com/docs/compliance) for the full data-handling description.

### Privacy impact
Since this SDK runs on your server, it has no direct App Store or Play Store compliance surface. Your client-side integration (e.g., the AgentAdmit React SDK) handles privacy manifest and data safety requirements.

For complete compliance guidance, see our [compliance guide](https://agentadmit.com/docs/compliance).

## License

All rights reserved. Patent pending.

## Security Alerts

Monitor suspicious agent activity. Six alert type constants: `AlertTypeVolumeSpike`, `AlertTypeFailedScopeAttempts`, `AlertTypeBurstPattern`, `AlertTypeStaleReactivation`, `AlertTypeNewScopeUsage`, `AlertTypeRevokedConnectionAttempt`. The hosted service has a seventh, `boundary_deviation` (use that drifts from the connection's own pattern; for review only, no kill switch): set it in the dashboard.

### Configure Alert Thresholds

```go
enabled := true
threshold := 3.0
windowMin := 60
killAt := 10.0

result, err := client.ConfigureAlerts(agentadmit.ConfigureAlertsRequest{
    AppID:                    "app_abc123",
    AlertType:                agentadmit.AlertTypeVolumeSpike,
    Enabled:                  &enabled,
    ThresholdValue:           &threshold,
    ThresholdWindowMinutes:   &windowMin,
    KillSwitchEnabled:        &enabled,
    KillSwitchThresholdValue: &killAt,
})
```

For `volume_spike` the two thresholds are multiples of the connection's own average over the last 7 days: 3 alerts at three times the average (and at least 10 calls in the window), 10 revokes at ten times. A kill switch without `KillSwitchThresholdValue` revokes nothing. With an API key you can only tighten: a value looser than the current one is refused with 403 `weakening_requires_human`. Settings for the whole app, like this example, take the live key or the dashboard; a test key sets those of one of its test connections (give its connection id).

### List Alert Events

```go
events, err := client.ListAlerts(agentadmit.ListAlertsOptions{
    AppID:     "app_abc123",
    AlertType: agentadmit.AlertTypeVolumeSpike,
    Limit:     50,
})
```

### Get Current Config

```go
config, err := client.GetAlertConfig(agentadmit.GetAlertConfigOptions{AppID: "app_abc123"})
```


### Notifying Your Users

AgentAdmit detects anomalies, fires alerts, and (with kill switch) auto-revokes connections. **How you notify your own users is up to you.** AgentAdmit provides the data - you deliver it through your own system (in-app notifications, email, push, etc.).

- **Poll alerts** - Use the SDK methods above from your backend to check for new events, then notify users through your existing system.
- **Webhook delivery** - Configure a webhook URL in your AgentAdmit dashboard. When an alert fires, AgentAdmit POSTs the payload to your server, signed with your `whsec_…` secret. The payload carries `alert_id`, `alert_type`, `severity`, the connection's `agent_label`, and the grant's declared `purpose`; the full shape is documented in the Webhook Delivery section of the MCP guide at https://agentadmit.com/docs/mcp-guide. Always verify the signature against the raw request body before trusting the payload:

  ```go
  http.HandleFunc("/agentadmit/alerts", func(w http.ResponseWriter, r *http.Request) {
      payload, err := io.ReadAll(r.Body)
      if err != nil {
          http.Error(w, "read error", http.StatusBadRequest)
          return
      }
      if err := agentadmit.VerifyWebhookSignature(
          payload,
          r.Header.Get("X-AgentAdmit-Signature"),
          os.Getenv("AGENTADMIT_WEBHOOK_SECRET"), // whsec_…
      ); err != nil {
          http.Error(w, "invalid signature", http.StatusBadRequest)
          return
      }
      // payload is authentic - parse and handle the alert
  })
  ```

  The header format is `t=<unix_ts>,v1=<hex>` - an HMAC-SHA256 of `{t}.{rawBody}` keyed with your signing secret. The helper compares in constant time and rejects timestamps more than 5 minutes off (replay protection); use `VerifyWebhookSignatureWithTolerance` to adjust.
- **React SDK** - Embed the `<AlertsPanel>` component so users can view their own alert history and tighten thresholds.
