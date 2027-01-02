# Changelog

Versions before 1.17.0 are listed under the repository's tags and releases.

## 1.17.1 (2027-01)

### Fixed

- A Bearer value that does not start with `ag_at_`, such as your app's own session token, is refused by `Validate` and the scope middlewares without being sent to the hosted service. Before, it was sent and refused there. The answer stays 401 `invalid_token`.

## 1.17.0 (2026-12)

### Added

- `CallerConsentOptions.ReportOutcome` (net/http, Gin, Echo): the consent gate can report the outcome of a permitted agent call, per route, off by default.
- `ScopeOptions.ActionMoney`: amount, currency and payee of a confirm-each-time action (`*ActionMoneyOptionError`, `*ActionFieldsRejectedError`).
- `ScopeOptions.MaxBodyBytes`: on a route with a summary or money the body is limited, 10 MiB by default (HTTP 413). A body that cannot be read in full is refused.
- `Client.ReportOutcomeForStatus`: the same report for an app whose own gate calls `Validate`.
- `Config.ErrorLog`: a failed background report is one line there, by default in the standard logger. Before, it was silent.

### Changed

- **Automatic outcome reports: a response status of 500 to 599 is reported as `unknown`** (before: `failed`); 400 to 499 stays `failed`. A server error does not say whether the change was stored. Rows written from this version on differ from earlier ones.
- **`CallerConsentMiddleware` with `ScopeGroup` asks the Consent Ledger for that group** after a verify answer that permits external agents as a whole (one more hosted call, counted like any consent check). Before, a group the user had switched off could be served.
- A scope middleware behind the consent gate uses its verify answer when it would ask the same for the same request. Before, the call was verified and counted twice. A call that two gates share has one outcome report.
- A scope middleware behind `CallerConsentMiddleware` that verifies for itself, for the same token, asks for consent before the scope. When its own verify answer refuses consent the call ends with 403 `consent_not_granted`, and when it names another user with 401; before, the call went on. For the same request `TokenInfo.Consent` stays the verdict the consent gate went by.
- A manual outcome report fails when a success answer does not name the stored row and repeat the outcome; the report may have been stored.
- A consent check answer without a true or false `granted` is refused. In a verify answer `granted: false` stands even when the rest of the consent block is malformed.
- `ClassifyNonAgent` returning anything other than its two classes is still treated as a person, now with one log line that does not print the value.
- **Only a status that was written is reported.** A net/http handler that returns without writing is no longer reported (before: as 200), nor is a Gin handler that only sets a status (`c.Status(204)`). Write it: `w.WriteHeader(...)`, `c.Writer.WriteHeaderNow()`. This applies to the scope middlewares too.
- Gin reports after `Abort...` too, Echo also when the handler returns an error (by the status Echo then sends).
- Verify calls, consent checks and outcome reports follow no redirect. A configured address has to be the final one.
- The action summary is cut at 200 UTF-16 code units (it was 200 runes) and never splits a surrogate pair.
- README and `examples/`: every route that serves a user's data uses the consent gate.

### Fixed

- An agent token after two spaces passed the consent gate as a request without an agent.
- The response writer behind `ReportOutcome` keeps `Flush`, `Hijack` and `http.ResponseController`.
