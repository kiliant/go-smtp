# T32 — Server contract changes that must land before `smtpserver` v1

**Agent:** server-core + api-guardian · **Milestone:** M8 · **Depends on:** T23

**Owns:** `smtpserver/{backend,session,result,lifecycle}.go`, the callback call
sites in `smtpserver/cmd_*.go`, `smtpserver/ext_atrn.go` and
`smtpserver/floor_extensions.go`, the value checks in
`smtpserver/ext_params.go`, `smtpserver/{loop,config,server,connections,ext_capabilities}.go`
for the points under "Added by the review",
`smtpserver/{memory,backendtest,examples}/**`,
the `[Unreleased]` section of `smtpserver/CHANGELOG.md`, and the matching
paragraphs of `docs/SERVER-DESIGN.md` §2. Does not depend on M7 and may run in
parallel with it.

**Status: approved by the human on 2026-12-26**, as revision 5 of
`docs/SERVER-DESIGN.md`. The `NewServer(nil)` exception below is not part of
that approval and is still open.

`smtpserver` is v0.x so that the contract can still change (`API-STABILITY.md`,
"Exception: `smtpserver` outside the v1 promise"). This task uses that freedom
once, for everything that would be breaking after v1.

## The problem

`Authenticate`, `ChallengeResponse`, `SCRAMCredentials` and `ATRN` return result
structs, so a new RFC adds a field. `Data` returns a slice, and the other
callbacks return `error` or a bare string, and nothing can be added to those. Some of them cannot
even express what is already standardised:

| Callback today | What it cannot say | Source |
|---|---|---|
| `Verify(...) (string, error)` | 251 (will forward) and 252 (cannot verify, will accept). An empty string is sent as 250, which §3.5.3 forbids for an address that was not verified | RFC 5321 §3.5.3, §4.3.2 |
| `ETRN(...) error` | 251 (nothing waiting), 252 (pending messages started), 253 (number of messages) | RFC 1985 reply codes |
| `Rcpt(...) error` | 251 (user not local, will forward). Extra success lines are returned through `RcptOptions.SuccessLines`, an options struct used as an output | RFC 5321 §3.4, §4.3.2 |
| `Mail(...) error` | any success text or a future success code | — |
| `Expand(...) ([]string, error)`, `Help(...) (string, error)` | anything but lines of text | — |

## The change

Every callback whose return value decides a reply returns `(*XxxResult, error)`:

```go
Data   func(ctx context.Context, r io.Reader, opts *DataOptions) (*DataResult, error)
Mail   func(ctx context.Context, reversePath string, params *smtp.MailOptions, opts *MailOptions) (*MailResult, error)
Rcpt   func(ctx context.Context, forwardPath string, params *smtp.RcptOptions, opts *RcptOptions) (*RcptResult, error)
Verify func(ctx context.Context, address string, opts *VerifyOptions) (*VerifyResult, error)
Expand func(ctx context.Context, list string, opts *ExpandOptions) (*ExpandResult, error)
Help   func(ctx context.Context, topic string, opts *HelpOptions) (*HelpResult, error)
ETRN   func(ctx context.Context, domain string, opts *ETRNOptions) (*ETRNResult, error)
```

- A nil result with a nil error means the framework's default success reply, so
  the common case stays `return nil, nil`. The default for `Verify` becomes 252.
- Each result carries an optional success reply: code, enhanced code and lines.
  All results share one type for it.
- The framework checks that reply before writing it: the code must be 2yz, and
  no line may contain CR, LF or NUL. A violation is a backend defect. It goes to
  `ErrorLog`, and the peer gets the default success reply. (The first version of
  this spec said 451. The backend has accepted the command by then, so a 451
  would make the peer send again what is delivered anyway, and an LMTP backend
  would return one result too many. Only a 4yz or 5yz code is answered 451,
  because the backend meant to refuse.)
- A refusal stays an `*smtp.Error`. No result type carries one, except
  `AuthResult.Failure`, whose reason is documented.
- `RcptOptions.SuccessLines` is removed; `RcptResult` replaces it.
- `ResetReason` becomes string-backed, like `Mode`. A `uint8` prints as a bare
  number, and a reason a backend does not know cannot be reported usefully.
- Every exported struct gets a blank `[0]func()` field, so that `==` does not
  accept it. A comparable struct cannot gain a slice, map or function field
  without a break. The review of `smtpdeliver` (T31) found this.

`Reset`, `Close` and `CommitAuth` keep returning nothing. They report events and
decide no reply; `docs/SERVER-DESIGN.md` §2 gives the reasons.

Additive, so not blocking, but wanted by any backend that logs or applies
policy: the name the client gave in `EHLO`/`HELO`/`LHLO`, as a function on
`ConnInfo` like `TLSState`, because it can change during a session.

`NewServer(nil)` fails, because `Listener` and `Backend` are required.
`API-STABILITY.md` §3 says that a nil options pointer must always be valid, so
this needs a written exception, like the one for `smtpdeliver.New`. The human
approved it on 2026-12-28. The alternative, moving both into parameters, breaks the rule
that options go in structs.

## Added by the review

api-guardian's review of the complete surface (2026-12-26) required more that
cannot be changed after v1. `docs/SERVER-DESIGN.md`, revision 5, points 7 to 13,
describes it: `Data` returns a struct, refusals are always answered, 421 closes
the connection, `Session` is read once, `VRFY` and `EXPN` split off `SMTPUTF8`,
unknown `AUTH` mechanisms are refused, and `Shutdown` lets running commands
finish. Two fixes came with it: idle connections get 421 on shutdown, and `ETRN`
is advertised.

## Before the freeze, ask again

api-guardian walks the complete exported surface with CLAUDE.md's question, at
least for: a new session-level command, a new `MAIL` parameter whose success
reply carries data, a second message-content command, a new SASL mechanism, and
a greeting or `EHLO` line chosen per connection. Each must come out additive.

## Done when

- The new signatures are in, and `memory`, `backendtest` and all examples use
  them. `backendtest` covers a nil result, a custom success reply and an invalid
  one for every callback above.
- Wire tests show 251/252 for `VRFY`, 251 for `RCPT` and 251/252/253 for `ETRN`.
- Each reply check has a test that fails when the check is removed.
- `smtpserver/CHANGELOG.md` lists every break under **Exported API** with a
  before/after example.
- api-guardian has approved the complete surface.
