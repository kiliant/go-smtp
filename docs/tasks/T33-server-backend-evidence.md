# T33 — Real backends as evidence for the server contract

**Agent:** server-core + interop-harness · **Milestone:** M8 · **Depends on:** T31, T32

**Owns:** `smtpserver/examples/{relay,maildir}/**` and
`interop/backends/**`.

`smtpserver` stayed v0.x because its contract would otherwise have been frozen
"before a single third-party backend has been written against it"
(`API-STABILITY.md`). So far `memory` is the only backend, and it was written
together with the contract. This task supplies evidence from backends with
different needs. They are examples, not supported packages. The relay uses
`smtpclient.ErrFinalStatusUnknown`, so it needs the root release from T31.

- **Relay.** Accepts mail and passes it to an upstream SMTP or LMTP server with
  `smtpclient`, while the client is still connected. It exercises streaming
  `DATA` without buffering, upstream replies passed through as `*smtp.Error`,
  different results per recipient in LMTP mode, `VRFY` answered with 252, and
  what a backend can tell its peer when the upstream result is unknown
  (`smtpclient.ErrFinalStatusUnknown`).
- **Maildir.** Writes to disk durably before replying. It exercises
  `Reset`/`Close` cleanup of partial files, a crash between write and reply,
  handlers that block on disk, and quotas refused at `RCPT` and at `DATA`.

Both run `smtpserver/backendtest`, and both join the interop suite with Postfix
as the sending MTA.

Every place where a backend has to work around the contract is written down here
under "Findings". A finding that needs a breaking change goes back to T32, and
the count of releases without such a change (T34) starts again.

These backends come from the same author as the contract. They are weaker
evidence than an independent user, and T34's release notes say so.

## Done when

- Both backends pass `backendtest`, their own tests with `-race`, and interop.
- "Findings" is filled in, even if it says that there were none.

## Findings

Written on 2026-12-26. "Fixed" means fixed in T32's pull request, before the
contract is frozen.

| # | What the backend ran into | Outcome |
|---|---|---|
| 1 | Relay: a refusal with several lines, which is how `smtpclient` returns a multi-line reply, ended the client's connection without an answer. After the final dot the client could not know whether the message was accepted | **Fixed**: every line is sent |
| 2 | Relay: `smtpclient` reports a broken upstream reply such as 354 as an `*smtp.Error` with that code. Passed on unchanged, it was sent to the client; a 250 in an error would have been a success | **Fixed**: only 4yz and 5yz refuse, anything else is 451 and goes to `ErrorLog` |
| 3 | Relay: a session bound to an upstream connection that is gone could not end itself. 421 was sent, and the session went on | **Fixed**: 421 closes the connection |
| 4 | Relay: the reason for a refusal, `smtp.Error.Err`, and an error from `NewSession` were visible nowhere | **Fixed**: `ErrorLog` receives both |
| 5 | Both: `Shutdown` waited for idle clients until its context expired, and they got no 421 | **Fixed** |
| 6 | Both: `Shutdown` cancels handler contexts at once. A relay then loses a transfer in progress, possibly after the final dot, and the client sends the message again. `SERVER-DESIGN.md` promises both this and that transactions in progress may finish | **Open: needs the human's decision before v1** |
| 7 | Relay: the framework offers `8BITMIME` and `SMTPUTF8` in every session. A relay whose upstream lacks them can only refuse at `MAIL` | Works, additive later |
| 8 | Relay: an SMTP client gets one reply for all recipients, an LMTP upstream gives one for each. The relay takes one recipient per message then | A property of SMTP, not of the contract |
| 9 | Maildir: `smtp.RecipientResult` has no place for the internal cause of a failed mailbox, so the backend logs it itself | Works, additive later in `DataResult` |
| 10 | Relay: `smtpclient.Rcpt` does not return the text and code of a success, so 251 from upstream becomes 250 | Client side, additive later |

None of the open rows other than 6 needs a change of the contract. No backend had
to work around it.
