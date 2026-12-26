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
