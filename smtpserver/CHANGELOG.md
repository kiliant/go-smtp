# Changelog

All notable changes to the `github.com/kiliant/go-smtp/smtpserver` module are
documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This module is versioned independently from the root client module.

## [Unreleased]

## [1.0.0] - 2027-01-26

The first stable release. From here on, v1 releases only add to the exported API
of `smtpserver`, `smtpserver/memory` and `smtpserver/backendtest`. Updating from
v0.2.0 needs no code change.

### Fixed

- A line that is not a command is answered. Before, the connection ended without a
  reply. After an empty line (500) or a control character in an argument (501) the
  session goes on. After a malformed command name, an overlong line or a line that
  ends without CR, the connection is closed after the 500, because it is not safe
  to read on.

## [0.2.0] - 2026-12-29

These are the last planned breaking changes before v1.0.0, which is to follow in
about four weeks if nothing else has to change. They make room for everything
that has to be additive afterwards. If the new contract does not fit your backend,
please open an issue now.

### Changed

- **Breaking exported API change (pre-v1):** `Session.Mail`, `Rcpt`, `Verify`,
  `Expand`, `Help` and `ETRN` return a result struct and an error. A nil result
  sends the default reply, so most backends only change what they return:

  ```go
  // before
  Mail: func(ctx context.Context, from string, params *smtp.MailOptions, opts *smtpserver.MailOptions) error {
  	return nil
  }
  // after
  Mail: func(ctx context.Context, from string, params *smtp.MailOptions, opts *smtpserver.MailOptions) (*smtpserver.MailResult, error) {
  	return nil, nil
  }
  ```

  A result can carry the success reply. Before, `Verify` could only return text,
  sent with code 250. Now it chooses the code:

  ```go
  // before
  return "<user@example.com>", nil
  // after
  return &smtpserver.VerifyResult{Reply: &smtpserver.SuccessReply{
  	Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5},
  	Lines: []string{"<user@example.com>"},
  }}, nil
  ```

- **Breaking exported API change (pre-v1):** `Session.Data` returns a struct
  that holds the results, so that something about the whole message can be added
  later. A nil result with a nil error stays a defect:

  ```go
  // before
  return smtp.DataResult{{Code: 250, Text: "OK"}}, nil
  // after
  return &smtpserver.DataResult{Recipients: smtp.DataResult{{Code: 250, Text: "OK"}}}, nil
  ```

- **Breaking exported API change (pre-v1):** `RcptOptions.SuccessLines` is
  removed. Return the whole reply, including its first line:

  ```go
  // before
  opts.SuccessLines = []string{"CONNEG (color=Binary)"}
  return nil
  // after
  return &smtpserver.RcptResult{Reply: &smtpserver.SuccessReply{
  	Code: 250, Lines: []string{"Recipient OK", "CONNEG (color=Binary)"},
  }}, nil
  ```

- **Breaking exported API change (pre-v1):** `ResetReason` is a string type. The
  constants keep their names. Code that ordered or counted the values, or
  printed them with `%d`, must change.
- **Breaking exported API change (pre-v1):** exported structs can no longer be
  compared with `==` or used as map keys.
- The module requires `github.com/kiliant/go-smtp` v1.2.0.
- **Breaking exported API change (pre-v1):** `NewServer` returns an error for an
  `AUTH` mechanism name it does not implement. Before, it was ignored.
- **Breaking exported API change (pre-v1):** the framework reads `Session`
  once, when `NewSession` returns. Before, some later changes took effect and
  others did not. A backend that sets a field later, for example in `CommitAuth`,
  still compiles but no longer has an effect.
- **Breaking exported API change (pre-v1):** a 421 returned by a backend
  closes the connection after the reply (RFC 5321 §3.8). Before, the session went
  on.
- **Breaking exported API change (pre-v1):** `Verify` and `Expand` no
  longer receive the `SMTPUTF8` parameter as part of the
  address. It is in their options, and a result with UTF-8 is answered 252 when
  the client did not give it (RFC 6531 §3.7.4.2).
- `VRFY` with nothing to report is answered 252, not 250 (RFC 5321 §3.5.3). An
  `EXPN` without a result is 252 instead of 250 "No members", and `HELP` without
  a result points to RFC 5321.
- `backendtest.Run` checks every success reply, calls `Verify`, `Expand`, `Help`
  and `ETRN` once when they are set, and passes `Reset` a reason the backend
  does not know.

### Added

- **Exported API:** added `SuccessReply`, `MailResult`, `RcptResult`,
  `VerifyResult`, `ExpandResult`, `HelpResult` and `ETRNResult`. Backends can now
  send 251 for `RCPT`, 251 and 252 for `VRFY`, and 251 to 253 for `ETRN`. A reply
  that cannot be sent is reported to `ErrorLog` and replaced by the default.
- **Exported API:** added `ConnInfo.HelloName`, the name the client gave in its
  latest `HELO`, `EHLO` or `LHLO`.
- **Exported API:** added `DataResult`, `VerifyOptions.SMTPUTF8` and
  `ExpandOptions.SMTPUTF8`.
- `ETRN` is advertised in SMTP mode when `Session.ETRN` is set. Clients that look
  for the keyword, `smtpclient` among them, did not use it before.
- Two example backends: `examples/relay` passes mail on while the client waits,
  and `examples/maildir` stores it durably. They are not supported packages.

### Fixed

- **A refusal with several lines of text no longer drops the connection.** The
  peer got no reply at all, and after `DATA` it could not tell whether the
  message had been accepted. This hit every backend that passed on a multi-line
  reply from another server. The same happened with a code such as 571.
- An error with a 2yz or 3yz code is answered 451. Before, it was sent as it was,
  so a failed login could be answered 235.
- UTF-8 in a reply is sent only where RFC 6531 §3.7.4 permits it.
- On shutdown, connections between commands get 421 and are closed at once.
  Before, they were dropped without a word when the context of `Shutdown`
  expired.
- **`Shutdown` lets running commands finish.** It used to cancel their contexts at
  once, so a message whose transfer was complete could be answered 451 and sent
  again. Now that happens only when the context of `Shutdown` expires. Cancelling
  the context of `Serve` still cancels handlers at once.
- Every call of `Shutdown` waits with its own context. Before, a second call
  ignored its context and waited for the first one, so an operator could not
  hurry a shutdown that was held up by a stalled peer.
- `Shutdown` returns the error of its context even if closing the listener failed
  too. Before, the listener error hid it.
- The example servers wait for `Shutdown` before they exit. Before, they exited
  as soon as `Serve` returned, which could cut off a message being stored.
- **A panic in `NewSession`, in the final `Reset`, in `Close` or in a callback of
  the `tls.Config` no longer ends the whole process.** It ends its connection, as
  a panic in a command handler already did. `Close` is called even if the final
  `Reset` panics.
- A panic is reported to `ErrorLog` with its stack. Before, the stack was missing.
- **The final reply to a message is sent before `Reset` is called.** Before, it
  waited for `Reset` to return. If `Reset` was slow or failed, the peer got no 250
  in time and sent a message again that the backend had already accepted. **A
  backend must not finish storing a message in `Reset`:** `Data` must have done
  that when it returns, or a crash can lose a message that was answered 250. A
  test that checks what `Reset` did must send another command first, such as
  `NOOP`.
- Spaces at the end of a command are ignored (RFC 5321 §4.1.1). Before, `EHLO`
  was refused with 501 because of them, and `VRFY`, `EXPN`, `HELP` and `ETRN`
  passed them to the backend.
- `ETRN` with a space inside its argument is answered 501.
- `SCRAMKeys.Result.Failure` is sent only after the client has proved the
  password. Before, anyone could learn that an account was disabled.
- The cause in `smtp.Error.Err`, and an error from `NewSession`, reach
  `ErrorLog`.
- `ENVID` and `ORCPT` with characters that are not printable US-ASCII are
  answered 501 (RFC 3461 §§4.2 and 4.4), and so is a `SOLICIT` value outside the
  RFC 3865 grammar. A backend that passed them on had the message refused by the
  next server.

## [0.1.0] - 2026-08-21

The first server-module release. The backend contract is deliberately v0.x so
incompatible changes remain possible while third-party backend experience is
collected; any such change will be labeled explicitly in this changelog.

### Added

- **Exported API:** added `Server`, `ServerOptions`, `NewServer`, `Serve`,
  `Shutdown`, their nil-default options, and `ErrorEvent` for bounded RFC 5321
  SMTP and RFC 2033 LMTP listener lifecycle management.
- **Exported API:** added the concrete `Backend` and `Session` function-field
  contract, `ConnInfo`, open `Mode`, reset reasons, per-command option structs,
  and the required context-first `Mail`, `Rcpt`, `Data`, `Reset`, and `Close`
  handlers. New extensions add fields instead of methods to an exported
  interface.
- **Exported API:** added RFC 4954 authentication verification and commit
  callbacks, open mechanism credentials/challenges, RFC 7628 OAuth failure
  documents, and RFC 5802/RFC 7677 SCRAM verifier keys.
- **Exported API:** added open parameter-extension declarations, RFC 9422 LIMITS
  advertisement, RFC 4141 successful RCPT continuation lines, and RFC 2645 ATRN
  connection takeover.
- **Exported API:** added `smtpserver/memory` with `Sink`, `Message`,
  nil-default `Options`, snapshots, and a reusable backend. It is non-durable
  and supported only for tests and development, not production storage.
- **Exported API:** added `smtpserver/backendtest.Run` and its nil-default
  `Options` for checking required handlers, reset/close lifecycle, and exact
  SMTP/LMTP result cardinality.
- Added RFC 5321 core commands, RFC 2033 LMTP, RFC 3207 STARTTLS, RFC 2920
  PIPELINING, RFC 4954 AUTH, RFC 3030 CHUNKING/BINARYMIME, and the implemented
  Group A–C extensions recorded in `docs/RFC-COVERAGE.md`.
- Added bounded instance-wide connection, per-source connection, transaction,
  recipient, message, spool-memory, spool-disk, and concurrent-spool limits.
- Added runnable examples for a minimal sink, an authenticated TLS submission
  listener, LMTP per-recipient results, the five-handler backend floor, and an
  smtpclient test double.

### Security

- Rejects ambiguous bare-CR/bare-LF DATA terminators, preserves exact BDAT
  framing after failures, discards prefetched plaintext across STARTTLS, and
  redacts SASL payloads and message content from trace callbacks.
- Applies per-command and content deadlines, bounded line/content parsing,
  panic-safe backend cleanup, and resource release across disconnect, shutdown,
  authentication, DATA, and BDAT failure paths.

## Release process

The authoritative nested-module tag and compatibility procedure is documented
in [`.github/RELEASING.md`](../.github/RELEASING.md). Server tags use the
directory prefix, for example `smtpserver/v1.0.0`; they do not advance the root
module's `apidiff` baseline.

[Unreleased]: https://github.com/kiliant/go-smtp/compare/smtpserver/v1.0.0...HEAD
[1.0.0]: https://github.com/kiliant/go-smtp/compare/smtpserver/v0.2.0...smtpserver/v1.0.0
[0.2.0]: https://github.com/kiliant/go-smtp/compare/smtpserver/v0.1.0...smtpserver/v0.2.0
[0.1.0]: https://github.com/kiliant/go-smtp/releases/tag/smtpserver%2Fv0.1.0
