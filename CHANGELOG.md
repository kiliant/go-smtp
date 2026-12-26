# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Conventional Commit subjects are the input; entries below describe user-visible
outcomes rather than repeating commit messages.

## [Unreleased]

## [1.2.0] - 2026-12-26

This release adds `smtpdeliver`, a package that delivers a message to the mail
servers of its recipients' domains, and fixes several ways in which `smtpclient`
could deliver a message twice or only in part. Nothing in the exported API of
v1.1.0 changes.

### Added

- **Exported API:** added `smtpclient.ErrFinalStatusUnknown`. It is wrapped
  beneath the returned `*smtp.Error` when the operation completing a mail
  transaction (the DATA terminator, a `BDAT … LAST` chunk or a `BURL … LAST`
  command) may have reached the server but no final status was obtained, so a
  caller can tell a possibly accepted message from one that certainly failed
  and avoid duplicate deliveries on retry. The original cause stays reachable
  through `errors.Is` and `errors.As`.
- **Exported API: new package `smtpdeliver`.** `Deliverer.Deliver` makes one
  delivery attempt for a message and returns one outcome per recipient:
  delivered, temporary failure, permanent failure, not attempted, or
  indeterminate when the server may have accepted the message. It covers:
  - MX routing with failover over all addresses, null MX (RFC 7505) and
    detection of an MX that points back at the sender (RFC 5321 §5);
  - MTA-STS (RFC 8461), with a policy cache the caller can make durable;
  - DANE (RFC 7672) through a DNSSEC-validating resolver the caller supplies;
  - REQUIRETLS (RFC 8689) across all MX hosts of a domain.

  A recipient whose message may have been accepted is never offered to another
  server. The package has no queue, no retry schedule and no bounce messages.
  It is covered by the v1 compatibility promise from this release on.

### Changed

- When an LMTP per-recipient reply stream ends early, including with a
  session-level 421, `Data` now returns the final replies already received
  together with an error wrapping `ErrFinalStatusUnknown`, instead of
  discarding them. A mid-stream 421 previously looked like a definite failure
  for every recipient.
- **Error shape on completion failures:** on every path classified as
  `ErrFinalStatusUnknown`, `smtp.Error.Err` is now a wrapper holding both the
  sentinel and the cause, not the cause itself. Code comparing `Err` directly
  (`e.Err == io.EOF`) or asserting its type must use `errors.Is` /
  `errors.As`, which keep working.
- **Cancellation after completion may have started:** a context cancelled
  after the DATA terminator, during or after a `BDAT … LAST` or `BURL … LAST`
  write, or while reading any LMTP per-recipient reply now returns an
  `*smtp.Error` wrapping both `ErrFinalStatusUnknown` and the context error,
  rather than the bare context error. `errors.Is(err, context.Canceled)` still
  reports true.

### Fixed

- **A message accepted with a 2yz code other than 250 is a success.** Up to
  v1.1.0 `Data` (DATA and BDAT) and `BURL` returned an error for, say, a final
  251 or 252 in SMTP mode, although RFC 5321 §4.2.5 transfers responsibility
  with any 2yz reply. A caller retrying after that error delivered the message
  twice. They now return the results with the code the server sent, as LMTP
  mode already did.
- A final reply that is not 2yz, 4yz or 5yz, such as a second 354, now wraps
  `ErrFinalStatusUnknown` and closes the connection. Before, SMTP mode reported
  a plain failure and LMTP mode a result, and the session went on with its
  replies out of step with its commands.
- **A truncated source no longer commits half a message with BDAT.** With
  `DataOptions.UseChunking`, a reader failing with `io.ErrUnexpectedEOF` was
  taken for one that had ended, and what it had delivered so far was sent as
  `BDAT … LAST`. `Data` now returns the error and sends no LAST chunk. DATA was
  not affected.
- **A retry after a failed BDAT transfer no longer appends to the failed one.**
  When the reader failed after the first chunk, or the server refused a chunk,
  calling `Data` again on the same transaction delivered the old chunks
  followed by the new content. `Data`, `BURL` and `Rcpt` now fail locally until
  `Reset`, as RFC 3030 §2 requires. The same holds after a refused non-LAST
  `BURL` (RFC 4468 §3.2).
- A mailbox containing a control character is refused before anything is sent,
  and the connection stays usable. Before, it was found while writing, which
  closed the connection.
- `RcptBatch` refuses an over-long command before sending anything. Before, the
  recipients ahead of it in the batch had already been sent, and their replies
  were left unread.

## [1.1.0] - 2026-08-21

This additive release supplies the shared vocabulary and internal
server-direction protocol primitives required by the independently versioned
`smtpserver/v0.1.0` module. The stable client API remains backward compatible
with v1.0.0.

### Added

- **Exported API:** added exact received-parameter preservation through
  `MailOptions.AuthOriginal`, `DSNMailOptions.EnvelopeIDOriginal`,
  `DSNRcptOptions.ORCPTOriginal`, and `LegacyOptions.SubmitterOriginal` so a
  server or relay can retain keyword case and original xtext spelling.
- **Exported API:** added `Limits.Extra` for open-ended RFC 9422 registry entries
  and `DeliverByOptions.Trace` for RFC 2852's optional `T` modifier.
- Added the internal server-direction command/reply, EHLO, path, BDAT,
  `Received:` and SASL responder primitives consumed by the nested server
  module. No internal type is exposed by the root public API.

### Fixed

- Read every RFC 2033 per-recipient final reply after the last LMTP BDAT chunk.
- Reject ambiguous bare-CR DATA terminators instead of permitting SMTP
  smuggling across peers that disagree about line boundaries.

### Changed

- The interoperability harness now includes the container-less reference
  server and digest-pins every container image. CI's root `apidiff` snapshot is
  explicitly scoped away from independently versioned nested modules.

## [1.0.0] - 2026-08-12

The first stable release, and the API freeze. From here the exported surface of
`github.com/kiliant/go-smtp` and `github.com/kiliant/go-smtp/smtpclient` changes
additively only; removals require two minor releases of deprecation and do not
land before v2. The pre-v1 incompatibilities recorded below were the last
reshaping opportunity and are listed for the record, not as upgrade steps —
there is no earlier tag to upgrade from.

### Added

- **Exported API:** added the shared `smtp` vocabulary: open extension and
  parameter value types, `MailOptions`/`RcptOptions` with `Extra []Param`,
  enhanced status codes, `*smtp.Error`, xtext encoding, and per-recipient
  `RcptResult`/`DataResult` values.
- **Exported API:** added `smtpclient.Client`, caller-supplied connection
  construction, a dial hook, separate dial address and TLS server identity,
  context-aware commands, nil-default option structs, and cached extension
  access.
- **Exported API:** added STARTTLS, implicit TLS, PIPELINING, Message Submission,
  LMTP, SASL authentication, trace callbacks with mandatory credential
  redaction, and SMTP transaction commands.
- **Exported API:** added SIZE, 8BITMIME, SMTPUTF8, CHUNKING/BDAT, BINARYMIME,
  DSN, DELIVERBY, FUTURERELEASE, MT-PRIORITY, RRVS, REQUIRETLS, LIMITS, BURL,
  ETRN, ATRN, NO-SOLICITING, MTRK, SUBMITTER, CONPERM, and CONNEG support.
- Added a Podman-backed interoperability matrix for Postfix, Exim, Stalwart,
  maddy, Mailpit, Dovecot LMTP, GreenMail, and optionally emulated Apache James.
- Added adversarial-server tests and discovered fuzz coverage for protocol,
  authentication, option, LMTP, and trace-redaction boundaries.
- Added runnable, CI-compiled examples for STARTTLS submission, implicit TLS,
  partial recipient rejection, DATA/BDAT streaming, LMTP, DSN, and unmodelled
  ESMTP parameters.

### Changed

- **Breaking exported API change (pre-v1):** moved
  `AllowUnadvertisedParameters` off `smtp.MailOptions` and `smtp.RcptOptions`
  into new client-side `smtpclient.MailSendOptions` and
  `smtpclient.RcptSendOptions` structs, and added them as a second options
  parameter to `Client.Mail` and `Client.Rcpt` (`Recipient` gains a matching
  `Send` field for `RcptBatch`). `smtp.MailOptions` and `smtp.RcptOptions` are
  direction-neutral vocabulary that a server's receive-side parser also
  produces, and "permit a parameter the server did not advertise" is meaningless
  in that direction. Existing calls add a `nil` argument; existing uses of the
  flag move to the new struct. See `docs/API-STABILITY.md` §10.
- **Exported API:** moved `Limits` and `ParseLimitsParam` (RFC 9422) and
  `TraceEvent`/`TraceDirection` from `smtpclient` to `package smtp`, leaving type
  and constant aliases behind. Type identity is preserved, so this is source- and
  binary-compatible; `LIMITS` is a server-produced advertisement and a trace
  shape is not direction-specific, so neither belonged in a client-only package.
  `Client.Limits()` is unchanged.
- **Breaking exported API change (pre-v1):** changed `Client.BURL` from returning
  only `error` to returning `(smtp.DataResult, error)`. BURL with `LAST` is a
  content-completion command and must preserve the same per-recipient result
  shape as DATA and future content transports.
- **Breaking exported API change (pre-v1):** placed RRVS on recipient options,
  matching RFC 7293, and removed `smtp.DeliveryOptions.RRVS`. The sender-level
  field was retained as a source-compatibility shim that always failed at run
  time; because `smtp.DeliveryOptions` is direction-neutral, it was also a field
  a server's parser could never fill. Setting it is now a compile error naming
  `RecipientDeliveryOptions.RRVS` instead of a runtime error saying the same
  thing. See `docs/API-STABILITY.md` §10.
- Normalized DATA line endings to CRLF and reject bare-LF terminators; BDAT
  remains byte-exact.
- REQUIRETLS now requires an established TLS session before its MAIL parameter
  can be sent.
- The public API freeze audit now mechanically enforces contexts, option
  structs, open sets, internal-package isolation, keyed literals, documentation,
  interface policy, exemption maps, and per-recipient content results.

### Fixed

- Preserved session state across transactions and reset SMTPUTF8/BINARYMIME
  state at transaction boundaries.
- Required the RFC-defined final success code after DATA and corrected
  pipelining synchronization on the production path.
- Hardened authentication selection, SCRAM-PLUS preference, SASLprep tables,
  extension validation, reply-size enforcement, and LMTP final-reply handling.
- Corrected interop sink reset behavior, Dovecot user lookup, published-port
  parsing, maildir ordering, and JVM server verification.

### Security

- Trace callbacks never receive SASL payloads or message content.
- Malformed server input is bounded and fuzzed; cancellation after an in-flight
  command poisons the connection instead of risking protocol desynchronization.

## Release process

The authoritative tag, release-candidate, compatibility, and pre-tag checklist
is [`.github/RELEASING.md`](.github/RELEASING.md). Every future release moves
the relevant Unreleased entries into a dated version section; every exported
API change must continue to be labeled explicitly.

[Unreleased]: https://github.com/kiliant/go-smtp/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/kiliant/go-smtp/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/kiliant/go-smtp/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/kiliant/go-smtp/releases/tag/v1.0.0
