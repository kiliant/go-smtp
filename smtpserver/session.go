package smtpserver

import (
	"context"
	"crypto/tls"
	"io"
	"net"

	"github.com/kiliant/go-smtp"
)

// notComparable, as a blank field, makes a struct type that == does not accept.
// A comparable exported struct could never gain a slice, map or function field:
// a caller may already compare it or use it as a map key, so that addition
// would break them.
type notComparable [0]func()

// Session contains the handlers for one RFC 5321 SMTP or RFC 2033 LMTP
// connection. The framework never calls two fields concurrently for the same
// Session, so per-session state needs no locking. Shared Backend state must be
// safe for concurrent use.
//
// Each blocking handler receives a context with a per-command deadline.
// Shutdown lets a running handler finish, and cancels its context only when
// Shutdown's own context expires; the context of NewSession is cancelled at once.
// Peer disconnect cancellation is best-effort: a handler blocked without I/O
// learns of it when it returns and the framework performs the next network
// operation.
//
// Mail, Rcpt, Data, Reset and Close are required. CommitAuth is additionally
// required when any authentication verifier is non-nil. Other fields are
// optional; nil means the corresponding capability is unavailable.
//
// The framework reads the struct once, when NewSession returns, and works with a
// copy. Changing a field later has no effect.
//
// A callback refuses with an *smtp.Error, whose Text may have several lines.
// Data alone refuses in its result, because recipients can differ; an error
// from it means that the outcome is not known and is answered 451. In reply
// text, UTF-8 is sent only where RFC 6531 §3.7.4 permits it; elsewhere it is
// replaced, as control characters always are. Code 421 ends the connection once
// the reply is sent, followed by Reset, if a transaction is open, and Close. An
// error without a 4yz or 5yz code is answered with a temporary failure. A cause
// in smtp.Error.Err, or an error that is not an *smtp.Error, goes to
// ServerOptions.ErrorLog and never to the peer.
//
// Callers constructing a Session literal must use keyed fields.
type Session struct {
	// Mail receives the parsed RFC 5321 reverse-path. reversePath is empty for
	// the null reverse-path. params is wire vocabulary; opts is framework
	// call policy, and the two grow independently. A nil result and a nil
	// error accept the sender with the default reply.
	Mail func(ctx context.Context, reversePath string, params *smtp.MailOptions, opts *MailOptions) (*MailResult, error)
	// Rcpt receives the parsed RFC 5321 forward-path. A returned *smtp.Error
	// rejects only this recipient; the transaction remains open. A nil result
	// and a nil error accept the recipient with the default reply.
	Rcpt func(ctx context.Context, forwardPath string, params *smtp.RcptOptions, opts *RcptOptions) (*RcptResult, error)
	// Data receives transparent message content through an io.Reader. DATA
	// streams live from the peer; BDAT is read from the completed bounded
	// spool. The result cardinality is one for SMTP and one per accepted RCPT,
	// in issue order including duplicates, for RFC 2033 LMTP. Unlike in the
	// other callbacks, a nil result with a nil error is a defect, answered 451:
	// taking responsibility for a message must be explicit.
	Data func(ctx context.Context, r io.Reader, opts *DataOptions) (*DataResult, error)
	// Reset releases transaction state for every lifecycle path. It cannot
	// change the already-determined protocol outcome and therefore returns
	// no error. After Data it runs once the framework has tried to send the
	// final reply, so the peer may know the outcome before Reset has run; the
	// next command of this session waits for Reset. Do not complete a delivery
	// here: Data must have done that when it returns.
	Reset func(ctx context.Context, reason ResetReason, opts *ResetOptions)
	// Close releases per-connection resources and must be idempotent. It is
	// called exactly once after the final Reset, if any; it is not protocol
	// QUIT.
	Close func(ctx context.Context, opts *CloseOptions)

	// Authenticate verifies PLAIN, LOGIN, EXTERNAL, OAUTHBEARER and XOAUTH2
	// credentials at the mechanism's verification point. Verification does
	// not commit authentication; CommitAuth is the sole commit point.
	Authenticate func(ctx context.Context, cred *Credentials, opts *AuthenticateOptions) (*AuthResult, error)
	// ChallengeResponse verifies a mechanism-specific challenge and response,
	// including CRAM-MD5. Verification does not commit authentication.
	ChallengeResponse func(ctx context.Context, challenge *Challenge, opts *ChallengeOptions) (*AuthResult, error)
	// SCRAMCredentials returns stored SCRAM key material for the supplied
	// authentication and authorization identities. Returning keys is not an
	// authentication event; the framework verifies the proof before CommitAuth.
	SCRAMCredentials func(ctx context.Context, cred *Credentials, opts *SCRAMOptions) (*SCRAMKeys, error)
	// CommitAuth records a successfully completed authentication in backend
	// state. It is called exactly once after all proof and mechanism round
	// trips succeed and before the framework emits 235. It cannot fail.
	CommitAuth func(ctx context.Context, result *AuthResult, opts *CommitAuthOptions)

	// Verify implements RFC 5321 VRFY when non-nil. address is the argument as
	// the client sent it, which may be a name or a path in angle brackets, but
	// without trailing spaces and without an SMTPUTF8 parameter, which is in
	// opts. A nil result and a nil error answer 252: not verified, but a message
	// would be accepted.
	Verify func(ctx context.Context, address string, opts *VerifyOptions) (*VerifyResult, error)
	// Expand implements RFC 5321 EXPN when non-nil. list is the argument as the
	// client sent it, but without trailing spaces and without an SMTPUTF8
	// parameter, which is in opts. A nil result and a nil error answer 252: the
	// list was not expanded.
	Expand func(ctx context.Context, list string, opts *ExpandOptions) (*ExpandResult, error)
	// Help implements RFC 5321 HELP when non-nil.
	Help func(ctx context.Context, topic string, opts *HelpOptions) (*HelpResult, error)
	// ETRN implements RFC 1985 ETRN when non-nil, and advertises it in SMTP
	// mode. domain is the argument as the client sent it without trailing
	// spaces, including a leading "@" for the subdomains or "#" for a named
	// queue. It contains no space. A nil result and a nil error confirm that
	// queuing was started.
	ETRN func(ctx context.Context, domain string, opts *ETRNOptions) (*ETRNResult, error)
	// ATRN implements RFC 2645 On-Demand Mail Relay when non-nil. The
	// framework validates and authorizes the request through this callback,
	// emits and flushes the successful 250 reply, then invokes the returned
	// takeover callback with exclusive use of the current transport.
	ATRN func(ctx context.Context, domains []string, opts *ATRNOptions) (*ATRNResult, error)

	// ParameterExtensions declares optional ESMTP capabilities whose semantics
	// are carried entirely by MAIL/RCPT parameters. Unknown parameters remain
	// available through smtp.MailOptions.Extra and smtp.RcptOptions.Extra, so a
	// backend can enable a future parameter extension before this framework
	// models it with typed fields. A keyword accepted here stays accepted, and
	// its parameters stay in Extra, when a later version models it.
	ParameterExtensions []ParameterExtension
	// Limits declares the RFC 9422 LIMITS capability. Nil omits it while the
	// server's transaction bound remains enforced. For a non-nil value, the
	// framework shallow-copies the declaration and advertises MAILMAX as the
	// lower non-zero value of Limits.MailMax and ServerOptions.MaxTransactions;
	// a zero MailMax inherits the server bound. Other fields and Extra are
	// preserved, and the backend-owned value is never mutated.
	Limits *smtp.Limits

	_ struct{}
	_ notComparable
}

// ParameterExtension declares one open-ended RFC 5321 §2.2 EHLO capability
// whose wire semantics are carried by MAIL FROM or RCPT TO parameters. Keyword
// is an smtp.Extension rather than a closed enum; Params is the raw EHLO
// parameter text following the keyword. Command extensions need a dedicated
// Session callback and must not be declared through this type.
//
// Callers constructing a ParameterExtension literal must use keyed fields.
type ParameterExtension struct {
	// Keyword is the upper-case EHLO keyword.
	Keyword smtp.Extension
	// Params is the optional raw EHLO parameter text, without CRLF framing.
	Params string

	_ struct{}
	_ notComparable
}

// ATRNResult is an authoritative successful RFC 2645 ATRN decision. Takeover
// is required: after the framework flushes the 250 reply it receives exclusive
// protocol use of Conn until it returns. A typical callback constructs an
// smtpclient.Client on Conn through the client's connection-injection API.
//
// Callers constructing an ATRNResult literal must use keyed fields.
type ATRNResult struct {
	// Takeover drives the provider-as-client half of the reversed connection.
	// The framework retains shutdown cancellation and closes the transport
	// after Takeover returns. Takeover must not retain conn after returning.
	Takeover func(ctx context.Context, conn net.Conn, opts *ATRNTakeoverOptions) error

	_ struct{}
	_ notComparable
}

// ResetReason identifies why an RFC 5321 SMTP or RFC 2033 LMTP transaction
// ended. It is string-backed so that a backend can log a reason added after it
// was written. Every reason, known or not, asks for the same cleanup.
type ResetReason string

const (
	// ResetExplicit follows RFC 5321 RSET, or HELO, EHLO or LHLO, which reset
	// a transaction as well.
	ResetExplicit ResetReason = "explicit"
	// ResetNewMail precedes RFC 5321 MAIL replacing an open transaction.
	ResetNewMail ResetReason = "new-mail"
	// ResetCompleted follows an authoritative RFC 5321 DATA or RFC 3030 BDAT
	// outcome after the framework attempted to emit it; write success is not
	// required.
	ResetCompleted ResetReason = "completed"
	// ResetFailed follows a failed or poisoned RFC 5321 DATA or RFC 3030 BDAT
	// transaction.
	ResetFailed ResetReason = "failed"
	// ResetStartTLS discards pre-TLS knowledge under RFC 3207 section 4.2.
	ResetStartTLS ResetReason = "starttls"
	// ResetSessionEnd covers RFC 5321 QUIT, disconnect, timeout, shutdown and
	// panic when a transaction is still open.
	ResetSessionEnd ResetReason = "session-end"
)

// Credentials carries the distinct identities and secret material extracted
// at an RFC 4422 SASL mechanism's RFC 4954 verification point. Mechanism is an
// open string so a future SASL mechanism can use the generic Authenticate
// callback.
//
// AuthenticationID is SASL authcid; AuthorizationID is authzid. The framework
// never authorizes one to act as the other. TLS is transport identity and is
// independent of both.
//
// Callers constructing a Credentials literal must use keyed fields.
type Credentials struct {
	// Mechanism is the open SASL mechanism name, for example "PLAIN". Refuse a
	// name you do not know: a later version may add one with other fields.
	Mechanism string
	// AuthenticationID is the SASL identity that proved the credential.
	AuthenticationID string
	// AuthorizationID is the identity the session requests to act as.
	AuthorizationID string
	// Password is populated only for password-based mechanisms.
	Password string
	// Token is populated only for token-based mechanisms.
	Token string
	// TLS is a copy of the current transport state and carries EXTERNAL's
	// client-certificate identity. It is nil on plaintext connections.
	TLS *tls.ConnectionState

	_ struct{}
	_ notComparable
}

// Challenge carries exact RFC 4422 SASL mechanism challenge and response
// octets used by RFC 4954 AUTH. Mechanism is open-ended so future
// challenge-response SASL mechanisms share the callback without changing its
// signature.
//
// Callers constructing a Challenge literal must use keyed fields.
type Challenge struct {
	// Mechanism is the open SASL mechanism name.
	Mechanism string
	// Challenge contains the exact bytes issued by the framework.
	Challenge []byte
	// Response contains the exact client response bytes.
	Response []byte

	_ struct{}
	_ notComparable
}

// AuthResult is an authoritative RFC 4954 SASL verification outcome. Failure
// nil means success. A non-nil Go error from a verifier instead means that no
// authoritative outcome exists.
//
// Callers constructing an AuthResult literal must use keyed fields.
type AuthResult struct {
	// Identity is the backend-canonicalized authenticated identity.
	Identity string
	// Failure is a refused credential decision. Nil means success.
	Failure *AuthFailure

	_ struct{}
	_ notComparable
}

// AuthFailure is a refused RFC 4954 credential, not an error type. Err defaults
// to 535 5.7.8 when nil. OAuth carries RFC 7628 failure data where applicable.
//
// Callers constructing an AuthFailure literal must use keyed fields.
type AuthFailure struct {
	// Err is the SMTP authentication rejection. Nil defaults to 535 5.7.8.
	Err *smtp.Error
	// OAuth carries an RFC 7628 error document for OAuth mechanisms.
	OAuth *OAuthError

	_ struct{}
	_ notComparable
}

// OAuthError is the RFC 7628 JSON error document emitted during an OAuth SASL
// exchange before the final authentication failure.
//
// Callers constructing an OAuthError literal must use keyed fields.
type OAuthError struct {
	// Status is the required RFC 7628 status, such as "invalid_token".
	Status string
	// Scope is the optional OAuth scope.
	Scope string
	// OpenIDConfiguration is the optional OpenID configuration URL.
	OpenIDConfiguration string

	_ struct{}
	_ notComparable
}

// SCRAMKeys is stored RFC 5802 or RFC 7677 SCRAM verifier material. Result
// remains inert until the framework verifies the client proof and passes it to
// CommitAuth.
//
// Callers constructing a SCRAMKeys literal must use keyed fields.
type SCRAMKeys struct {
	// Salt is the stored SCRAM salt.
	Salt []byte
	// Iterations is the stored SCRAM iteration count.
	Iterations int
	// StoredKey is the stored SCRAM StoredKey.
	StoredKey []byte
	// ServerKey is the stored SCRAM ServerKey.
	ServerKey []byte
	// Result remains inert until proof verification and CommitAuth. A Failure
	// in it, such as a disabled account, is sent only to a client that proved
	// the password. Without key material it is sent at once.
	Result AuthResult

	_ struct{}
	_ notComparable
}

// MailOptions controls one RFC 5321 Session.Mail call. Nil means defaults.
// Callers constructing a MailOptions literal must use keyed fields.
type MailOptions struct {
	_ struct{}
	_ notComparable
}

// RcptOptions controls one RFC 5321 Session.Rcpt call. Nil means defaults.
// Callers constructing a RcptOptions literal must use keyed fields.
type RcptOptions struct {
	_ struct{}
	_ notComparable
}

// DataOptions controls one RFC 5321 DATA, RFC 3030 BDAT, or RFC 2033 LMTP
// Session.Data call. Nil means defaults.
// Callers constructing a DataOptions literal must use keyed fields.
type DataOptions struct {
	_ struct{}
	_ notComparable
}

// ResetOptions controls one RFC 5321 or RFC 2033 Session.Reset call. Nil means
// defaults.
// Callers constructing a ResetOptions literal must use keyed fields.
type ResetOptions struct {
	_ struct{}
	_ notComparable
}

// CloseOptions controls one RFC 5321 or RFC 2033 Session.Close call. Nil means
// defaults.
// Callers constructing a CloseOptions literal must use keyed fields.
type CloseOptions struct {
	_ struct{}
	_ notComparable
}

// AuthenticateOptions controls one RFC 4954 Session.Authenticate call. Nil
// means defaults. Callers constructing an AuthenticateOptions literal must use
// keyed fields.
type AuthenticateOptions struct {
	_ struct{}
	_ notComparable
}

// ChallengeOptions controls one RFC 4954 Session.ChallengeResponse call. Nil
// means defaults. Callers constructing a ChallengeOptions literal must use
// keyed fields.
type ChallengeOptions struct {
	_ struct{}
	_ notComparable
}

// SCRAMOptions controls one RFC 5802 or RFC 7677 Session.SCRAMCredentials call.
// Nil means defaults.
// Callers constructing a SCRAMOptions literal must use keyed fields.
type SCRAMOptions struct {
	_ struct{}
	_ notComparable
}

// CommitAuthOptions controls the RFC 4954 Session.CommitAuth point. Nil means
// defaults.
// Callers constructing a CommitAuthOptions literal must use keyed fields.
type CommitAuthOptions struct {
	_ struct{}
	_ notComparable
}

// VerifyOptions controls one RFC 5321 Session.Verify call. Nil means defaults.
// Callers constructing a VerifyOptions literal must use keyed fields.
type VerifyOptions struct {
	// SMTPUTF8 reports that the client accepts UTF-8 in the reply to this
	// command (RFC 6531 §3.7.4.2). Without it the framework answers a result
	// that contains UTF-8 with 252.
	SMTPUTF8 bool

	_ struct{}
	_ notComparable
}

// ExpandOptions controls one RFC 5321 Session.Expand call. Nil means defaults.
// Callers constructing an ExpandOptions literal must use keyed fields.
type ExpandOptions struct {
	// SMTPUTF8 reports that the client accepts UTF-8 in the reply to this
	// command (RFC 6531 §3.7.4.2). Without it the framework answers a result
	// that contains UTF-8 with 252.
	SMTPUTF8 bool

	_ struct{}
	_ notComparable
}

// HelpOptions controls one RFC 5321 Session.Help call. Nil means defaults.
// Callers constructing a HelpOptions literal must use keyed fields.
type HelpOptions struct {
	_ struct{}
	_ notComparable
}

// ETRNOptions controls one RFC 1985 Session.ETRN call. Nil means defaults.
// Callers constructing an ETRNOptions literal must use keyed fields.
type ETRNOptions struct {
	_ struct{}
	_ notComparable
}

// ATRNOptions controls one RFC 2645 Session.ATRN authorization and queue
// decision. Nil means defaults.
// Callers constructing an ATRNOptions literal must use keyed fields.
type ATRNOptions struct {
	_ struct{}
	_ notComparable
}

// ATRNTakeoverOptions controls one successful RFC 2645 ATRNResult.Takeover
// call. Nil means defaults.
// Callers constructing an ATRNTakeoverOptions literal must use keyed fields.
type ATRNTakeoverOptions struct {
	_ struct{}
	_ notComparable
}
