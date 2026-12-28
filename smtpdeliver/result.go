package smtpdeliver

import (
	"net/netip"
	"time"

	smtp "github.com/kiliant/go-smtp"
)

// Result is the outcome of one Deliver call: one DestinationResult per
// requested destination, in request order (RFC 5321 §3.3).
//
// Results are produced by Deliver. Callers constructing one, for example in
// tests, must use keyed fields.
type Result struct {
	// Destinations holds one entry per Request.Destinations entry, in order.
	Destinations []DestinationResult

	_ struct{}
	_ notComparable
}

// DestinationResult is the outcome for one routing domain (RFC 5321 §5).
//
// Results are produced by Deliver. Callers constructing one, for example in
// tests, must use keyed fields.
type DestinationResult struct {
	// Domain is the normalised routing domain: lower case, no trailing dot.
	Domain string
	// Policies are the domain-level policy evaluations (RFC 8461 MTA-STS,
	// RFC 7672 DANE), one per mechanism evaluated, in evaluation order. A
	// mechanism that is disabled has no entry. Per-attempt evaluations are in
	// AttemptResult.Policies.
	Policies []PolicyResult
	// Attempts are the MX and address attempts in the order they were made
	// (RFC 5321 §5.1). They explain the outcomes; they are not outcomes.
	Attempts []AttemptResult
	// Recipients holds exactly one outcome per requested recipient, in
	// request order, duplicates included.
	Recipients []RecipientOutcome

	_ struct{}
	_ notComparable
}

// RecipientOutcome is the final outcome for one requested recipient
// (RFC 5321 §4.1.1.3).
//
// Outcomes are produced by Deliver. Callers constructing one, for example in
// tests, must use keyed fields.
type RecipientOutcome struct {
	// Address is the requested forward-path, as given.
	Address string
	// Disposition says what happened and whether a later attempt is safe.
	Disposition Disposition
	// Reply is the RFC 5321 reply that decided the outcome, positive or
	// negative, or nil if none did. A positive reply is kept because it can
	// carry the remote queue identifier a caller's RFC 3464 report quotes.
	// Reply.Err returns the *smtp.Error for a negative one.
	//
	// Reply.Command names what was answered. A reply to the whole session or
	// message is recorded for each recipient it decided, so besides "RCPT",
	// "DATA" and "BDAT" it can be "MAIL", "greeting", "EHLO", "HELO" or
	// "STARTTLS".
	// The set is open: later releases may add commands.
	Reply *smtp.RecipientResult
	// Status is the RFC 3463 enhanced status describing the outcome. A code
	// the Deliverer assigns comes first: for a local failure, such as 5.1.10
	// for null MX (RFC 7505 §4.1) or 5.4.6 for a routing loop (RFC 3463
	// §3.5), and for the verdict that no MX host can take the message, such
	// as 5.7.10 when none meets REQUIRETLS (RFC 8689 §4.2.1), even if Reply
	// holds a code of its own. Otherwise it is the code in Reply. It is zero
	// when neither applies.
	Status smtp.EnhancedCode
	// Cause is the non-reply failure that decided the outcome, such as a DNS,
	// policy, TLS or transport error, with its original chain for errors.Is
	// and errors.As. It is set together with Reply when the reply alone does
	// not explain the outcome, such as one that is not valid at its point in
	// the protocol.
	Cause error
	// Attempt indexes DestinationResult.Attempts for the attempt that made
	// the outcome final, or is -1 when no attempt did, such as for a routing
	// failure before any connection (RFC 5321 §5.1).
	Attempt int

	_ struct{}
	_ notComparable
}

// AttemptResult records one attempt on one MX host (RFC 5321 §5.1) and, once
// one was selected, one of its addresses. An MX skipped before any connection,
// for example because its address or TLSA lookup failed or it does not match
// an RFC 8461 policy, is an attempt with a zero Address and Stage StageResolve.
//
// Results are produced by Deliver. Callers constructing one, for example in
// tests, must use keyed fields.
type AttemptResult struct {
	// MX is the MX host name the address was selected for.
	MX string
	// Preference is the MX preference (RFC 5321 §5.1); 0 for an implicit MX.
	Preference uint16
	// Address is the IP address and port dialled, or the zero value if no
	// address was selected.
	Address netip.AddrPort
	// Stage is the stage at which the attempt ended. EHLO is repeated after
	// STARTTLS (RFC 3207 §4.2), so this can be StageHello after TLS was
	// established.
	Stage AttemptStage
	// Policies are the transport policies (RFC 8461, RFC 7672) applied to the
	// attempt and how each fared.
	Policies []PolicyResult
	// Cause is why the attempt ended when no server reply ended it: a
	// connection, TLS, policy or transport failure, or a decision not to
	// continue, such as a missing extension. It is nil when a server reply
	// ended the attempt, positive or negative, at any stage, so nil does not
	// mean success. RecipientOutcome.Reply holds only the reply that decided a
	// recipient's outcome; when a later attempt decided it, this attempt's
	// reply is not in the Result.
	Cause error

	_ struct{}
	_ notComparable
}

// PolicyResult describes one transport policy evaluation: RFC 8461 MTA-STS or
// RFC 7672 DANE.
//
// Results are produced by Deliver and RefreshPolicy. Callers constructing one,
// for example in tests, must use keyed fields.
type PolicyResult struct {
	// Kind is the policy mechanism. Empty means no policy was evaluated.
	Kind PolicyKind
	// Mode is the policy's mode within its mechanism, such as an MTASTSMode
	// or DANEMode value, as a string.
	Mode string
	// Source is where the policy came from.
	Source PolicySource
	// Applied reports whether the policy constrained the attempt. A testing
	// or expired policy, or none at all, is not applied.
	Applied bool
	// ValidUntil is when the policy expires (RFC 8461 §5.1); zero if not
	// applicable.
	ValidUntil time.Time
	// Cause records a policy failure, such as a failed refresh or a failed
	// certificate match, with its original error chain.
	Cause error

	_ struct{}
	_ notComparable
}

// Disposition is a recipient's final state after one Deliver call, in terms a
// caller's queue can act on (RFC 5321 §4.2.5, §6.1). It is an open string type:
// a caller must treat an unknown value as DispositionIndeterminate.
type Disposition string

// Recipient dispositions (RFC 5321 §4.2.1, §4.2.5).
const (
	// DispositionDelivered means an authoritative 2yz final reply transferred
	// responsibility for the message (RFC 5321 §4.2.5).
	DispositionDelivered Disposition = "delivered"
	// DispositionTemporary means no delivery occurred and an unchanged retry
	// later is safe and may succeed (RFC 5321 §4.2.1 4yz class). A 552 that
	// refuses a recipient because the transaction has too many counts as
	// temporary too (RFC 5321 §4.5.3.1.10), so Reply can hold a 5yz code and
	// Status one of class 5. Sort by Disposition, not by class.
	DispositionTemporary Disposition = "temporary-failure"
	// DispositionPermanent means no delivery occurred and an unchanged retry
	// should not be automatic (RFC 5321 §4.2.1 5yz class).
	DispositionPermanent Disposition = "permanent-failure"
	// DispositionIndeterminate means the server may have accepted the message
	// (RFC 5321 §4.2.5); an automatic retry risks a duplicate.
	DispositionIndeterminate Disposition = "indeterminate"
	// DispositionNotAttempted means the call ended before this recipient
	// reached an RFC 5321 protocol decision, normally because the context or
	// the message source failed.
	DispositionNotAttempted Disposition = "not-attempted"
)

// AttemptStage is the furthest stage an attempt reached (RFC 5321 §3). It is
// an open string type; later releases may add stages.
type AttemptStage string

// Attempt stages, in RFC 5321 §3 protocol order.
const (
	// StageResolve is selecting this MX: its address and TLSA lookups and
	// RFC 8461 policy matching (RFC 5321 §5.1).
	StageResolve AttemptStage = "resolve"
	// StageConnect is establishing the TCP connection (RFC 5321 §3.1).
	StageConnect AttemptStage = "connect"
	// StageGreeting is reading the 220 greeting (RFC 5321 §3.1).
	StageGreeting AttemptStage = "greeting"
	// StageHello is EHLO negotiation, or the HELO fallback (RFC 5321
	// §4.1.1.1).
	StageHello AttemptStage = "hello"
	// StageTLS is STARTTLS and certificate validation (RFC 3207).
	StageTLS AttemptStage = "tls"
	// StageMail is MAIL FROM (RFC 5321 §4.1.1.2).
	StageMail AttemptStage = "mail"
	// StageRcpt is RCPT TO (RFC 5321 §4.1.1.3).
	StageRcpt AttemptStage = "rcpt"
	// StageContent is transferring and completing the content (RFC 5321
	// §4.1.1.4).
	StageContent AttemptStage = "content"
	// StageComplete means final replies to the content arrived, whatever
	// they said (RFC 5321 §3.3).
	StageComplete AttemptStage = "complete"
)

// PolicyKind names a transport policy mechanism, such as RFC 8461 MTA-STS or
// RFC 7672 DANE. It is an open string type; later releases may add
// mechanisms.
type PolicyKind string

// Transport policy mechanisms (RFC 8461, RFC 7672).
const (
	// PolicyMTASTS is RFC 8461 MTA-STS.
	PolicyMTASTS PolicyKind = "mta-sts"
	// PolicyDANE is RFC 7672 DANE for SMTP.
	PolicyDANE PolicyKind = "dane"
)

// PolicySource says where a policy (RFC 8461, RFC 7672) came from. It is an
// open string type.
type PolicySource string

// Policy sources (RFC 8461 §3.3, RFC 7672).
const (
	// PolicySourceCache is an unexpired policy loaded from the PolicyCache
	// (RFC 8461 §5.1).
	PolicySourceCache PolicySource = "cache"
	// PolicySourceFetched is a policy fetched over HTTPS during this call
	// (RFC 8461 §3.3).
	PolicySourceFetched PolicySource = "fetched"
	// PolicySourceDNS is a policy published directly in DNS, such as RFC 7672
	// TLSA records.
	PolicySourceDNS PolicySource = "dns"
)
