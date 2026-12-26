package smtpserver

import (
	"errors"
	"fmt"
	"io"

	"github.com/kiliant/go-smtp"
)

// SuccessReply is a complete positive RFC 5321 §4.2 reply that replaces the
// framework's default one. A callback that has nothing special to say leaves
// it nil.
//
// A SuccessReply never decides anything: the callback's nil error already did.
// A refusal is an *smtp.Error returned as the callback's error. When a
// SuccessReply cannot be sent, because its code is not 2yz or its text breaks
// reply framing, the framework reports the defect to ServerOptions.ErrorLog and
// sends the default reply. Refusing instead would tell the peer to send again
// what the backend has already accepted.
//
// Callers constructing a SuccessReply literal must use keyed fields.
type SuccessReply struct {
	// Code is a positive (2yz) RFC 5321 §4.2 reply code. It is required.
	Code int
	// Enhanced is the RFC 3463 status code, of class 2. It precedes every
	// line. The zero value sends none, for a reply whose lines have a syntax
	// of their own, such as RFC 4141 CONNEG.
	Enhanced smtp.EnhancedCode
	// Lines is the reply text, one element per line and at least one. A line
	// must not contain CR, LF or NUL.
	Lines []string

	_ struct{}
	_ notComparable
}

// MailResult is a successful RFC 5321 Session.Mail decision. A nil
// *MailResult sends the default reply.
//
// Callers constructing a MailResult literal must use keyed fields.
type MailResult struct {
	// Reply replaces the default RFC 5321 reply "250 2.1.0 Sender OK".
	Reply *SuccessReply

	_ struct{}
	_ notComparable
}

func (r *MailResult) reply() *SuccessReply {
	if r == nil {
		return nil
	}
	return r.Reply
}

// RcptResult is a successful RFC 5321 Session.Rcpt decision. A nil
// *RcptResult sends the default reply.
//
// Callers constructing a RcptResult literal must use keyed fields.
type RcptResult struct {
	// Reply replaces the default RFC 5321 reply "250 2.1.5 Recipient OK". Use
	// code 251 for a user that is not local and is forwarded (RFC 5321 §3.4).
	// An extension that returns data, such as RFC 4141 CONNEG, adds lines.
	Reply *SuccessReply

	_ struct{}
	_ notComparable
}

func (r *RcptResult) reply() *SuccessReply {
	if r == nil {
		return nil
	}
	return r.Reply
}

// VerifyResult is a successful RFC 5321 Session.Verify decision. A nil
// *VerifyResult sends the default reply.
//
// Callers constructing a VerifyResult literal must use keyed fields.
type VerifyResult struct {
	// Reply replaces the default reply 252, "cannot verify, but will accept
	// the message". RFC 5321 §3.5.3 allows code 250 only for an address that
	// was really verified. Code 251 announces forwarding.
	Reply *SuccessReply

	_ struct{}
	_ notComparable
}

func (r *VerifyResult) reply() *SuccessReply {
	if r == nil {
		return nil
	}
	return r.Reply
}

// ExpandResult is a successful RFC 5321 Session.Expand decision. A nil
// *ExpandResult sends the default reply.
//
// Callers constructing an ExpandResult literal must use keyed fields.
type ExpandResult struct {
	// Reply replaces the default reply 252, "cannot expand". A list that was
	// expanded is code 250 with one mailbox per line (RFC 5321 §3.5.2).
	Reply *SuccessReply

	_ struct{}
	_ notComparable
}

func (r *ExpandResult) reply() *SuccessReply {
	if r == nil {
		return nil
	}
	return r.Reply
}

// HelpResult is a successful RFC 5321 Session.Help decision. A nil
// *HelpResult sends the default reply.
//
// Callers constructing a HelpResult literal must use keyed fields.
type HelpResult struct {
	// Reply replaces the default reply 214, which points to RFC 5321. Help
	// text is code 211 or 214 (RFC 5321 §4.3.2).
	Reply *SuccessReply

	_ struct{}
	_ notComparable
}

func (r *HelpResult) reply() *SuccessReply {
	if r == nil {
		return nil
	}
	return r.Reply
}

// ETRNResult is a successful RFC 1985 Session.ETRN decision. A nil
// *ETRNResult sends the default reply.
//
// Callers constructing an ETRNResult literal must use keyed fields.
type ETRNResult struct {
	// Reply replaces the default reply "250 2.0.0 Queuing started". RFC 1985
	// also defines 251 for no messages waiting, 252 for pending messages
	// started, and 253 with their number.
	Reply *SuccessReply

	_ struct{}
	_ notComparable
}

func (r *ETRNResult) reply() *SuccessReply {
	if r == nil {
		return nil
	}
	return r.Reply
}

var errSuccessReplyContract = errors.New("smtpserver: backend returned an unusable success reply; the default was sent")

// successReply returns the reply to send after command succeeded: custom when
// it can be sent as it is, otherwise fallback.
func (s *commandSession) successReply(command string, custom *SuccessReply, fallback wireReply) wireReply {
	if custom == nil {
		return fallback
	}
	reply := wireReply{code: custom.Code, enhanced: custom.Enhanced, lines: custom.Lines}
	if err := checkSuccessReply(reply); err != nil {
		s.server.reportError(fmt.Errorf("%w: %s: %w", errSuccessReplyContract, command, err), s.info)
		return fallback
	}
	return reply
}

func checkSuccessReply(reply wireReply) error {
	if reply.code/100 != 2 {
		return fmt.Errorf("code %d is not a positive reply", reply.code)
	}
	if len(reply.lines) == 0 {
		return errors.New("no text line")
	}
	// The encoder is the authority on what can be sent.
	return encodeWireReply(io.Discard, reply)
}
