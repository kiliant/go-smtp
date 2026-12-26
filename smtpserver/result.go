package smtpserver

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kiliant/go-smtp"
)

// SuccessReply is a complete positive RFC 5321 §4.2 reply that replaces the
// framework's default one. A callback that has nothing special to say leaves
// it nil. When the callback returns an error, its result is ignored.
//
// A refusal is an *smtp.Error returned as the callback's error, never a
// SuccessReply. A 4yz or 5yz code here is a defect that the framework reports
// to ServerOptions.ErrorLog and answers with 451: the backend meant to refuse,
// so the recipient or sender does not count as accepted. A reply that cannot be
// sent for any other reason is reported too, and the default reply is sent in
// its place, because the backend has accepted the command.
//
// Callers constructing a SuccessReply literal must use keyed fields.
type SuccessReply struct {
	// Code is a positive (2yz) RFC 5321 §4.2 reply code. It is required.
	Code int
	// Enhanced is the RFC 3463 status code, of class 2. It precedes every
	// line. The zero value sends none, for a reply whose lines have a syntax
	// of their own, such as RFC 4141 CONNEG. Such a reply can still carry the
	// code in the text of its first line.
	Enhanced smtp.EnhancedCode
	// Lines is the reply text, one element per line and at least one. RFC 5321
	// §4.2 allows printable US-ASCII, space and tab, and §4.5.3.1.5 limits a
	// line to 512 octets with its code, the enhanced status and CRLF; a longer
	// text must be split into several lines. UTF-8 is sent only where RFC 6531
	// §3.7.4 permits it, which is in a mailbox name that the client is ready
	// for. Elsewhere the framework replaces it or the reply that needs it.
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

var errSuccessReplyContract = errors.New("smtpserver: backend returned an unusable success reply")

// DataResult is the outcome of one RFC 5321 DATA, RFC 3030 BDAT or RFC 2033
// LMTP Session.Data call. It says for each recipient whether the message was
// accepted, so unlike the other results it can also carry refusals.
//
// Callers constructing a DataResult literal must use keyed fields.
type DataResult struct {
	// Recipients holds one element in SMTP mode, for the whole message. In LMTP
	// mode it holds one for each accepted RCPT, in the order they were issued
	// and including duplicates, each naming its recipient.
	Recipients smtp.DataResult

	_ struct{}
	_ notComparable
}

// successReply returns the reply to send after command succeeded: custom when
// it can be sent as it is, otherwise fallback. refused reports that custom is a
// refusal, which the caller must then act on.
func (s *commandSession) successReply(command string, custom *SuccessReply, fallback wireReply, utf8Requested bool) (reply wireReply, refused bool) {
	if custom == nil {
		return fallback, false
	}
	reply = wireReply{code: custom.Code, enhanced: custom.Enhanced, lines: custom.Lines}
	enhanced, repaired := normalizeEnhancedCode(custom.Code, custom.Enhanced)
	reply.enhanced = enhanced
	err := checkSuccessReply(reply)
	if err == nil && repaired {
		err = fmt.Errorf("enhanced status %s with code %d", custom.Enhanced, custom.Code)
	} else if err != nil {
		reply = fallback
	}
	if class := custom.Code / 100; class == 4 || class == 5 {
		reply, refused = temporaryFailure(), true
	}
	if err != nil {
		s.server.reportError(fmt.Errorf("%w: %s: %w", errSuccessReplyContract, command, err), s.info)
	}
	return restrictUTF8(command, reply, utf8Requested), refused
}

func checkSuccessReply(reply wireReply) error {
	if reply.code/100 != 2 {
		return fmt.Errorf("code %d is not a positive reply", reply.code)
	}
	if len(reply.lines) == 0 {
		return errors.New("no text line")
	}
	for i, line := range reply.lines {
		if strings.IndexFunc(line, func(r rune) bool { return !printableReplyRune(r) }) >= 0 {
			return fmt.Errorf("control character or broken UTF-8 in line %d", i+1)
		}
	}
	// The encoder is the authority on what can be sent.
	return encodeWireReply(io.Discard, reply)
}

func temporaryFailure() wireReply {
	return wireReply{code: 451, enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 0}, text: "Temporary server failure"}
}
