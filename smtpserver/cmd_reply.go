package smtpserver

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/internal/smtpwire"
)

type wireReply struct {
	code     int
	enhanced smtp.EnhancedCode
	text     string
	lines    []string
	context  smtpwire.ReplyContext
}

func encodeWireReply(writer io.Writer, reply wireReply) error {
	var enhanced *smtpwire.EnhancedCode
	if reply.enhanced.String() != "" {
		enhanced = &smtpwire.EnhancedCode{Class: reply.enhanced.Class, Subject: reply.enhanced.Subject, Detail: reply.enhanced.Detail}
	}
	return smtpwire.EncodeReply(writer, smtpwire.Reply{Code: reply.code, Text: reply.text, Lines: reply.lines}, smtpwire.ReplyOptions{
		Enhanced: enhanced,
		Context:  reply.context,
	})
}

// closingCode is the reply that announces the end of the connection (RFC 5321
// section 3.8). Sending it and going on would leave the peer waiting for a close
// that never comes.
const closingCode = 421

var errBackendReplyContract = errors.New("smtpserver: backend returned an unusable reply")

// backendWireReply turns a code and text chosen by a backend into a reply that
// can be sent. The text may have several lines, as smtpclient returns it, so a
// backend can pass on another server's reply. The code decides what the peer
// does next, so it survives as far as possible; one that answers nothing is
// replaced by fallback. The error describes a repair.
func backendWireReply(code int, enhanced smtp.EnhancedCode, text string, fallback wireReply) (wireReply, error) {
	class := code / 100
	if class != 2 && class != 4 && class != 5 {
		return fallback, fmt.Errorf("%w: code %d", errBackendReplyContract, code)
	}
	reply := wireReply{code: code, enhanced: enhanced, lines: replyLines(text, enhanced)}
	if text == "" {
		reply.lines = nil
		reply.text = fallback.text
	}
	var defect error
	if normalized, repaired := normalizeEnhancedCode(code, enhanced); repaired {
		defect = fmt.Errorf("%w: enhanced status %s with code %d", errBackendReplyContract, enhanced, code)
		reply.enhanced = normalized
	}
	if err := encodeWireReply(io.Discard, reply); err != nil {
		// Only a number can still be wrong. The class says the same to the peer.
		defect = fmt.Errorf("%w: %w", errBackendReplyContract, err)
		reply.enhanced = genericEnhanced(code)
		if encodeWireReply(io.Discard, reply) != nil {
			reply.code = map[int]int{2: 250, 4: 451, 5: 554}[class]
		}
	}
	return reply, defect
}

// replyLines splits text into lines without control characters or broken UTF-8.
// restrictUTF8 decides about the rest. smtpclient removes the enhanced status
// from the first line only, so it is removed from the others here: the encoder
// puts it in front of every line.
func replyLines(text string, enhanced smtp.EnhancedCode) []string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if prefix := enhanced.String(); prefix != "" {
			line = strings.TrimPrefix(line, prefix+" ")
		}
		lines[i] = strings.Map(func(r rune) rune {
			if !printableReplyRune(r) {
				return '?'
			}
			return r
		}, line)
	}
	return lines
}

// printableReplyRune accepts the characters of an RFC 5321 section 4.2 reply and
// those that RFC 6531 adds.
func printableReplyRune(r rune) bool {
	return r == '\t' || r >= 0x20 && r <= 0x7e || r >= 0xa0 && r != utf8.RuneError
}

// restrictUTF8 applies RFC 6531 section 3.7.4. A reply may contain UTF-8 only in
// a mailbox name, and only when the client asked for it: after VRFY and EXPN, and
// with codes 251 and 551 for a recipient. Where the client did not ask, the reply
// must not show the mailbox, because an altered address could be a valid wrong
// one. In any other text the characters are replaced.
func restrictUTF8(command string, reply wireReply, requested bool) wireReply {
	if !hasNonASCII(strings.Join(reply.lines, "")) {
		return reply
	}
	lookup := command == "VRFY" || command == "EXPN"
	forward := (command == "RCPT" || command == "DATA") && (reply.code == 251 || reply.code == 551)
	switch {
	case requested && (lookup || forward):
	case lookup && reply.code/100 == 2:
		return wireReply{code: 252, enhanced: smtp.EnhancedCode{Class: 2, Subject: 6, Detail: 8}, text: "Showing the mailbox name requires SMTPUTF8"}
	case lookup && reply.code/100 == 5:
		return wireReply{code: 550, enhanced: smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 8}, text: "Showing the mailbox name requires SMTPUTF8"}
	case forward && reply.code == 551:
		return wireReply{code: 550, enhanced: smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 8}, text: "User not local; showing the address requires SMTPUTF8"}
	case forward:
		return wireReply{code: 250, enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, text: "Recipient OK"}
	default:
		lines := make([]string, len(reply.lines))
		for i, line := range reply.lines {
			lines[i] = strings.Map(func(r rune) rune {
				if r > 0x7e {
					return '?'
				}
				return r
			}, line)
		}
		reply.lines = lines
	}
	return reply
}

// errorReply returns the refusal for err: the reply err carries, or the
// fallback. The second value is what the operator should know and the peer does
// not learn.
func errorReply(command string, err error, fallbackCode int, fallbackText string, utf8Requested bool) (wireReply, error) {
	fallback := wireReply{code: fallbackCode, enhanced: genericEnhanced(fallbackCode), text: fallbackText}
	var protocol *smtp.Error
	if !errors.As(err, &protocol) {
		return fallback, err
	}
	if protocol.Code/100 == 2 {
		return fallback, fmt.Errorf("%w: code %d in an error", errBackendReplyContract, protocol.Code)
	}
	reply, defect := backendWireReply(protocol.Code, protocol.Enhanced, protocol.Text, fallback)
	return restrictUTF8(command, reply, utf8Requested), errors.Join(defect, protocol.Err)
}

func genericEnhanced(code int) smtp.EnhancedCode {
	switch code / 100 {
	case 2, 4, 5:
		return smtp.EnhancedCode{Class: code / 100, Subject: 0, Detail: 0}
	default:
		return smtp.EnhancedCode{}
	}
}

func (s *commandSession) writeReply(reply wireReply) error {
	if err := s.transport.SetWriteDeadline(s.deadline(s.server.timeouts.command)); err != nil {
		return err
	}
	if err := encodeWireReply(s.writer, reply); err != nil {
		return err
	}
	if s.server.trace != nil {
		line := strconv.Itoa(reply.code) + " " + reply.text
		if len(reply.lines) != 0 {
			line = strconv.Itoa(reply.code) + " " + strings.Join(reply.lines, "\n")
		}
		s.server.trace(smtp.TraceEvent{Direction: smtp.TraceSent, Line: line})
	}
	return nil
}

// announceClose tells the peer that the server is shutting down (RFC 5321
// section 3.8).
func (s *commandSession) announceClose() error {
	reply := wireReply{code: closingCode, enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 2}, text: s.server.identity + " Service shutting down"}
	if err := s.transport.SetWriteDeadline(time.Now().Add(farewellTimeout)); err != nil {
		return err
	}
	if err := encodeWireReply(s.writer, reply); err != nil {
		return err
	}
	return s.writer.Flush()
}

func (s *commandSession) writeResult(result smtp.RecipientResult) (code int, err error) {
	fallback := temporaryFailure()
	if result.Code/100 == 2 {
		fallback.text = "OK"
	}
	reply, defect := backendWireReply(result.Code, result.Enhanced, result.Text, fallback)
	reply = restrictUTF8("DATA", reply, s.smtpUTF8)
	s.server.reportError(defect, s.info)
	return reply.code, s.writeReply(reply)
}
