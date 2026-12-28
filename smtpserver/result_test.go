package smtpserver

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/kiliant/go-smtp"
)

// replyCase drives one callback that returns a success reply.
type replyCase struct {
	name     string
	commands []string // sent first, all expected to succeed with 250
	command  string
	set      func(*Session, *SuccessReply)
	fallback string // the reply when the backend has nothing to say
}

func replyCases() []replyCase {
	return []replyCase{
		{
			name: "MAIL", command: "MAIL FROM:<sender@example.test>", fallback: "250 2.1.0 Sender OK",
			set: func(s *Session, reply *SuccessReply) {
				s.Mail = func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) {
					return &MailResult{Reply: reply}, nil
				}
			},
		},
		{
			name: "RCPT", commands: []string{"MAIL FROM:<sender@example.test>"},
			command: "RCPT TO:<recipient@example.test>", fallback: "250 2.1.5 Recipient OK",
			set: func(s *Session, reply *SuccessReply) {
				s.Rcpt = func(context.Context, string, *smtp.RcptOptions, *RcptOptions) (*RcptResult, error) {
					return &RcptResult{Reply: reply}, nil
				}
			},
		},
		{
			name: "VRFY", command: "VRFY user", fallback: "252 2.5.2 Cannot VRFY user, but will accept message",
			set: func(s *Session, reply *SuccessReply) {
				s.Verify = func(context.Context, string, *VerifyOptions) (*VerifyResult, error) {
					return &VerifyResult{Reply: reply}, nil
				}
			},
		},
		{
			name: "EXPN", command: "EXPN staff", fallback: "252 2.5.2 Cannot EXPN list, but will accept message",
			set: func(s *Session, reply *SuccessReply) {
				s.Expand = func(context.Context, string, *ExpandOptions) (*ExpandResult, error) {
					return &ExpandResult{Reply: reply}, nil
				}
			},
		},
		{
			name: "HELP", command: "HELP", fallback: "214 2.0.0 See RFC 5321",
			set: func(s *Session, reply *SuccessReply) {
				s.Help = func(context.Context, string, *HelpOptions) (*HelpResult, error) {
					return &HelpResult{Reply: reply}, nil
				}
			},
		},
		{
			name: "ETRN", command: "ETRN example.test", fallback: "250 2.0.0 Queuing started",
			set: func(s *Session, reply *SuccessReply) {
				s.ETRN = func(context.Context, string, *ETRNOptions) (*ETRNResult, error) {
					return &ETRNResult{Reply: reply}, nil
				}
			},
		},
	}
}

// replyLines returns the raw reply to one command, one element per line.
func (h *rawTestServer) replyLines(command string) []string {
	h.t.Helper()
	writeTestCommand(h.t, h.conn, command+"\r\n")
	var lines []string
	for {
		line, err := h.reader.ReadString('\n')
		if err != nil {
			h.t.Fatalf("reply to %s: %v", command, err)
		}
		line = strings.TrimSuffix(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 4 || line[3] != '-' {
			return lines
		}
	}
}

type errorLog struct {
	mu     sync.Mutex
	errors []error
}

func (l *errorLog) record(event ErrorEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.errors = append(l.errors, event.Err)
}

// count returns how many reported errors wrap target.
func (l *errorLog) count(target error) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := 0
	for _, err := range l.errors {
		if errors.Is(err, target) {
			count++
		}
	}
	return count
}

func TestSuccessReplies(t *testing.T) {
	class2 := smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}
	tests := []struct {
		name   string
		reply  *SuccessReply
		want   []string // nil means the default reply
		defect bool
	}{
		{name: "nothing to say"},
		{
			name:  "one line",
			reply: &SuccessReply{Code: 251, Enhanced: class2, Lines: []string{"will forward"}},
			want:  []string{"251 2.1.5 will forward"},
		},
		{
			name:  "several lines without enhanced code",
			reply: &SuccessReply{Code: 250, Lines: []string{"first", "", "last"}},
			want:  []string{"250-first", "250-", "250 last"},
		},
		{
			name:  "a code no RFC defines yet",
			reply: &SuccessReply{Code: 259, Enhanced: class2, Lines: []string{"new"}},
			want:  []string{"259 2.1.5 new"},
		},
		{name: "refusal", reply: &SuccessReply{Code: 550, Lines: []string{"no"}}, want: []string{"451 4.3.0 Temporary server failure"}, defect: true},
		{name: "temporary refusal", reply: &SuccessReply{Code: 450, Lines: []string{"no"}}, want: []string{"451 4.3.0 Temporary server failure"}, defect: true},
		{name: "C1 control character", reply: &SuccessReply{Code: 250, Lines: []string{"\u0085"}}, defect: true},
		{name: "broken UTF-8", reply: &SuccessReply{Code: 250, Lines: []string{"\xff"}}, defect: true},
		{name: "escape sequence", reply: &SuccessReply{Code: 250, Lines: []string{"\x1b[2J"}}, defect: true},
		{name: "intermediate code", reply: &SuccessReply{Code: 354, Lines: []string{"go on"}}, defect: true},
		{name: "no code", reply: &SuccessReply{Lines: []string{"ok"}}, defect: true},
		{name: "impossible code", reply: &SuccessReply{Code: 299, Lines: []string{"ok"}}, defect: true},
		{name: "no line", reply: &SuccessReply{Code: 250, Enhanced: class2}, defect: true},
		{name: "second reply smuggled in", reply: &SuccessReply{Code: 250, Lines: []string{"ok\r\n250 more"}}, defect: true},
		{name: "bare LF", reply: &SuccessReply{Code: 250, Lines: []string{"ok", "a\nb"}}, defect: true},
		{name: "NUL", reply: &SuccessReply{Code: 250, Lines: []string{"a\x00b"}}, defect: true},
		{
			name:   "enhanced code of another class",
			reply:  &SuccessReply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Lines: []string{"ok"}},
			want:   []string{"250 2.0.0 ok"},
			defect: true,
		},
	}
	for _, callback := range replyCases() {
		for _, test := range tests {
			t.Run(callback.name+"/"+test.name, func(t *testing.T) {
				session := extensionTestSession()
				callback.set(session, test.reply)
				log := &errorLog{}
				harness := newRawTestServer(t, ModeSMTP, backendForSession(session), func(opts *ServerOptions) { opts.ErrorLog = log.record })
				harness.wantCommand("EHLO client.example", 250)
				for _, command := range callback.commands {
					harness.wantCommand(command, 250)
				}
				want := test.want
				if want == nil {
					want = []string{callback.fallback}
				}
				if got := harness.replyLines(callback.command); strings.Join(got, "\n") != strings.Join(want, "\n") {
					t.Errorf("%s = %q, want %q", callback.command, got, want)
				}
				// The session is still in step with the peer.
				harness.wantCommand("NOOP", 250)
				if got := log.count(errSuccessReplyContract) == 1; got != test.defect {
					t.Errorf("reported as a backend defect = %t, want %t", got, test.defect)
				}
			})
		}
	}
}

// TestNilResultSendsTheDefault covers the common "return nil, nil".
func TestNilResultSendsTheDefault(t *testing.T) {
	session := extensionTestSession()
	session.Verify = func(context.Context, string, *VerifyOptions) (*VerifyResult, error) { return nil, nil }
	session.Expand = func(context.Context, string, *ExpandOptions) (*ExpandResult, error) { return nil, nil }
	session.Help = func(context.Context, string, *HelpOptions) (*HelpResult, error) { return nil, nil }
	session.ETRN = func(context.Context, string, *ETRNOptions) (*ETRNResult, error) { return nil, nil }
	harness := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
	harness.wantCommand("EHLO client.example", 250)
	for _, callback := range replyCases() {
		if got := harness.replyLines(callback.command); len(got) != 1 || got[0] != callback.fallback {
			t.Errorf("%s = %q, want %q", callback.command, got, callback.fallback)
		}
		if callback.name == "RCPT" {
			harness.wantCommand("RSET", 250)
		}
	}
}

// TestStandardSuccessCodes sends the replies the old contract could not.
func TestStandardSuccessCodes(t *testing.T) {
	session := extensionTestSession()
	session.Rcpt = func(_ context.Context, path string, _ *smtp.RcptOptions, _ *RcptOptions) (*RcptResult, error) {
		return &RcptResult{Reply: &SuccessReply{
			Code: 251, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5},
			Lines: []string{"User not local; will forward to <" + path + ">"},
		}}, nil
	}
	session.Verify = func(_ context.Context, address string, _ *VerifyOptions) (*VerifyResult, error) {
		switch address {
		case "known":
			return &VerifyResult{Reply: &SuccessReply{Code: 250, Lines: []string{"<known@example.test>"}}}, nil
		case "moved":
			return &VerifyResult{Reply: &SuccessReply{Code: 251, Lines: []string{"User not local; will forward to <moved@example.net>"}}}, nil
		case "gone":
			return nil, &smtp.Error{Code: 551, Text: "User not local; please try <gone@example.net>"}
		default:
			return nil, nil
		}
	}
	session.ETRN = func(_ context.Context, domain string, _ *ETRNOptions) (*ETRNResult, error) {
		codes := map[string]SuccessReply{
			"empty.test":   {Code: 251, Lines: []string{"OK, no messages waiting for node empty.test"}},
			"pending.test": {Code: 252, Lines: []string{"OK, pending messages for node pending.test started"}},
			"counted.test": {Code: 253, Lines: []string{"OK, 7 pending messages for node counted.test started"}},
		}
		if reply, ok := codes[domain]; ok {
			return &ETRNResult{Reply: &reply}, nil
		}
		return nil, &smtp.Error{Code: 459, Text: "Node " + domain + " not allowed: unknown"}
	}
	harness := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
	harness.wantCommand("EHLO client.example", 250)
	for command, want := range map[string]int{
		"VRFY known": 250, "VRFY moved": 251, "VRFY unsure": 252, "VRFY gone": 551,
		"ETRN empty.test": 251, "ETRN pending.test": 252, "ETRN counted.test": 253, "ETRN other.test": 459,
	} {
		harness.wantCommand(command, want)
	}
	harness.wantCommand("MAIL FROM:<sender@example.test>", 250)
	harness.wantCommand("RCPT TO:<recipient@example.test>", 251)
	// 251 accepts the recipient like 250 does.
	harness.wantCommand("DATA", 354)
	harness.wantCommand("body\r\n.", 250)
}

// TestUnusableReplyKeepsTheRecipient checks that a reply that cannot be sent does
// not turn an accepted recipient into a refused one.
func TestUnusableReplyKeepsTheRecipient(t *testing.T) {
	harness := startWithRcptReply(t, &SuccessReply{Code: 250, Lines: []string{"a\nb"}})
	harness.wantCommand("RCPT TO:<a@example.test>", 250)
	harness.wantCommand("RCPT TO:<b@example.test>", 250)
	harness.wantCommand("DATA", 354)
	harness.wantCommand("body\r\n.", 250)
	if code, _ := readTestReplyDetails(t, harness.reader); code != 250 {
		t.Errorf("second LMTP result = %d, want 250", code)
	}
}

// TestRefusalInASuccessReplyRefuses checks that a backend that put its refusal
// in the wrong place, say "550 mailbox owner has changed" (RFC 7293), does not
// receive the message.
func TestRefusalInASuccessReplyRefuses(t *testing.T) {
	harness := startWithRcptReply(t, &SuccessReply{Code: 550, Lines: []string{"no"}})
	harness.wantCommand("RCPT TO:<a@example.test>", 451)
	harness.wantCommand("DATA", 503)

	session := extensionTestSession()
	session.Mail = func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) {
		return &MailResult{Reply: &SuccessReply{Code: 550, Lines: []string{"no"}}}, nil
	}
	var reasons []ResetReason
	session.Reset = func(_ context.Context, reason ResetReason, _ *ResetOptions) { reasons = append(reasons, reason) }
	harness = newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
	harness.wantCommand("EHLO client.example", 250)
	harness.wantCommand("MAIL FROM:<sender@example.test>", 451)
	harness.wantCommand("RCPT TO:<a@example.test>", 503)
	if len(reasons) != 1 || reasons[0] != ResetFailed {
		t.Errorf("Reset reasons %q, want one %q", reasons, ResetFailed)
	}
}

// startWithRcptReply starts an LMTP server whose backend records every recipient
// and answers with reply, and opens a transaction.
func startWithRcptReply(t *testing.T, reply *SuccessReply) *rawTestServer {
	t.Helper()
	backend := &recordingBackend{mode: ModeLMTP}
	wrapped := backend.backend()
	newSession := wrapped.NewSession
	wrapped.NewSession = func(ctx context.Context, info *ConnInfo, opts *NewSessionOptions) (*Session, error) {
		session, err := newSession(ctx, info, opts)
		rcpt := session.Rcpt
		session.Rcpt = func(ctx context.Context, path string, params *smtp.RcptOptions, opts *RcptOptions) (*RcptResult, error) {
			if _, err := rcpt(ctx, path, params, opts); err != nil {
				return nil, err
			}
			return &RcptResult{Reply: reply}, nil
		}
		return session, err
	}
	harness := newRawTestServer(t, ModeLMTP, wrapped, nil)
	harness.wantCommand("LHLO client.example", 250)
	harness.wantCommand("MAIL FROM:<sender@example.test>", 250)
	return harness
}

func TestResetReasonNames(t *testing.T) {
	seen := map[ResetReason]bool{}
	for _, reason := range []ResetReason{ResetExplicit, ResetNewMail, ResetCompleted, ResetFailed, ResetStartTLS, ResetSessionEnd} {
		if reason == "" || seen[reason] {
			t.Errorf("reason %q is empty or used twice", reason)
		}
		seen[reason] = true
	}
}
