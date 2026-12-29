package smtpserver

import (
	"context"
	"io"
	"testing"

	"github.com/kiliant/go-smtp"
)

// TestFinalReplyBeforeReset: the backend has accepted the message, so nothing
// that Reset does may keep the peer from learning it.
func TestFinalReplyBeforeReset(t *testing.T) {
	for _, transfer := range []struct {
		name    string
		mode    Mode
		command string
		replies []int
	}{
		{"DATA", ModeSMTP, "DATA\r\n", []int{250}},
		{"BDAT", ModeSMTP, "BDAT 6 LAST\r\nbody\r\n", []int{250}},
		{"LMTP DATA", ModeLMTP, "DATA\r\n", []int{250, 550}},
		{"LMTP BDAT", ModeLMTP, "BDAT 6 LAST\r\nbody\r\n", []int{250, 550}},
	} {
		for _, panics := range []bool{false, true} {
			name := transfer.name + ", slow Reset"
			if panics {
				name = transfer.name + ", failing Reset"
			}
			t.Run(name, func(t *testing.T) {
				release := make(chan struct{})
				session := extensionTestSession()
				session.Data = func(_ context.Context, reader io.Reader, _ *DataOptions) (*DataResult, error) {
					if _, err := io.Copy(io.Discard, reader); err != nil {
						return nil, err
					}
					result := smtp.DataResult{{Recipient: "a@example.test", Code: 250, Text: "stored"}}
					if transfer.mode == ModeLMTP {
						result = append(result, smtp.RecipientResult{Recipient: "b@example.test", Code: 550, Text: "no"})
					}
					return &DataResult{Recipients: result}, nil
				}
				session.Reset = func(_ context.Context, reason ResetReason, _ *ResetOptions) {
					if panics {
						panic("in Reset")
					}
					if reason == ResetCompleted {
						<-release
					}
				}
				server := newRawTestServer(t, transfer.mode, backendForSession(session), enableTestChunking)
				t.Cleanup(func() { close(release) })
				hello := "EHLO client.example"
				if transfer.mode == ModeLMTP {
					hello = "LHLO client.example"
				}
				server.wantCommand(hello, 250)
				server.wantCommand("MAIL FROM:<sender@example.test>", 250)
				server.wantCommand("RCPT TO:<a@example.test>", 250)
				if transfer.mode == ModeLMTP {
					server.wantCommand("RCPT TO:<b@example.test>", 250)
				}
				writeTestCommand(t, server.conn, transfer.command)
				if transfer.command == "DATA\r\n" {
					wantSecurityReplies(t, server, 354)
					writeTestCommand(t, server.conn, "body\r\n.\r\n")
				}
				wantSecurityReplies(t, server, transfer.replies...)
			})
		}
	}
}

// TestTrailingSpaces covers RFC 5321 section 4.1.1 for every command of a session.
func TestTrailingSpaces(t *testing.T) {
	server := newRawTestServer(t, ModeSMTP, backendForSession(extensionTestSession()), enableTestChunking)
	for _, test := range []struct {
		command string
		code    int
	}{
		{"HELO client.example ", 250},
		{"EHLO client.example  ", 250},
		{"NOOP ", 250},
		{"RSET ", 250},
		{"MAIL FROM:<sender@example.test> ", 250},
		{"RCPT TO:<recipient@example.test> ", 250},
		{"DATA ", 354},
		{"body\r\n.", 250},
		{"MAIL FROM:<sender@example.test> BODY=8BITMIME ", 250},
		{"RCPT TO:<recipient@example.test> ", 250},
		{"BDAT 6 LAST \r\nbody", 250},
		{"VRFY ", 501},
		{"QUIT ", 221},
	} {
		server.wantCommand(test.command, test.code)
	}
}

// TestArgumentsAsSent pins what the comments of Verify, Expand and ETRN promise.
func TestArgumentsAsSent(t *testing.T) {
	var got string
	session := extensionTestSession()
	session.Verify = func(_ context.Context, address string, _ *VerifyOptions) (*VerifyResult, error) {
		got = address
		return nil, nil
	}
	session.Expand = func(_ context.Context, list string, _ *ExpandOptions) (*ExpandResult, error) {
		got = list
		return nil, nil
	}
	session.ETRN = func(_ context.Context, domain string, _ *ETRNOptions) (*ETRNResult, error) {
		got = domain
		return nil, nil
	}
	session.Help = func(_ context.Context, topic string, _ *HelpOptions) (*HelpResult, error) {
		got = topic
		return nil, nil
	}
	server := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
	server.wantCommand("EHLO client.example", 250)
	for _, test := range []struct {
		command, argument string
		code              int
		want              string
	}{
		{"VRFY", "<user@example.test>", 252, "<user@example.test>"},
		{"VRFY", "Jane Doe", 252, "Jane Doe"},
		{"EXPN", "<list@example.test>", 252, "<list@example.test>"},
		{"ETRN", "example.test", 250, "example.test"},
		{"ETRN", "@example.test", 250, "@example.test"},
		{"ETRN", "#queue", 250, "#queue"},
		{"ETRN", "a.example b.example", 501, ""},
		{"ETRN", "example.test  ", 250, "example.test"},
		{"VRFY", "Jane Doe ", 252, "Jane Doe"},
		{"VRFY", "<user@example.test> SMTPUTF8 ", 252, "<user@example.test>"},
		{"EXPN", "<list@example.test> SMTPUTF8", 252, "<list@example.test>"},
		{"HELP", "topic ", 214, "topic"},
	} {
		got = ""
		server.wantCommand(test.command+" "+test.argument, test.code)
		if got != test.want {
			t.Errorf("%s %q reached the backend as %q, want %q", test.command, test.argument, got, test.want)
		}
	}
}
