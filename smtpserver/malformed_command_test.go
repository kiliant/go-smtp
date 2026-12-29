package smtpserver

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/internal/smtpwire"
)

// TestMalformedCommand sends a line that is not a command in the middle of a
// pipelined transaction. RCPT after it must run only if the session goes on.
func TestMalformedCommand(t *testing.T) {
	for _, test := range []struct {
		name, line string
		code       int
		cause      error // nil if the session goes on
	}{
		{"empty", "\r\n", 500, nil},
		{"control character", "NOOP a\tb\r\n", 501, nil},
		{"DEL", "NOOP \x7f\r\n", 501, nil},
		{"invalid verb", "!BAD\r\n", 500, smtpwire.ErrCommandVerbSyntax},
		{"leading space", " NOOP\r\n", 500, smtpwire.ErrCommandVerbSyntax},
		{"TLS", "\x16\x03\x01\x02\x00\r\n", 500, smtpwire.ErrCommandVerbSyntax},
		{"too long", "NOOP " + strings.Repeat("a", 5000) + "\r\n", 500, smtpwire.ErrCommandLineTooLong},
		{"too long with bare LF", "NOOP " + strings.Repeat("a", 5000) + "\n", 500, smtpwire.ErrCommandLineTooLong},
		{"bare LF", "NOOP\n", 500, smtpwire.ErrCommandBareLF},
	} {
		t.Run(test.name, func(t *testing.T) {
			recipients := make(chan string, 1)
			reported := make(chan error, 4)
			session := extensionTestSession()
			session.Rcpt = func(_ context.Context, to string, _ *smtp.RcptOptions, _ *RcptOptions) (*RcptResult, error) {
				recipients <- to
				return nil, nil
			}
			server := newRawTestServer(t, ModeSMTP, backendForSession(session), func(opts *ServerOptions) {
				opts.ErrorLog = func(event ErrorEvent) { reported <- event.Err }
			})
			server.wantCommand("EHLO client.example", 250)
			writeTestCommand(t, server.conn, "MAIL FROM:<sender@example.test>\r\n"+test.line+"RCPT TO:<recipient@example.test>\r\n")
			wantSecurityReplies(t, server, 250, test.code)
			if test.cause == nil {
				wantSecurityReplies(t, server, 250)
				server.wantCommand("NOOP", 250)
				return
			}
			if err := server.readUntilClose(); err == nil {
				t.Error("the session went on")
			}
			select {
			case err := <-reported:
				if !errors.Is(err, test.cause) {
					t.Errorf("ErrorLog received %v, want %v", err, test.cause)
				}
			case <-time.After(5 * time.Second):
				t.Error("ErrorLog received nothing")
			}
			select {
			case to := <-recipients:
				t.Errorf("RCPT for %s ran", to)
			default:
			}
		})
	}
}

// TestHTTPRequestRunsNoCommand: a web page can make a browser send a request to an
// SMTP port, with commands in the body.
func TestHTTPRequestRunsNoCommand(t *testing.T) {
	mail := make(chan string, 1)
	session := extensionTestSession()
	session.Mail = func(_ context.Context, from string, _ *smtp.MailOptions, _ *MailOptions) (*MailResult, error) {
		mail <- from
		return nil, nil
	}
	server := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
	writeTestCommand(t, server.conn, "POST / HTTP/1.1\r\nHost: mail.example.test:25\r\nContent-Length: 60\r\n\r\n"+
		"EHLO client.example\r\nMAIL FROM:<sender@example.test>\r\n")
	wantSecurityReplies(t, server, 500, 500)
	if err := server.readUntilClose(); err == nil {
		t.Error("the session went on")
	}
	select {
	case from := <-mail:
		t.Errorf("MAIL from %s ran", from)
	default:
	}
}
