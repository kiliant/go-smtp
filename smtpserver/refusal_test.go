package smtpserver

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/kiliant/go-smtp"
)

// refusingBackend answers command with err, or with result after DATA.
func refusingBackend(command string, err error, result *smtp.RecipientResult) *Backend {
	return &Backend{NewSession: func(context.Context, *ConnInfo, *NewSessionOptions) (*Session, error) {
		refuse := func(name string) error {
			if name == command {
				return err
			}
			return nil
		}
		if err := refuse("greeting"); err != nil {
			return nil, err
		}
		return &Session{
			Mail: func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) {
				return nil, refuse("MAIL")
			},
			Rcpt: func(context.Context, string, *smtp.RcptOptions, *RcptOptions) (*RcptResult, error) {
				return nil, refuse("RCPT")
			},
			Data: func(_ context.Context, r io.Reader, _ *DataOptions) (*DataResult, error) {
				if _, err := io.Copy(io.Discard, r); err != nil {
					return nil, err
				}
				if result != nil {
					return &DataResult{Recipients: smtp.DataResult{*result}}, nil
				}
				return &DataResult{Recipients: smtp.DataResult{{Code: 250, Text: "OK"}}}, nil
			},
			Reset: func(context.Context, ResetReason, *ResetOptions) {},
			Close: func(context.Context, *CloseOptions) {},
		}, nil
	}}
}

// TestRefusalsAreAlwaysAnswered passes on what another server may have said. A
// reply that could not be written used to end the connection without an answer,
// which after DATA leaves the peer not knowing whether the message was accepted.
func TestRefusalsAreAlwaysAnswered(t *testing.T) {
	policy := smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}
	for name, test := range map[string]struct {
		code     int
		enhanced smtp.EnhancedCode
		text     string
		want     []string
		logged   bool
		closes   bool
	}{
		"plain":              {code: 550, enhanced: policy, text: "no", want: []string{"550 5.7.1 no"}},
		"several lines":      {code: 550, enhanced: policy, text: "no\nsee https://example.test", want: []string{"550-5.7.1 no", "550 5.7.1 see https://example.test"}},
		"CR LF":              {code: 550, enhanced: policy, text: "no\r\n250 yes", want: []string{"550-5.7.1 no", "550 5.7.1 250 yes"}},
		"status repeated":    {code: 550, enhanced: policy, text: "no\n5.7.1 see", want: []string{"550-5.7.1 no", "550 5.7.1 see"}},
		"NUL, UTF-8, escape": {code: 450, text: "\x00\u00fc\x1b\xff\u0085", want: []string{"450 ?????"}},
		"no text":            {code: 450, enhanced: smtp.EnhancedCode{Class: 4, Subject: 2, Detail: 1}, want: []string{"450 4.2.1 Temporary server failure"}},
		"enhanced disagrees": {code: 450, enhanced: policy, text: "no", want: []string{"450 4.0.0 no"}, logged: true},
		"enhanced too large": {code: 550, enhanced: smtp.EnhancedCode{Class: 5, Subject: 1000}, text: "no", want: []string{"550 5.0.0 no"}, logged: true},
		"354":                {code: 354, text: "go on", want: []string{"451 4."}, logged: true},
		"no code":            {code: 0, text: "no", want: []string{"451 4."}, logged: true},
		"not a reply code":   {code: 599, text: "no", want: []string{"554 5.0.0 no"}, logged: true},
		"nor this":           {code: 471, enhanced: smtp.EnhancedCode{Class: 4, Subject: 2, Detail: 2}, text: "no", want: []string{"451 4.0.0 no"}, logged: true},
		"closing":            {code: 421, text: "bye", want: []string{"421 bye"}, closes: true},
	} {
		for _, command := range []string{"MAIL", "RCPT", "DATA"} {
			t.Run(name+"/"+command, func(t *testing.T) {
				log := &errorLog{}
				err := &smtp.Error{Code: test.code, Enhanced: test.enhanced, Text: test.text}
				var result *smtp.RecipientResult
				if command == "DATA" {
					result = &smtp.RecipientResult{Code: test.code, Enhanced: test.enhanced, Text: test.text}
				}
				server := newRawTestServer(t, ModeSMTP, refusingBackend(command, err, result), func(o *ServerOptions) { o.ErrorLog = log.record })
				server.wantCommand("EHLO client.example", 250)
				var got []string
				switch command {
				case "MAIL":
					got = server.replyLines("MAIL FROM:<sender@example.test>")
				case "RCPT":
					server.wantCommand("MAIL FROM:<sender@example.test>", 250)
					got = server.replyLines("RCPT TO:<recipient@example.test>")
				case "DATA":
					server.wantCommand("MAIL FROM:<sender@example.test>", 250)
					server.wantCommand("RCPT TO:<recipient@example.test>", 250)
					server.wantCommand("DATA", 354)
					got = server.replyLines("text\r\n.")
				}
				if len(got) != len(test.want) {
					t.Fatalf("reply %q, want %q", got, test.want)
				}
				for i := range got {
					// The fallback text depends on the command.
					prefixOnly := strings.HasSuffix(test.want[i], ".")
					if got[i] != test.want[i] && !(prefixOnly && strings.HasPrefix(got[i], test.want[i])) {
						t.Errorf("line %d: %q, want %q", i, got[i], test.want[i])
					}
				}
				if logged := log.count(errBackendReplyContract)+log.count(errBackendDataContract) > 0; logged != test.logged {
					t.Errorf("reported to ErrorLog: %t, want %t", logged, test.logged)
				}
				if test.closes {
					if err := server.readUntilClose(); err == nil {
						t.Error("connection still open after 421")
					}
					return
				}
				server.wantCommand("NOOP", 250)
			})
		}
	}
}

func TestAnErrorIsNeverASuccess(t *testing.T) {
	log := &errorLog{}
	server := newRawTestServer(t, ModeSMTP, refusingBackend("RCPT", &smtp.Error{Code: 250, Text: "OK"}, nil), func(o *ServerOptions) { o.ErrorLog = log.record })
	server.wantCommand("EHLO client.example", 250)
	server.wantCommand("MAIL FROM:<sender@example.test>", 250)
	server.wantCommand("RCPT TO:<recipient@example.test>", 451)
	if log.count(errBackendReplyContract) != 1 {
		t.Error("not reported to ErrorLog")
	}
}

// TestCauseReachesTheOperator covers a refusal with a cause the peer does not
// learn, in a command and before the greeting.
func TestCauseReachesTheOperator(t *testing.T) {
	cause := errors.New("disk on fire")
	for _, err := range []error{cause, &smtp.Error{Code: 452, Text: "later", Err: cause}} {
		log := &errorLog{}
		server := newRawTestServer(t, ModeSMTP, refusingBackend("MAIL", err, nil), func(o *ServerOptions) { o.ErrorLog = log.record })
		server.wantCommand("EHLO client.example", 250)
		if code, text := server.command("MAIL FROM:<sender@example.test>"); code/100 != 4 || strings.Contains(text, "fire") {
			t.Errorf("reply %d %q", code, text)
		}
		if log.count(cause) != 1 {
			t.Errorf("%v: reported %d times", err, log.count(cause))
		}

		log = &errorLog{}
		listener, conn := newPipeListener()
		instance, newErr := NewServer(&ServerOptions{Listener: listener, Backend: refusingBackend("greeting", err, nil), ErrorLog: log.record})
		if newErr != nil {
			t.Fatal(newErr)
		}
		done := make(chan error, 1)
		go func() { done <- instance.Serve(context.Background(), nil) }()
		if code, _ := readTestReplyDetails(t, bufio.NewReader(conn)); code/100 != 4 {
			t.Errorf("greeting %d", code)
		}
		_ = instance.Shutdown(context.Background(), nil)
		<-done
		if log.count(cause) != 1 {
			t.Errorf("%v before the greeting: reported %d times", err, log.count(cause))
		}
	}
}

// TestShutdownAnswersIdleConnections checks that a shutdown neither waits for
// silent clients nor drops them without a word (RFC 5321 section 3.8).
func TestShutdownAnswersIdleConnections(t *testing.T) {
	for _, stage := range []string{"idle", "half a command", "in a transaction", "handler running"} {
		t.Run(stage, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			backend := refusingBackend("", nil, nil)
			if stage == "handler running" {
				newSession := backend.NewSession
				backend.NewSession = func(ctx context.Context, conn *ConnInfo, opts *NewSessionOptions) (*Session, error) {
					session, err := newSession(ctx, conn, opts)
					session.Mail = func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) {
						close(entered)
						<-release
						return nil, nil
					}
					return session, err
				}
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(&ServerOptions{Listener: listener, Backend: backend, GreetingIdentity: "server.example"})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- server.Serve(context.Background(), nil) }()
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			reader := bufio.NewReader(conn)
			expect := func(want string) {
				t.Helper()
				if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, want) {
					t.Fatalf("reply %q, %v, want %q", line, err, want)
				}
			}
			expect("220 ")
			_, _ = io.WriteString(conn, "HELO client.example\r\n")
			expect("250 ")
			switch stage {
			case "half a command":
				_, _ = io.WriteString(conn, "MAIL FR")
			case "in a transaction", "handler running":
				_, _ = io.WriteString(conn, "MAIL FROM:<sender@example.test>\r\n")
			}
			if stage == "in a transaction" {
				expect("250 ")
			}
			if stage == "handler running" {
				<-entered
				time.AfterFunc(50*time.Millisecond, func() { close(release) })
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := server.Shutdown(ctx, nil); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
			if stage == "handler running" {
				expect("250 ")
			}
			expect("421 4.3.2 server.example")
			if _, err := reader.ReadByte(); err == nil {
				t.Error("connection still open after 421")
			}
			if err := <-done; err != nil {
				t.Errorf("Serve: %v", err)
			}
		})
	}
}
