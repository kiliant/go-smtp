package smtpserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestPanicEndsOnlyItsConnection lets backend code panic wherever the framework
// calls it outside a command. An uncaught panic would end the test binary.
func TestPanicEndsOnlyItsConnection(t *testing.T) {
	for _, test := range []struct {
		name     string
		answered []string // commands the peer sends and gets a reply to
		last     string   // command whose callback panics
		sabotage func(*Backend, *Session, *ServerOptions)
		want     []string // panics in the order they are reported
		closed   bool     // Session.Close must still be called
	}{
		{"NewSession", nil, "", func(b *Backend, _ *Session, _ *ServerOptions) {
			b.NewSession = func(context.Context, *ConnInfo, *NewSessionOptions) (*Session, error) { panic("in NewSession") }
		}, []string{"in NewSession"}, false},
		{"Close", nil, "", func(_ *Backend, s *Session, _ *ServerOptions) {
			s.Close = func(context.Context, *CloseOptions) { panic("in Close") }
		}, []string{"in Close"}, false},
		{"Close of an invalid session", nil, "", func(_ *Backend, s *Session, _ *ServerOptions) {
			s.Mail = nil
			s.Close = func(context.Context, *CloseOptions) { panic("in Close") }
		}, []string{"in Close"}, false},
		{"final Reset", []string{"EHLO client.example", "MAIL FROM:<sender@example.test>"}, "", func(_ *Backend, s *Session, _ *ServerOptions) {
			s.Reset = func(context.Context, ResetReason, *ResetOptions) { panic("in Reset") }
		}, []string{"in Reset"}, true},
		{"final Reset, then Close", []string{"EHLO client.example", "MAIL FROM:<sender@example.test>"}, "", func(_ *Backend, s *Session, _ *ServerOptions) {
			s.Reset = func(context.Context, ResetReason, *ResetOptions) { panic("in Reset") }
			s.Close = func(context.Context, *CloseOptions) { panic("in Close") }
		}, []string{"in Reset", "in Close"}, false},
		{"Goexit in the final Reset", []string{"EHLO client.example", "MAIL FROM:<sender@example.test>"}, "", func(_ *Backend, s *Session, _ *ServerOptions) {
			s.Reset = func(context.Context, ResetReason, *ResetOptions) { runtime.Goexit() }
		}, nil, true},
		{"Help, then Close", []string{"EHLO client.example"}, "HELP", func(_ *Backend, s *Session, _ *ServerOptions) {
			s.Help = func(context.Context, string, *HelpOptions) (*HelpResult, error) { panic("in Help") }
			s.Close = func(context.Context, *CloseOptions) { panic("in Close") }
		}, []string{"in Help", "in Close"}, false},
		{"GetConfigForClient", nil, "", func(_ *Backend, _ *Session, o *ServerOptions) {
			o.ImplicitTLS = true
			o.TLSConfig = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { panic("in TLS") }}
		}, []string{"in TLS"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			closed := make(chan struct{}, 4)
			reported := make(chan error, 8)
			session := extensionTestSession()
			session.Close = func(context.Context, *CloseOptions) { closed <- struct{}{} }
			backend := backendForSession(session)
			opts := &ServerOptions{
				Listener: listener, Backend: backend, GreetingIdentity: "server.example",
				ErrorLog: func(event ErrorEvent) {
					if strings.Contains(event.Err.Error(), "panic") {
						reported <- event.Err
					}
				},
			}
			test.sabotage(backend, session, opts)
			server, err := NewServer(opts)
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- server.Serve(context.Background(), nil) }()

			// Twice: the second connection shows that the server goes on.
			for range 2 {
				conn, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if opts.ImplicitTLS {
					_ = tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake()
				} else if test.name != "NewSession" {
					reader := bufio.NewReader(conn)
					readTestReply(t, reader)
					for _, command := range test.answered {
						writeTestCommand(t, conn, command+"\r\n")
						readTestReply(t, reader)
					}
					if test.last != "" {
						writeTestCommand(t, conn, test.last+"\r\n")
					} else {
						_ = conn.(*net.TCPConn).CloseWrite()
					}
				}
				if _, err := io.Copy(io.Discard, conn); err != nil {
					t.Errorf("the connection was not closed: %v", err)
				}
				_ = conn.Close()
				for _, want := range test.want {
					select {
					case err := <-reported:
						text := err.Error()
						if !strings.Contains(text, "panic: "+want) || !strings.Contains(text, "TestPanicEndsOnlyItsConnection") {
							t.Errorf("reported %.200q, want %q with the stack of the backend", text, want)
						}
					case <-time.After(5 * time.Second):
						t.Fatalf("%q was not reported", want)
					}
				}
				if test.closed {
					select {
					case <-closed:
					case <-time.After(5 * time.Second):
						t.Error("Session.Close was not called")
					}
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := server.Shutdown(ctx, nil); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
			if err := <-served; err != nil {
				t.Errorf("Serve: %v", err)
			}
			if len(reported) != 0 {
				t.Errorf("reported more than %v", test.want)
			}
		})
	}
}

// TestNewServerNil pins the approved exception: nil means the defaults, and these
// lack the two fields nobody can choose for the caller.
func TestNewServerNil(t *testing.T) {
	server, err := NewServer(nil)
	if server != nil || err == nil || !strings.Contains(err.Error(), "Listener") || !strings.Contains(err.Error(), "Backend") {
		t.Errorf("NewServer(nil) = %v, %v, want an error naming Listener and Backend", server, err)
	}
}
