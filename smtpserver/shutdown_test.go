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

// shutdownServer is a running server with one client connection.
type shutdownServer struct {
	*testing.T
	server *Server
	conn   net.Conn
	reader *bufio.Reader
	cancel context.CancelFunc // of the context of Serve
}

func startForShutdown(t *testing.T, backend *Backend) *shutdownServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(&ServerOptions{
		Listener: listener, Backend: backend, GreetingIdentity: "server.example",
		EnableCHUNKING: true, SpoolDir: t.TempDir(), MaxConcurrentSpools: 1,
		MaxSpoolBytes: 100, MaxSpoolMemoryBytes: 100, MaxTotalSpoolBytes: 100, MaxTotalSpoolMemoryBytes: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(ctx, nil) }()
	t.Cleanup(func() { cancel(); <-done })
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return &shutdownServer{T: t, server: server, conn: conn, reader: bufio.NewReader(conn), cancel: cancel}
}

func (s *shutdownServer) send(text string) {
	s.Helper()
	if _, err := io.WriteString(s.conn, text); err != nil {
		s.Fatal(err)
	}
}

func (s *shutdownServer) expect(prefix string) {
	s.Helper()
	if line, err := s.reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, prefix) {
		s.Fatalf("reply %q, %v, want %q", line, err, prefix)
	}
}

func (s *shutdownServer) shutdown(timeout time.Duration) <-chan error {
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		result <- s.server.Shutdown(ctx, nil)
	}()
	return result
}

func (s *shutdownServer) waitFor(problem string, condition func() bool) {
	s.Helper()
	for deadline := time.Now().Add(5 * time.Second); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			s.Fatal(problem)
		}
	}
}

// waitUntilStopping returns once Shutdown has reached the open connections.
func (s *shutdownServer) waitUntilStopping() {
	s.Helper()
	s.waitFor("Shutdown did not start", func() bool {
		s.server.connections.mu.Lock()
		defer s.server.connections.mu.Unlock()
		return !s.server.connections.accepting
	})
	time.Sleep(20 * time.Millisecond) // the cancellation follows the flag
}

// TestShutdownLetsAMessageFinish interrupts nothing: not the transfer of a
// message whose rest is still coming, and not the context of its handler. The
// peer would otherwise send again what the backend may have stored.
func TestShutdownLetsAMessageFinish(t *testing.T) {
	for name, transfer := range map[string]struct{ start, rest string }{
		"DATA": {"DATA\r\n", "body\r\n.\r\n"},
		"BDAT": {"BDAT 10 LAST\r\n1234", "567890"},
	} {
		t.Run(name, func(t *testing.T) {
			session := extensionTestSession()
			started := make(chan struct{})
			reasons := make(chan ResetReason, 4)
			session.Data = func(ctx context.Context, reader io.Reader, _ *DataOptions) (*DataResult, error) {
				if name == "DATA" {
					close(started)
				}
				if _, err := io.Copy(io.Discard, reader); err != nil {
					return nil, err
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return &DataResult{Recipients: smtp.DataResult{{Code: 250, Text: "stored"}}}, nil
			}
			session.Reset = func(ctx context.Context, reason ResetReason, _ *ResetOptions) {
				if ctx.Err() != nil {
					t.Errorf("Reset(%s) with a cancelled context", reason)
				}
				reasons <- reason
			}
			s := startForShutdown(t, backendForSession(session))
			s.expect("220 ")
			s.send("EHLO client.example\r\n")
			for line := "250-"; strings.HasPrefix(line, "250-"); {
				line, _ = s.reader.ReadString('\n')
			}
			s.send("MAIL FROM:<sender@example.test>\r\n")
			s.expect("250 ")
			s.send("RCPT TO:<recipient@example.test>\r\n")
			s.expect("250 ")
			s.send(transfer.start)
			if name == "DATA" {
				s.expect("354 ")
				<-started
			} else {
				s.waitFor("the server did not start to read the chunk", func() bool {
					_, _, spools := s.server.spools.usage()
					return spools == 1
				})
			}
			result := s.shutdown(5 * time.Second)
			s.waitUntilStopping()
			s.send(transfer.rest)
			s.expect("250 ")
			s.expect("421 ")
			if err := <-result; err != nil {
				t.Errorf("Shutdown: %v", err)
			}
			if reason := <-reasons; reason != ResetCompleted {
				t.Errorf("Reset(%s), want %s", reason, ResetCompleted)
			}
		})
	}
}

// TestShutdownExpires checks both ways to cancel a handler that is running.
func TestShutdownExpires(t *testing.T) {
	for _, way := range []string{"context of Shutdown", "context of Serve"} {
		t.Run(way, func(t *testing.T) {
			session := extensionTestSession()
			entered, cancelled := make(chan struct{}), make(chan struct{})
			session.Mail = func(ctx context.Context, _ string, _ *smtp.MailOptions, _ *MailOptions) (*MailResult, error) {
				close(entered)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			}
			s := startForShutdown(t, backendForSession(session))
			s.expect("220 ")
			s.send("HELO client.example\r\nMAIL FROM:<sender@example.test>\r\n")
			s.expect("250 ")
			<-entered
			if way == "context of Serve" {
				s.cancel()
			} else {
				result := s.shutdown(100 * time.Millisecond)
				select {
				case <-cancelled:
					t.Error("cancelled before the context of Shutdown expired")
				case <-time.After(50 * time.Millisecond):
				}
				if err := <-result; !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Shutdown: %v, want the error of its context", err)
				}
			}
			select {
			case <-cancelled:
			case <-time.After(5 * time.Second):
				t.Error("the handler was not cancelled")
			}
		})
	}
}

// TestShutdownDuringNewSession does not wait: no message depends on it.
func TestShutdownDuringNewSession(t *testing.T) {
	entered := make(chan struct{})
	s := startForShutdown(t, &Backend{NewSession: func(ctx context.Context, _ *ConnInfo, _ *NewSessionOptions) (*Session, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	<-entered
	if err := <-s.shutdown(5 * time.Second); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	s.expect("421 ")
}

// TestShutdownAgain gives every call its own context. The second one is how an
// operator hurries a shutdown that waits for a stalled peer.
func TestShutdownAgain(t *testing.T) {
	session := extensionTestSession()
	entered, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	session.Mail = func(ctx context.Context, _ string, _ *smtp.MailOptions, _ *MailOptions) (*MailResult, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		<-release
		return nil, ctx.Err()
	}
	closed := make(chan struct{})
	session.Close = func(context.Context, *CloseOptions) { close(closed) }
	s := startForShutdown(t, backendForSession(session))
	s.expect("220 ")
	s.send("HELO client.example\r\nMAIL FROM:<sender@example.test>\r\n")
	s.expect("250 ")
	<-entered

	patient := s.shutdown(time.Minute)
	s.waitUntilStopping()
	select {
	case err := <-s.shutdown(20 * time.Millisecond):
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("second Shutdown: %v, want the error of its context", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second Shutdown waits for the context of the first")
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the second Shutdown did not cancel the handler")
	}
	select {
	case err := <-patient:
		t.Errorf("the first Shutdown returned %v before the handler", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-patient; err != nil {
		t.Errorf("first Shutdown: %v", err)
	}
	select {
	case <-closed:
	default:
		t.Error("the first Shutdown returned before Session.Close")
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	for range 50 {
		if err := s.server.Shutdown(expired, nil); err != nil {
			t.Fatalf("Shutdown without connections: %v", err)
		}
	}
}

type unclosableListener struct{ net.Listener }

var errUnclosable = errors.New("cannot close")

func (unclosableListener) Close() error { return errUnclosable }

// TestShutdownListenerError keeps the two errors apart: one says that handlers
// are still running, the other that none is.
func TestShutdownListenerError(t *testing.T) {
	server := &Server{listener: unclosableListener{}, connections: newConnectionRegistry(1, 1)}
	conn, peer := net.Pipe()
	defer peer.Close()
	if !server.connections.register(conn, func() {}, func() {}, unknownConnectionSource) {
		t.Fatal("registration refused")
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := server.Shutdown(expired, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("with a connection: %v, want the error of the context", err)
	}
	server.connections.unregister(conn)
	if err := server.Shutdown(context.Background(), nil); !errors.Is(err, errUnclosable) {
		t.Errorf("without a connection: %v, want the error of the listener", err)
	}
}
