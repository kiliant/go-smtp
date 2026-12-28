package smtpserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/internal/smtpwire"
)

// ServeOptions configures one RFC 5321 SMTP or RFC 2033 LMTP call to
// Server.Serve. Nil means defaults.
// Callers constructing a ServeOptions literal must use keyed fields.
type ServeOptions struct {
	_ struct{}
	_ notComparable
}

// Serve accepts connections from the listener supplied to NewServer and
// serves RFC 5321 SMTP or RFC 2033 LMTP until ctx is cancelled, the listener
// is closed, or an accept fails. Only one Serve call may run for a Server.
//
// Cancelling ctx also cancels the contexts of the handlers that are running. Use
// Shutdown to let them finish. A handler that is waiting for the peer to send
// more of a message does not notice this: it goes on until the timeout of the
// command, or until Shutdown closes the connection.
//
// Serve does not wait for the connections it accepted. It returns nil as soon as
// Shutdown has closed the listener, while handlers may still be storing a
// message. A program must not exit then, but wait until Shutdown has returned.
func (s *Server) Serve(ctx context.Context, opts *ServeOptions) error {
	_ = opts
	if ctx == nil {
		panic("smtpserver: nil context")
	}
	if s == nil || s.listener == nil {
		return errors.New("smtpserver: nil Server")
	}
	if !s.beginServe() {
		return errors.New("smtpserver: Serve called more than once")
	}

	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.listener.Close()
		case <-stop:
		}
	}()
	defer close(stop)

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("smtpserver: accept: %w", err)
		}
		connectionCtx, cancel := context.WithCancel(ctx)
		source := connectionSourceForAddr(conn.RemoteAddr())
		running, stop := context.WithCancel(connectionCtx)
		if !s.connections.register(conn, stop, cancel, source) {
			cancel()
			writeConnectionLimit(conn)
			_ = conn.Close()
			continue
		}
		go s.serveConnection(connectionCtx, running, cancel, conn)
	}
}

func (s *Server) beginServe() bool {
	s.serveMu.Lock()
	defer s.serveMu.Unlock()
	if s.served {
		return false
	}
	s.served = true
	return true
}

func writeConnectionLimit(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = smtpwire.EncodeReply(conn, smtpwire.Reply{Code: 421, Text: "Too many connections"}, smtpwire.ReplyOptions{
		Enhanced: &smtpwire.EnhancedCode{Class: 4, Subject: 3, Detail: 2},
	})
}

type connectionTLSState struct {
	mu    sync.Mutex
	state *tls.ConnectionState
}

func (s *connectionTLSState) set(state tls.ConnectionState) {
	s.mu.Lock()
	s.state = &state
	s.mu.Unlock()
}

func (s *connectionTLSState) get() *tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == nil {
		return nil
	}
	copy := *s.state
	return &copy
}

// connectionHello holds the greeting name that ConnInfo exposes. Backend code
// may read it from any goroutine, so it does not share protocolState's copy.
type connectionHello struct {
	mu   sync.Mutex
	name string
}

func (h *connectionHello) set(name string) {
	h.mu.Lock()
	h.name = name
	h.mu.Unlock()
}

func (h *connectionHello) get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.name
}

// serveConnection runs handlers with ctx. The context running, derived from it,
// ends with Shutdown: it covers everything that no message depends on, which is
// the connection setup and the wait for the next command.
func (s *Server) serveConnection(ctx, running context.Context, cancel context.CancelFunc, raw net.Conn) {
	var connInfo *ConnInfo
	defer cancel()
	defer s.connections.unregister(raw)
	// The last resort for backend code that runs outside the command loop:
	// NewSession, the final Reset, Close and the callbacks of the tls.Config.
	defer func() {
		if recovered := recover(); recovered != nil {
			s.reportError(panicError(recovered), connInfo)
		}
	}()
	defer raw.Close()

	transport := raw
	tlsState := &connectionTLSState{}
	if s.implicitTLS {
		handshakeCtx, stop := context.WithTimeout(running, s.timeouts.command)
		conn, err := handshakeTLS(handshakeCtx, raw, s.tlsConfig, nil, nil)
		stop()
		if err != nil {
			s.reportError(err, nil)
			return
		}
		transport = conn
		tlsState.set(conn.ConnectionState())
	}

	hello := &connectionHello{}
	connInfo = &ConnInfo{
		Mode:       publicMode(s.mode),
		LocalAddr:  raw.LocalAddr(),
		RemoteAddr: raw.RemoteAddr(),
		TLSState:   tlsState.get,
		HelloName:  hello.get,
	}
	commandCtx, stop := context.WithTimeout(running, s.timeouts.command)
	backendSession, err := s.backend.NewSession(commandCtx, connInfo, nil)
	stop()
	if err != nil {
		s.writeGreetingError(transport, err, connInfo)
		return
	}
	if err := validateSession(backendSession); err != nil {
		s.reportError(err, connInfo)
		s.writeGreetingError(transport, &smtp.Error{Code: 421, Text: "Service not available"}, connInfo)
		if backendSession != nil && backendSession.Close != nil {
			cleanupCtx, cleanupStop := context.WithTimeout(context.Background(), s.timeouts.command)
			backendSession.Close(cleanupCtx, nil)
			cleanupStop()
		}
		return
	}
	if s.requireAuth && !s.authReachable(backendSession, tlsState) {
		contractErr := fmt.Errorf("%w: RequireAuth has no compatible Session verifier", errBackendAuthContract)
		s.reportError(contractErr, connInfo)
		s.writeGreetingError(transport, &smtp.Error{Code: 421, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 0}, Text: "Service not available"}, connInfo)
		cleanupCtx, cleanupStop := context.WithTimeout(context.Background(), s.timeouts.command)
		backendSession.Close(cleanupCtx, nil)
		cleanupStop()
		return
	}

	connection := newCommandSession(s, ctx, raw, transport, tlsState, hello, connInfo, backendSession)
	defer connection.close()
	// Recover here as well, so that a panic in Close cannot hide this one.
	defer func() {
		if recovered := recover(); recovered != nil {
			s.reportError(panicError(recovered), connInfo)
		}
	}()
	if err := connection.writeReply(wireReply{code: 220, text: s.identity + " Service ready", context: smtpwire.ReplyContextGreeting}); err != nil {
		s.reportError(err, connInfo)
		return
	}
	if err := connection.writer.Flush(); err != nil {
		s.reportError(err, connInfo)
		return
	}
	if err := connection.loop.run(running); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
		s.reportError(err, connInfo)
	}
}

// farewellTimeout bounds a last reply before the connection is closed. The peer
// may no longer be reading.
const farewellTimeout = 5 * time.Second

func (s *Server) writeGreetingError(conn net.Conn, err error, info *ConnInfo) {
	reply, cause := errorReply("greeting", err, 421, "Service not available", false)
	if cause != nil {
		s.reportError(fmt.Errorf("smtpserver: new session: %w", cause), info)
	}
	reply.context = smtpwire.ReplyContextGreeting
	_ = conn.SetWriteDeadline(time.Now().Add(farewellTimeout))
	_ = encodeWireReply(conn, reply)
}

// panicError must be called by the deferred function that recovered: only there
// does the stack still show where the panic came from.
func panicError(recovered any) error {
	return fmt.Errorf("smtpserver: backend or command panic: %v\n%s", recovered, debug.Stack())
}

func (s *Server) reportError(err error, conn *ConnInfo) {
	if err == nil || s.errorLog == nil {
		return
	}
	s.errorLog(ErrorEvent{Err: err, Connection: conn})
}

func publicMode(mode listenerMode) Mode {
	if mode == modeLMTP {
		return ModeLMTP
	}
	return ModeSMTP
}

func newCommandSession(server *Server, ctx context.Context, raw, transport net.Conn, tlsState *connectionTLSState, hello *connectionHello, info *ConnInfo, backend *Session) *commandSession {
	reader := smtpwire.NewLineReader(transport)
	writer := bufio.NewWriter(transport)
	effectiveMaxTransactions := server.maxTransactions
	// The copy keeps later changes by the backend from taking effect halfway and
	// unchecked.
	backendCopy := *backend
	backendCopy.ParameterExtensions = slices.Clone(backend.ParameterExtensions)
	effectiveBackend := &backendCopy
	if backend.Limits != nil {
		limitsCopy := *backend.Limits
		if limitsCopy.MailMax != 0 && int(limitsCopy.MailMax) < effectiveMaxTransactions {
			effectiveMaxTransactions = int(limitsCopy.MailMax)
		}
		limitsCopy.MailMax = uint32(effectiveMaxTransactions)
		backendCopy.Limits = &limitsCopy
	}
	session := &commandSession{
		server:          server,
		ctx:             ctx,
		raw:             raw,
		transport:       transport,
		tlsState:        tlsState,
		hello:           hello,
		info:            info,
		backend:         effectiveBackend,
		lifecycle:       newSessionLifecycle(effectiveBackend),
		state:           newProtocolState(server.mode),
		reader:          reader,
		writer:          writer,
		maxTransactions: effectiveMaxTransactions,
	}
	if tlsState.get() != nil {
		session.state.tls = true
	}
	limits := smtpwire.Limits{MaxBDATChunkSize: math.MaxInt64}
	session.loop = commandLoop{
		reader:       reader,
		writer:       writer,
		limits:       limits,
		readDeadline: func() time.Time { return session.deadline(server.timeouts.command) },
		execute:      session.execute,
		readError:    session.handleCommandReadError,
		interrupt: func() {
			_ = session.transport.SetReadDeadline(time.Unix(1, 0))
		},
		announceClose: session.announceClose,
	}
	return session
}
