package smtpserver

import (
	"context"
	"crypto/tls"
	"net"
)

// Mode identifies the protocol spoken by one listener. RFC 5321 SMTP and RFC
// 2033 LMTP are the two modes defined today. Mode is string-backed so a caller
// receiving a future mode can preserve and report it rather than treating it
// as impossible.
type Mode string

const (
	// ModeSMTP selects RFC 5321 SMTP.
	ModeSMTP Mode = "smtp"
	// ModeLMTP selects RFC 2033 LMTP.
	ModeLMTP Mode = "lmtp"
)

// Backend supplies RFC 5321 SMTP and RFC 2033 LMTP sessions. It is shared by
// every connection and must be safe for concurrent use.
// NewSession is required. Future ESMTP extensions add fields to Backend or
// Session; they never add methods to an exported interface.
//
// A panic in NewSession or in a callback of Session ends only that connection, and
// the peer may get no reply. The server goes on, and ServerOptions.ErrorLog
// receives the panic with its stack.
//
// Callers constructing a Backend literal must use keyed fields.
type Backend struct {
	// NewSession is called once for each accepted connection, before the
	// protocol greeting is written. Returning an error refuses that
	// connection; a protocol rejection should be an *smtp.Error.
	NewSession func(ctx context.Context, conn *ConnInfo, opts *NewSessionOptions) (*Session, error)

	_ struct{}
	_ notComparable
}

// ConnInfo describes one accepted RFC 5321 SMTP or RFC 2033 LMTP connection
// without exposing its net.Conn.
// Exposing the transport would let a backend interfere with protocol framing.
// TLSState reports the current state and therefore changes after STARTTLS; it
// returns nil while the connection is plaintext.
//
// Callers constructing a ConnInfo literal must use keyed fields.
type ConnInfo struct {
	// Mode is the listener's fixed SMTP or LMTP mode.
	Mode Mode
	// LocalAddr is the server-side transport address.
	LocalAddr net.Addr
	// RemoteAddr is the peer transport address.
	RemoteAddr net.Addr
	// TLSState returns a copy of the current TLS state. It is always non-nil
	// as a function on values supplied by the framework; its result is nil
	// before TLS is active.
	TLSState func() *tls.ConnectionState
	// HelloName returns the name the client gave in its latest HELO, EHLO or
	// LHLO command, a domain or an address literal. It is empty before the
	// first one, and again after STARTTLS until the client repeats it. It is
	// always non-nil as a function on values supplied by the framework. The
	// name is the client's claim: nothing has verified it.
	HelloName func() string

	_ struct{}
	_ notComparable
}

// NewSessionOptions controls one Backend.NewSession call for RFC 5321 SMTP or
// RFC 2033 LMTP. Nil means defaults.
//
// Callers constructing a NewSessionOptions literal must use keyed fields.
type NewSessionOptions struct {
	_ struct{}
	_ notComparable
}
