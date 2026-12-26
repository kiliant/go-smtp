package smtpclient

import (
	"context"
	"errors"
	"time"

	"github.com/kiliant/go-smtp/internal/smtpwire"
)

// ResetOptions configures RFC 5321 RSET. A nil *ResetOptions means defaults.
//
// Callers constructing a ResetOptions literal must use keyed fields.
type ResetOptions struct{ _ struct{} }

// NoopOptions configures RFC 5321 NOOP. A nil *NoopOptions means defaults.
//
// Callers constructing a NoopOptions literal must use keyed fields.
type NoopOptions struct{ _ struct{} }

// QuitOptions configures RFC 5321 QUIT. A nil *QuitOptions means defaults.
//
// Callers constructing a QuitOptions literal must use keyed fields.
type QuitOptions struct{ _ struct{} }

func (c *Client) command(ctx context.Context, verb string, args []string, timeout func() time.Duration, allowed ...sessionState) (smtpwire.Reply, error) {
	if c == nil || c.conn == nil {
		return smtpwire.Reply{}, errNilClient
	}
	if err := ctx.Err(); err != nil {
		return smtpwire.Reply{}, err
	}
	c.conn.opMu.Lock()
	defer c.conn.opMu.Unlock()
	return c.commandLocked(ctx, verb, args, timeout, allowed...)
}

// commandLocked runs one command while the caller owns conn.opMu.
func (c *Client) commandLocked(ctx context.Context, verb string, args []string, timeout func() time.Duration, allowed ...sessionState) (smtpwire.Reply, error) {
	c.conn.mu.Lock()
	state := c.conn.state
	c.conn.mu.Unlock()
	if err := invalidState(verb, state, allowed...); err != nil {
		return smtpwire.Reply{}, err
	}
	replies, err := c.conn.pipeline.executeLocked(ctx, []queuedCommand{{verb: verb, args: args, syncPoint: isSyncPoint(verb), timeout: timeout()}})
	if err != nil {
		return smtpwire.Reply{}, err
	}
	return replies[0], nil
}

// Reset abandons the current mail transaction using RSET (RFC 5321 §4.1.1.5).
// It cannot recover a DATA transfer that was cancelled after content reached
// the wire; see Client's cancellation contract. RFC 5321 places no
// transaction restriction on RSET, so — like Noop — it is valid any time
// after the greeting, whether or not a transaction is open.
func (c *Client) Reset(ctx context.Context, opts *ResetOptions) error {
	_ = opts
	if c == nil || c.conn == nil {
		return errNilClient
	}
	c.conn.opMu.Lock()
	defer c.conn.opMu.Unlock()
	reply, err := c.commandLocked(ctx, "RSET", nil, c.conn.mailTimeout, stateGreeted, stateTLS, stateAuthenticated, stateTransaction, stateTransactionFailed)
	if err != nil {
		return err
	}
	if err := unexpectedReply("RSET", reply, c.conn.enhancedStatusCodes(), 250); err != nil {
		return err
	}
	c.conn.mu.Lock()
	if c.conn.state != stateClosed {
		// transactionBase is only meaningful once a transaction is open; RSET
		// issued outside one (now permitted, matching Noop) must not replace
		// the current state with a stale or zero-value transactionBase.
		if c.conn.state == stateTransaction || c.conn.state == stateTransactionFailed {
			c.conn.state = c.conn.transactionBase
		}
		c.conn.recipients = nil
		c.conn.smtpUTF8 = false
		c.conn.binaryMIME = false
	}
	c.conn.mu.Unlock()
	return nil
}

// Noop verifies that the server is responsive using NOOP (RFC 5321 §4.1.1.9).
func (c *Client) Noop(ctx context.Context, opts *NoopOptions) error {
	_ = opts
	if c == nil || c.conn == nil {
		return errNilClient
	}
	reply, err := c.command(ctx, "NOOP", nil, c.conn.mailTimeout, stateGreeted, stateTLS, stateAuthenticated, stateTransaction, stateTransactionFailed)
	if err != nil {
		return err
	}
	return unexpectedReply("NOOP", reply, c.conn.enhancedStatusCodes(), 250)
}

// Quit sends QUIT (RFC 5321 §4.1.1.10) and closes the connection regardless of
// the reply. Close is equivalent cleanup for callers that need io.Closer.
func (c *Client) Quit(ctx context.Context, opts *QuitOptions) error {
	_ = opts
	if c == nil || c.conn == nil {
		return errNilClient
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.conn.opMu.Lock()
	defer c.conn.opMu.Unlock()
	if c.conn.closed() {
		return errors.New("smtpclient: connection is closed")
	}
	replies, err := c.conn.pipeline.executeLocked(ctx, []queuedCommand{{verb: "QUIT", syncPoint: true, timeout: c.conn.mailTimeout()}})
	if err == nil {
		err = unexpectedReply("QUIT", replies[0], c.conn.enhancedStatusCodes(), 221)
	}
	c.conn.poison()
	return err
}

func validatePath(path string) (string, error) {
	for i := 0; i < len(path); i++ {
		if c := path[i]; c < 0x20 || c == 0x7f || c == '<' || c == '>' {
			return "", errors.New("smtpclient: path contains SMTP command framing or a control character")
		}
	}
	return "<" + path + ">", nil
}
