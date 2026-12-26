package smtpclient

import "fmt"

// sessionState records states which matter to command validation. It is kept
// internal: exposing it as a closed enum would freeze a protocol state model
// that extensions can legitimately extend.
type sessionState uint8

const (
	stateConnected sessionState = iota
	stateGreeted
	stateTLS
	stateAuthenticated
	stateTransaction
	// stateTransactionFailed is a transaction that holds part of a message
	// that will not be completed. More content would be appended to that part,
	// so only RSET leads out of it (RFC 3030 §2,
	// RFC 4468 §3.2).
	stateTransactionFailed
	stateClosed
)

func (s sessionState) String() string {
	switch s {
	case stateConnected:
		return "connected"
	case stateGreeted:
		return "greeted"
	case stateTLS:
		return "tls"
	case stateAuthenticated:
		return "authenticated"
	case stateTransaction:
		return "transaction"
	case stateTransactionFailed:
		return "in a failed transaction; call Reset first"
	case stateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

// failTransaction marks the open transaction once the server holds part of a
// message that will not be completed.
func (c *Client) failTransaction() {
	c.conn.mu.Lock()
	defer c.conn.mu.Unlock()
	if c.conn.state == stateTransaction {
		c.conn.state = stateTransactionFailed
	}
}

func invalidState(command string, have sessionState, allowed ...sessionState) error {
	for _, state := range allowed {
		if have == state {
			return nil
		}
	}
	return fmt.Errorf("smtpclient: %s is not valid while session is %s", command, have)
}
