package smtpclient

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kiliant/go-smtp/internal/smtpwire"
)

// RFC 2920 calls out the risk of deadlock if each endpoint fills its TCP
// window before reading. Both limits are deliberately finite even though most
// groups are much smaller.
const (
	maxPipelineDepth = 16
	maxPipelineBytes = 64 << 10
)

type queuedCommand struct {
	verb      string
	args      []string
	syncPoint bool
	timeout   time.Duration
	// completes marks a command that completes a mail transaction, such as
	// BURL LAST. Once writing it has begun, a failure before its reply is
	// received may follow the server's acceptance and is classified as
	// ErrFinalStatusUnknown. Failures detected before the write are not.
	completes bool
}

type pipeline struct {
	conn *connection
}

func isSyncPoint(verb string) bool {
	switch strings.ToUpper(verb) {
	case "EHLO", "DATA", "VRFY", "EXPN", "TURN", "QUIT", "NOOP":
		return true
	default:
		return false
	}
}

func (p *pipeline) depth() int {
	p.conn.mu.Lock()
	defer p.conn.mu.Unlock()
	if _, ok := p.conn.ext["PIPELINING"]; ok {
		return maxPipelineDepth
	}
	return 1
}

// execute runs a group through one FIFO, issuing a bounded prefix before
// reading replies in exact issue order. In the non-PIPELINING case depth is
// one, not a distinct code path.
func (p *pipeline) execute(ctx context.Context, commands []queuedCommand) ([]smtpwire.Reply, error) {
	if len(commands) == 0 {
		return nil, nil
	}
	p.conn.opMu.Lock()
	defer p.conn.opMu.Unlock()
	return p.executeLocked(ctx, commands)
}

// executeLocked is execute for the callers that already own the operation
// lock, which is every command entry point in the package: each acquires
// conn.opMu itself so the whole command — not merely the queue group — is
// atomic to a Client caller. Keeping the queue logic in one place avoids a
// subtly different shutdown path.
//
// validateGroup runs here rather than in execute because execute is not on
// any production path; enforcing sync points only there left the guard
// reachable from tests alone, which is not enforcement.
func (p *pipeline) executeLocked(ctx context.Context, commands []queuedCommand) ([]smtpwire.Reply, error) {
	if len(commands) == 0 {
		return nil, nil
	}
	if err := validateGroup(commands); err != nil {
		return nil, err
	}
	// Checked for the whole group before the first write. Refusing a later
	// command after earlier ones were sent would leave their replies unread
	// and the caller unable to tell which of them the server has seen.
	for _, cmd := range commands {
		if commandLength(cmd) > maxPipelineBytes {
			return nil, fmt.Errorf("smtpclient: %s command exceeds pipeline byte bound of %d", cmd.verb, maxPipelineBytes)
		}
	}
	if p.conn.closed() {
		return nil, errors.New("smtpclient: connection is closed")
	}

	results := make([]smtpwire.Reply, 0, len(commands))
	for start := 0; start < len(commands); {
		limit := p.depth()
		end := start
		bytes := 0
		for end < len(commands) && end-start < limit {
			cmd := commands[end]
			encoded := commandLength(cmd)
			if end > start && bytes+encoded > maxPipelineBytes {
				break
			}
			if cmd.completes {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if err := p.write(ctx, cmd); err != nil {
				if cmd.completes {
					return nil, finalStatusUnknown(cmd.verb, err)
				}
				return nil, err
			}
			bytes += encoded
			end++
			if cmd.syncPoint {
				break
			}
		}
		for i := start; i < end; i++ {
			reply, err := p.read(ctx, commands[i].verb, commands[i].timeout)
			if err != nil {
				if commands[i].completes {
					return nil, finalStatusUnknown(commands[i].verb, err)
				}
				return nil, err
			}
			results = append(results, reply)
		}
		start = end
	}
	return results, nil
}

func validateGroup(commands []queuedCommand) error {
	for i := range commands {
		commands[i].verb = strings.ToUpper(commands[i].verb)
		if commands[i].syncPoint || isSyncPoint(commands[i].verb) {
			if i != len(commands)-1 {
				return fmt.Errorf("smtpclient: %s is a pipelining sync point and must be last in a group", commands[i].verb)
			}
		}
	}
	return nil
}

func commandLength(cmd queuedCommand) int {
	n := len(cmd.verb) + 2
	for _, arg := range cmd.args {
		n += len(arg) + 1
	}
	return n
}

func (p *pipeline) write(ctx context.Context, cmd queuedCommand) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := p.conn.cancelWatcher(ctx)
	p.conn.mu.Lock()
	raw := p.conn.raw
	p.conn.mu.Unlock()
	err := smtpwire.EncodeCommand(raw, cmd.verb, cmd.args...)
	stop()
	if ctx.Err() != nil {
		p.conn.poison()
		return ctx.Err()
	}
	if err != nil {
		p.conn.poison()
		return transportError(cmd.verb, err)
	}
	p.conn.trace(TraceSent, traceCommandLine(cmd))
	return nil
}

func (p *pipeline) readOnly(ctx context.Context, command string, timeout time.Duration) (smtpwire.Reply, error) {
	if p.conn.closed() {
		return smtpwire.Reply{}, errors.New("smtpclient: connection is closed")
	}
	return p.read(ctx, command, timeout)
}

func (p *pipeline) read(ctx context.Context, command string, timeout time.Duration) (smtpwire.Reply, error) {
	if err := ctx.Err(); err != nil {
		return smtpwire.Reply{}, err
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	stop := p.conn.cancelWatcher(ctx)
	p.conn.mu.Lock()
	reader := p.conn.reader
	p.conn.mu.Unlock()
	reply, err := reader.ReadReply(deadline, smtpwire.Limits{})
	stop()
	if ctx.Err() != nil {
		p.conn.poison()
		return smtpwire.Reply{}, ctx.Err()
	}
	if err != nil {
		p.conn.poison()
		return smtpwire.Reply{}, transportError(command, err)
	}
	// Traced before the 421 check so a session the server tore down still
	// shows the reply that ended it.
	p.conn.trace(TraceReceived, traceReplyLine(reply))
	if reply.Code == 421 {
		p.conn.poison()
		return smtpwire.Reply{}, replyError(command, reply, p.conn.enhancedStatusCodes())
	}
	return reply, nil
}
