package smtpserver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kiliant/go-smtp/internal/smtpwire"
)

type commandAction struct {
	synchronizationPoint bool
	closeConnection      bool
}

type commandExecutor func(context.Context, smtpwire.Command, *smtpwire.LineReader, *bufio.Writer) (commandAction, error)

type commandReadErrorHandler func(error) (commandAction, bool, error)

type commandLoop struct {
	reader       *smtpwire.LineReader
	writer       *bufio.Writer
	limits       smtpwire.Limits
	readDeadline func() time.Time
	execute      commandExecutor
	readError    commandReadErrorHandler
	// interrupt makes a pending read fail. announceClose tells the peer that
	// the server ends the connection. Both serve shutdown and may be nil.
	interrupt     func()
	announceClose func() error
}

// interruptInterval is how often a pending read is interrupted again. The read
// may set its own deadline just after the first interruption.
const interruptInterval = 10 * time.Millisecond

// readCommand reads the next command. It gives up when ctx is cancelled, so that
// a shutdown does not wait for a peer that has nothing to send.
func (loop *commandLoop) readCommand(ctx context.Context, deadline time.Time) (smtpwire.Command, error) {
	if loop.interrupt != nil {
		done := make(chan struct{})
		defer close(done)
		stop := context.AfterFunc(ctx, func() {
			for {
				loop.interrupt()
				select {
				case <-done:
					return
				case <-time.After(interruptInterval):
				}
			}
		})
		defer stop()
	}
	return loop.reader.ReadCommand(deadline, loop.limits)
}

// shutdown ends the session between two commands. A command that arrived
// together with the cancellation is not executed: 421 answers it.
func (loop *commandLoop) shutdown(cause error) error {
	if loop.announceClose == nil {
		return cause
	}
	return errors.Join(cause, loop.announceClose())
}

func (loop *commandLoop) run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return loop.shutdown(err)
		}
		// A non-empty decoder buffer proves that the next command can be read
		// without blocking. Otherwise flush every pending reply first. This is
		// RFC 2920 section 3.2's progress guarantee expressed structurally.
		if loop.reader.Buffered() == 0 {
			if err := loop.writer.Flush(); err != nil {
				return fmt.Errorf("smtpserver: flush replies before read: %w", err)
			}
		}
		var deadline time.Time
		if loop.readDeadline != nil {
			deadline = loop.readDeadline()
		}
		command, err := loop.readCommand(ctx, deadline)
		if cancelled := ctx.Err(); cancelled != nil {
			return loop.shutdown(cancelled)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if loop.readError != nil {
				action, handled, handleErr := loop.readError(err)
				if handleErr != nil {
					return handleErr
				}
				if handled {
					if action.synchronizationPoint || action.closeConnection {
						if err := loop.writer.Flush(); err != nil {
							return fmt.Errorf("smtpserver: flush command reply: %w", err)
						}
					}
					if action.closeConnection {
						return fmt.Errorf("smtpserver: read command: %w", err)
					}
					continue
				}
			}
			return fmt.Errorf("smtpserver: read command: %w", err)
		}
		action, err := loop.execute(ctx, command, loop.reader, loop.writer)
		if err != nil {
			return err
		}
		if action.synchronizationPoint || action.closeConnection {
			if err := loop.writer.Flush(); err != nil {
				return fmt.Errorf("smtpserver: flush command reply: %w", err)
			}
		}
		if action.closeConnection {
			return nil
		}
	}
}
