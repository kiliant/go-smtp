package smtpclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
)

// scriptPeer is a byte-level scripted server for the final-status tests. Unlike
// startFakeServer it can stop reading partway through a command or a chunk,
// which is what places a failure exactly before, inside or after the
// content-completion operation.
type scriptPeer struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func startScriptPeer(t *testing.T, script func(p *scriptPeer)) (net.Conn, func()) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		p := &scriptPeer{t: t, conn: server, r: bufio.NewReader(server)}
		p.send("220 fake.test ready\r\n")
		script(p)
	}()
	return client, func() {
		t.Helper()
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("script peer did not finish")
		}
	}
}

func (p *scriptPeer) send(lines ...string) {
	for _, line := range lines {
		if _, err := p.conn.Write([]byte(line)); err != nil {
			p.t.Errorf("script peer writing %q: %v", line, err)
			return
		}
	}
}

func (p *scriptPeer) expect(command string) {
	line, err := p.r.ReadString('\n')
	if err != nil {
		p.t.Errorf("script peer reading %q: %v", command, err)
		return
	}
	if line != command+"\r\n" {
		p.t.Errorf("script peer command = %q, want %q", line, command+"\r\n")
	}
}

// readThrough consumes bytes until the data read ends with marker.
func (p *scriptPeer) readThrough(marker string) {
	var seen []byte
	for !bytes.HasSuffix(seen, []byte(marker)) {
		b, err := p.r.ReadByte()
		if err != nil {
			p.t.Errorf("script peer reading through %q: %v (read %q)", marker, err, seen)
			return
		}
		seen = append(seen, b)
	}
}

// readBytes consumes exactly n bytes straight from the connection, bypassing
// the buffered reader, so the client's write blocks partway through instead of
// completing into the peer's buffer. Closing afterwards then fails that write.
func (p *scriptPeer) readBytes(n int) {
	if buffered := p.r.Buffered(); buffered != 0 {
		p.t.Errorf("script peer has %d buffered bytes before an exact read", buffered)
		return
	}
	one := make([]byte, 1)
	for range n {
		if _, err := p.conn.Read(one); err != nil {
			p.t.Errorf("script peer reading %d bytes: %v", n, err)
			return
		}
	}
}

// drain reads until the client closes its end, modelling a peer that never
// replies.
func (p *scriptPeer) drain() { _, _ = io.Copy(io.Discard, p.r) }

// open runs the greeting exchange and a transaction for recipients, all
// accepted.
func (p *scriptPeer) open(lmtp bool, extensions []string, recipients ...string) {
	hello := "EHLO client.test"
	if lmtp {
		hello = "LHLO client.test"
	}
	p.expect(hello)
	lines := append([]string{"fake.test"}, extensions...)
	for i, line := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		p.send("250" + sep + line + "\r\n")
	}
	p.expect("MAIL FROM:<sender@example.test>")
	p.send("250 sender ok\r\n")
	for _, recipient := range recipients {
		p.expect("RCPT TO:<" + recipient + ">")
		p.send("250 recipient ok\r\n")
	}
}

func openScriptedTransaction(t *testing.T, raw net.Conn, lmtp bool, recipients ...string) *Client {
	t.Helper()
	c, err := NewClient(context.Background(), raw, &ClientOptions{Identity: "client.test", LMTP: lmtp})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Mail(context.Background(), "sender@example.test", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, recipient := range recipients {
		if err := c.Rcpt(context.Background(), recipient, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// requireFinalStatusUnknown checks the whole contract: the top-level error is
// an *smtp.Error without a reply code, it carries the sentinel, and cause (if
// any) is still reachable.
func requireFinalStatusUnknown(t *testing.T, err error, command string, cause error) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want ErrFinalStatusUnknown")
	}
	smtpErr, ok := err.(*smtp.Error)
	if !ok {
		t.Fatalf("error type = %T (%v), want *smtp.Error", err, err)
	}
	if smtpErr.Code != 0 || smtpErr.Command != command {
		t.Errorf("error code/command = %d/%q, want 0/%q: %v", smtpErr.Code, smtpErr.Command, command, err)
	}
	if !errors.Is(err, ErrFinalStatusUnknown) {
		t.Errorf("errors.Is(%v, ErrFinalStatusUnknown) = false", err)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Errorf("errors.Is(%v, %v) = false; the original cause must stay reachable", err, cause)
	}
}

func requireFinalStatusKnown(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want a failure")
	}
	if errors.Is(err, ErrFinalStatusUnknown) {
		t.Errorf("errors.Is(%v, ErrFinalStatusUnknown) = true for a failure that cannot have completed the transaction or that has an authoritative reply", err)
	}
}

func TestDataFinalStatusUnknownAfterTerminator(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		after   func(p *scriptPeer)
		cause   error
	}{
		{"connection closed before final reply", 0, func(p *scriptPeer) {}, nil},
		{"malformed final reply", 0, func(p *scriptPeer) { p.send("garbage\r\n") }, nil},
		{"truncated multiline final reply", 0, func(p *scriptPeer) { p.send("250-partial\r\n") }, io.ErrUnexpectedEOF},
		// The deadline races the read deadline it sets, so the cause may be
		// either; TestDataFinalStatusUnknownOnCancelAfterTerminator pins it.
		{"context deadline while waiting", 50 * time.Millisecond, func(p *scriptPeer) { p.drain() }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(false, nil, "one@example.test")
				p.expect("DATA")
				p.send("354 go ahead\r\n")
				p.readThrough("hello\r\n.\r\n")
				tc.after(p)
			})
			defer done()
			c := openScriptedTransaction(t, raw, false, "one@example.test")
			ctx := context.Background()
			if tc.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}
			got, err := c.Data(ctx, strings.NewReader("hello\r\n"), nil)
			if got != nil {
				t.Errorf("result = %#v, want nil", got)
			}
			requireFinalStatusUnknown(t, err, "DATA", tc.cause)
		})
	}
}

func TestDataFinalStatusUnknownOnCancelAfterTerminator(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(false, nil, "one@example.test")
		p.expect("DATA")
		p.send("354 go ahead\r\n")
		p.readThrough("hello\r\n.\r\n")
		cancel()
		p.drain()
	})
	defer done()
	c := openScriptedTransaction(t, raw, false, "one@example.test")
	_, err := c.Data(ctx, strings.NewReader("hello\r\n"), nil)
	requireFinalStatusUnknown(t, err, "DATA", context.Canceled)
}

func TestDataFinalStatusUnknownWhenTerminatorWriteFails(t *testing.T) {
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(false, nil, "one@example.test")
		p.expect("DATA")
		p.send("354 go ahead\r\n")
		p.readThrough("hello\r\n")
		p.readBytes(1) // one byte of ".\r\n", then the connection drops
	})
	defer done()
	c := openScriptedTransaction(t, raw, false, "one@example.test")
	_, err := c.Data(context.Background(), strings.NewReader("hello\r\n"), nil)
	requireFinalStatusUnknown(t, err, "DATA", io.ErrClosedPipe)
}

func TestDataFinalStatusKnown(t *testing.T) {
	t.Run("authoritative transient final reply", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, nil, "one@example.test")
			p.expect("DATA")
			p.send("354 go ahead\r\n")
			p.readThrough("\r\n.\r\n")
			p.send("451 try later\r\n")
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		_, err := c.Data(context.Background(), strings.NewReader("hello\r\n"), nil)
		requireFinalStatusKnown(t, err)
		var smtpErr *smtp.Error
		if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
			t.Fatalf("error = %v, want 451", err)
		}
	})
	t.Run("authoritative 421 final reply", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, nil, "one@example.test")
			p.expect("DATA")
			p.send("354 go ahead\r\n")
			p.readThrough("\r\n.\r\n")
			p.send("421 closing\r\n")
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		_, err := c.Data(context.Background(), strings.NewReader("hello\r\n"), nil)
		requireFinalStatusKnown(t, err)
	})
	t.Run("connection lost during content", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, nil, "one@example.test")
			p.expect("DATA")
			p.send("354 go ahead\r\n")
			p.readBytes(10)
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		_, err := c.Data(context.Background(), strings.NewReader(strings.Repeat("x", 64*1024)+"\r\n"), nil)
		requireFinalStatusKnown(t, err)
	})
	t.Run("content reader error", func(t *testing.T) {
		readErr := errors.New("source failed")
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, nil, "one@example.test")
			p.expect("DATA")
			p.send("354 go ahead\r\n")
			p.drain()
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		_, err := c.Data(context.Background(), io.MultiReader(strings.NewReader("partial"), &failingReader{err: readErr}), nil)
		requireFinalStatusKnown(t, err)
		if !errors.Is(err, readErr) {
			t.Errorf("errors.Is(%v, source error) = false", err)
		}
	})
	t.Run("context cancelled during content", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, nil, "one@example.test")
			p.expect("DATA")
			p.send("354 go ahead\r\n")
			p.drain()
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// Cancellation may surface as the context error or as the write
		// failure caused by the cancel watcher closing the connection; either
		// way the terminator was never sent.
		_, err := c.Data(ctx, &cancellingReader{cancel: cancel, data: []byte("hello\r\n")}, nil)
		requireFinalStatusKnown(t, err)
	})
}

type failingReader struct{ err error }

func (r *failingReader) Read([]byte) (int, error) { return 0, r.err }

// cancellingReader returns its data once and cancels the context, so the next
// loop iteration sees cancellation before the terminator is written.
type cancellingReader struct {
	cancel context.CancelFunc
	data   []byte
}

func (r *cancellingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.cancel()
	return n, nil
}

var chunking = []string{"CHUNKING"}

func TestBDATFinalStatus(t *testing.T) {
	opts := &DataOptions{UseChunking: true, ChunkSize: 4}
	cases := []struct {
		name    string
		after   func(p *scriptPeer)
		unknown bool
		cause   error
	}{
		{"non-LAST chunk write fails", func(p *scriptPeer) { p.readBytes(3) }, false, nil},
		{"non-LAST chunk reply lost", func(p *scriptPeer) { p.readThrough("BDAT 4\r\nabcd") }, false, nil},
		{"LAST frame write fails", func(p *scriptPeer) {
			p.readThrough("BDAT 4\r\nabcd")
			p.send("250 chunk ok\r\n")
			p.readBytes(3)
		}, true, io.ErrClosedPipe},
		{"LAST frame reply lost", func(p *scriptPeer) {
			p.readThrough("BDAT 4\r\nabcd")
			p.send("250 chunk ok\r\n")
			p.readThrough("BDAT 2 LAST\r\nef")
		}, true, nil},
		{"LAST frame authoritative rejection", func(p *scriptPeer) {
			p.readThrough("BDAT 4\r\nabcd")
			p.send("250 chunk ok\r\n")
			p.readThrough("BDAT 2 LAST\r\nef")
			p.send("554 rejected\r\n")
		}, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(false, chunking, "one@example.test")
				tc.after(p)
			})
			defer done()
			c := openScriptedTransaction(t, raw, false, "one@example.test")
			got, err := c.Data(context.Background(), strings.NewReader("abcdef"), opts)
			if got != nil {
				t.Errorf("result = %#v, want nil", got)
			}
			if tc.unknown {
				requireFinalStatusUnknown(t, err, "BDAT", tc.cause)
			} else {
				requireFinalStatusKnown(t, err)
			}
		})
	}
}

func TestLMTPFinalStatusUnknownReturnsAuthoritativePrefix(t *testing.T) {
	recipients := []string{"one@example.test", "two@example.test", "three@example.test"}
	for _, chunked := range []bool{false, true} {
		for received := 0; received < len(recipients); received++ {
			name := fmt.Sprintf("DATA/%d of %d", received, len(recipients))
			command := "DATA"
			if chunked {
				name = fmt.Sprintf("BDAT/%d of %d", received, len(recipients))
				command = "BDAT"
			}
			t.Run(name, func(t *testing.T) {
				raw, done := startScriptPeer(t, func(p *scriptPeer) {
					var ext []string
					if chunked {
						ext = chunking
					}
					p.open(true, ext, recipients...)
					if chunked {
						p.readThrough("BDAT 5 LAST\r\nhello")
					} else {
						p.expect("DATA")
						p.send("354 go ahead\r\n")
						p.readThrough("hello\r\n.\r\n")
					}
					for i := range received {
						p.send(fmt.Sprintf("%d reply %d\r\n", 250+i, i))
					}
				})
				defer done()
				c := openScriptedTransaction(t, raw, true, recipients...)
				var opts *DataOptions
				content := "hello\r\n"
				if chunked {
					opts = &DataOptions{UseChunking: true}
					content = "hello"
				}
				got, err := c.Data(context.Background(), strings.NewReader(content), opts)
				requireFinalStatusUnknown(t, err, command, nil)
				if received == 0 {
					if got != nil {
						t.Fatalf("result = %#v, want nil before the first reply", got)
					}
					return
				}
				if len(got) != received {
					t.Fatalf("result length = %d, want the %d replies received: %#v", len(got), received, got)
				}
				for i, r := range got {
					if r.Recipient != recipients[i] || r.Code != 250+i || r.Text != fmt.Sprintf("reply %d", i) || r.Command != command {
						t.Errorf("result[%d] = %#v, want %s's authoritative reply", i, r, recipients[i])
					}
				}
			})
		}
	}
}

func TestLMTPExtraFinalReplyIsFinalStatusUnknown(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		command := "DATA"
		if chunked {
			command = "BDAT"
		}
		t.Run(command, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				var ext []string
				if chunked {
					ext = chunking
				}
				p.open(true, ext, "one@example.test")
				if chunked {
					p.readThrough("BDAT 5 LAST\r\nhello")
				} else {
					p.expect("DATA")
					p.send("354 go ahead\r\n")
					p.readThrough("\r\n.\r\n")
				}
				p.send("250 one delivered\r\n", "250 hostile extra\r\n")
				p.drain()
			})
			defer done()
			c := openScriptedTransaction(t, raw, true, "one@example.test")
			var opts *DataOptions
			content := "hello\r\n"
			if chunked {
				opts = &DataOptions{UseChunking: true}
				content = "hello"
			}
			got, err := c.Data(context.Background(), strings.NewReader(content), opts)
			requireFinalStatusUnknown(t, err, command, nil)
			if got != nil {
				t.Errorf("result = %#v, want nil: replies cannot be attributed once the count is wrong", got)
			}
		})
	}
}

var burlExtensions = []string{"BURL imap"}

const burlURL = "imap://example.test/inbox/;uid=1"

func TestBURLFinalStatus(t *testing.T) {
	cases := []struct {
		name    string
		last    bool
		after   func(p *scriptPeer)
		unknown bool
		cause   error
	}{
		{"LAST reply lost", true, func(p *scriptPeer) { p.expect("BURL " + burlURL + " LAST") }, true, nil},
		{"LAST write fails", true, func(p *scriptPeer) { p.readBytes(4) }, true, io.ErrClosedPipe},
		{"LAST authoritative rejection", true, func(p *scriptPeer) {
			p.expect("BURL " + burlURL + " LAST")
			p.send("554 cannot fetch\r\n")
		}, false, nil},
		{"non-LAST reply lost", false, func(p *scriptPeer) { p.expect("BURL " + burlURL) }, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(false, burlExtensions, "one@example.test")
				tc.after(p)
			})
			defer done()
			c := openScriptedTransaction(t, raw, false, "one@example.test")
			got, err := c.BURL(context.Background(), burlURL, &BURLOptions{Last: tc.last})
			if got != nil {
				t.Errorf("result = %#v, want nil", got)
			}
			if tc.unknown {
				requireFinalStatusUnknown(t, err, "BURL", tc.cause)
			} else {
				requireFinalStatusKnown(t, err)
			}
		})
	}
}

func TestBURLLastFailureBeforeWriteIsNotFinalStatusUnknown(t *testing.T) {
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(false, burlExtensions, "one@example.test")
		p.drain()
	})
	defer done()
	c := openScriptedTransaction(t, raw, false, "one@example.test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.BURL(ctx, burlURL, nil)
	requireFinalStatusKnown(t, err)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("errors.Is(%v, context.Canceled) = false", err)
	}
}

func TestFinalStatusUnknownWrapping(t *testing.T) {
	if got := finalStatusUnknown("DATA", nil); got != nil {
		t.Errorf("finalStatusUnknown(nil) = %v, want nil", got)
	}
	reply := &smtp.Error{Code: 554, Command: "DATA", Text: "rejected"}
	if got := finalStatusUnknown("DATA", reply); got != error(reply) {
		t.Errorf("finalStatusUnknown(reply) = %v, want the reply unchanged", got)
	}
	cause := errors.New("wire broke")
	transport := &smtp.Error{Command: "BDAT", Err: cause}
	got := finalStatusUnknown("DATA", transport)
	requireFinalStatusUnknown(t, got, "BDAT", cause)
	if transport.Err != cause {
		t.Error("finalStatusUnknown mutated its argument")
	}
	if again := finalStatusUnknown("DATA", got); again != got {
		t.Error("finalStatusUnknown wrapped an already classified error twice")
	}
	if want := "BDAT: " + ErrFinalStatusUnknown.Error() + ": wire broke"; got.Error() != want {
		t.Errorf("Error() = %q, want %q", got.Error(), want)
	}
}

// A session-level 421 inside an RFC 2033 reply stream answers no recipient:
// the replies before it stay authoritative, and the rest have unknown status.
func TestLMTP421MidStreamIsFinalStatusUnknown(t *testing.T) {
	recipients := []string{"one@example.test", "two@example.test", "three@example.test"}
	for _, chunked := range []bool{false, true} {
		for _, received := range []int{0, 1, len(recipients) - 1} {
			command := "DATA"
			if chunked {
				command = "BDAT"
			}
			t.Run(fmt.Sprintf("%s/421 after %d", command, received), func(t *testing.T) {
				raw, done := startScriptPeer(t, func(p *scriptPeer) {
					var ext []string
					if chunked {
						ext = chunking
					}
					p.open(true, ext, recipients...)
					if chunked {
						p.readThrough("BDAT 5 LAST\r\nhello")
					} else {
						p.expect("DATA")
						p.send("354 go ahead\r\n")
						p.readThrough("hello\r\n.\r\n")
					}
					for i := range received {
						p.send(fmt.Sprintf("250 reply %d\r\n", i))
					}
					p.send("421 shutting down\r\n")
				})
				defer done()
				c := openScriptedTransaction(t, raw, true, recipients...)
				var opts *DataOptions
				content := "hello\r\n"
				if chunked {
					opts = &DataOptions{UseChunking: true}
					content = "hello"
				}
				got, err := c.Data(context.Background(), strings.NewReader(content), opts)
				if !errors.Is(err, ErrFinalStatusUnknown) {
					t.Fatalf("error = %v, want ErrFinalStatusUnknown: recipients after the 421 may have been delivered", err)
				}
				var smtpErr *smtp.Error
				if !errors.As(err, &smtpErr) || smtpErr.Code != 421 || !smtpErr.IsTransient() || smtpErr.Text != "shutting down" {
					t.Errorf("error = %#v, want the 421 reply preserved", smtpErr)
				}
				if len(got) != received || (received == 0 && got != nil) {
					t.Fatalf("result = %#v, want the %d replies before the 421", got, received)
				}
				for i, r := range got {
					if r.Recipient != recipients[i] || r.Code != 250 {
						t.Errorf("result[%d] = %#v, want %s's 250", i, r, recipients[i])
					}
				}
			})
		}
	}
}

func TestSMTPBDAT421FinalReplyIsAuthoritative(t *testing.T) {
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(false, chunking, "one@example.test")
		p.readThrough("BDAT 5 LAST\r\nhello")
		p.send("421 closing\r\n")
	})
	defer done()
	c := openScriptedTransaction(t, raw, false, "one@example.test")
	_, err := c.Data(context.Background(), strings.NewReader("hello"), &DataOptions{UseChunking: true})
	requireFinalStatusKnown(t, err)
}

// The extra-reply probe cannot tell a clean close after the last reply from a
// truncated extra reply. The conservative classification is pinned here; a
// later release may return the full result instead (see ErrFinalStatusUnknown).
func TestLMTPCloseAfterLastReplyIsFinalStatusUnknown(t *testing.T) {
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(true, nil, "one@example.test")
		p.expect("DATA")
		p.send("354 go ahead\r\n")
		p.readThrough("\r\n.\r\n")
		p.send("250 one delivered\r\n")
	})
	defer done()
	c := openScriptedTransaction(t, raw, true, "one@example.test")
	got, err := c.Data(context.Background(), strings.NewReader("hello\r\n"), nil)
	requireFinalStatusUnknown(t, err, "DATA", nil)
	if got != nil {
		t.Errorf("result = %#v, want nil", got)
	}
}

func TestBURLOverlongCommandIsRejectedBeforeWrite(t *testing.T) {
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(false, burlExtensions, "one@example.test")
		// Nothing of the over-long command may reach the wire: the next
		// line must be the NOOP that proves the session is still usable.
		p.expect("NOOP")
		p.send("250 still usable\r\n")
	})
	defer done()
	c := openScriptedTransaction(t, raw, false, "one@example.test")
	_, err := c.BURL(context.Background(), "imap://example.test/"+strings.Repeat("a", 70*1024), nil)
	requireFinalStatusKnown(t, err)
	if err := c.Noop(context.Background(), nil); err != nil {
		t.Errorf("NOOP after a locally rejected BURL: %v", err)
	}
}

// testContext bounds a scripted exchange. Peer and client share an unbuffered
// pipe, so when they disagree about whose turn it is, both would block.
func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// finalOp is one operation that completes a transaction, driven against a
// scripted peer that answers it with final.
type finalOp struct {
	command    string
	lmtp       bool
	extensions []string
	receive    func(p *scriptPeer)
	send       func(ctx context.Context, c *Client) (smtp.DataResult, error)
}

func finalOps() []finalOp {
	var ops []finalOp
	for _, lmtp := range []bool{false, true} {
		ops = append(ops, finalOp{"DATA", lmtp, nil, func(p *scriptPeer) {
			p.expect("DATA")
			p.send("354 go ahead\r\n")
			p.readThrough("\r\n.\r\n")
		}, func(ctx context.Context, c *Client) (smtp.DataResult, error) {
			return c.Data(ctx, strings.NewReader("body\r\n"), nil)
		}}, finalOp{"BDAT", lmtp, chunking, func(p *scriptPeer) {
			p.readThrough("BDAT 6 LAST\r\nabcdef")
		}, func(ctx context.Context, c *Client) (smtp.DataResult, error) {
			return c.Data(ctx, strings.NewReader("abcdef"), &DataOptions{UseChunking: true})
		}})
	}
	return append(ops, finalOp{"BURL", false, burlExtensions, func(p *scriptPeer) {
		p.expect("BURL " + burlURL + " LAST")
	}, func(ctx context.Context, c *Client) (smtp.DataResult, error) {
		return c.BURL(ctx, burlURL, nil)
	}})
}

// requireUndecidedReply asserts the shape of a received 354 that settled
// nothing: the sentinel together with the reply itself.
func requireUndecidedReply(t *testing.T, err error, command string) {
	t.Helper()
	var smtpErr *smtp.Error
	if !errors.Is(err, ErrFinalStatusUnknown) || !errors.As(err, &smtpErr) {
		t.Fatalf("error = %v, want an *smtp.Error wrapping ErrFinalStatusUnknown", err)
	}
	if smtpErr.Command != command || smtpErr.Code != 354 || !strings.Contains(smtpErr.Text, "again") {
		t.Errorf("error = %#v, want the 354 to %s", smtpErr, command)
	}
}

func TestFinalReplyIsReadByItsFirstDigit(t *testing.T) {
	recipients := []string{"one@example.test", "two@example.test"}
	for _, op := range finalOps() {
		name := fmt.Sprintf("%s lmtp=%v ", op.command, op.lmtp)
		t.Run(name+"252 accepts", func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(op.lmtp, op.extensions, recipients...)
				op.receive(p)
				p.send("252 accepted\r\n")
				if op.lmtp {
					p.send("252 accepted\r\n")
				}
				p.expect("NOOP")
				p.send("250 usable\r\n")
			})
			defer done()
			c := openScriptedTransaction(t, raw, op.lmtp, recipients...)
			got, err := op.send(testContext(t), c)
			if err != nil || len(got) != 2 || !got[0].Accepted() || got[1].Code != 252 || got[1].Command != op.command || got[1].Recipient != recipients[1] {
				t.Errorf("result = %+v, %v; want both recipients accepted with 252", got, err)
			}
			if err := c.Noop(testContext(t), nil); err != nil {
				t.Errorf("NOOP on the same session: %v", err)
			}
		})
		t.Run(name+"354 decides nothing", func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(op.lmtp, op.extensions, recipients...)
				op.receive(p)
				// The real answer follows in the same segment. Read as the
				// answer to NOOP, it would hide that the session is out of step.
				p.send("354 5.0.0 again\r\n250 queued\r\n")
				p.drain()
			})
			defer done()
			c := openScriptedTransaction(t, raw, op.lmtp, recipients...)
			got, err := op.send(testContext(t), c)
			if got != nil {
				t.Errorf("result = %+v, want nil", got)
			}
			requireUndecidedReply(t, err, op.command)
			if err := c.Noop(testContext(t), nil); err == nil {
				t.Error("NOOP succeeded on a session whose replies are out of step")
			}
		})
	}
}

func TestLMTPUndecidedReplyKeepsThePrefix(t *testing.T) {
	recipients := []string{"one@example.test", "two@example.test", "three@example.test"}
	for _, op := range finalOps() {
		if !op.lmtp {
			continue
		}
		t.Run(op.command, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(true, op.extensions, recipients...)
				op.receive(p)
				p.send("550 no\r\n", "354 again\r\n")
			})
			defer done()
			c := openScriptedTransaction(t, raw, true, recipients...)
			got, err := op.send(testContext(t), c)
			if len(got) != 1 || got[0].Recipient != recipients[0] || got[0].Code != 550 {
				t.Errorf("result = %+v, want only the first recipient's 550", got)
			}
			requireUndecidedReply(t, err, op.command)
		})
	}
}

// Before the content is complete a 2yz accepts nothing.
func TestUnexpected2yzBeforeCompletionIsAnError(t *testing.T) {
	t.Run("DATA command", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, nil, "one@example.test")
			p.expect("DATA")
			p.send("250 ok\r\n")
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		got, err := c.Data(testContext(t), strings.NewReader("body"), nil)
		if got != nil {
			t.Errorf("result = %+v, want nil", got)
		}
		requireFinalStatusKnown(t, err)
	})
	t.Run("non-LAST BDAT", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, chunking, "one@example.test")
			p.readThrough("BDAT 4\r\nabcd")
			p.send("252 hmm\r\n")
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		got, err := c.Data(testContext(t), strings.NewReader("abcdef"), &DataOptions{UseChunking: true, ChunkSize: 4})
		if got != nil {
			t.Errorf("result = %+v, want nil", got)
		}
		requireFinalStatusKnown(t, err)
	})
	t.Run("non-LAST BURL", func(t *testing.T) {
		raw, done := startScriptPeer(t, func(p *scriptPeer) {
			p.open(false, burlExtensions, "one@example.test")
			p.expect("BURL " + burlURL)
			p.send("252 hmm\r\n")
		})
		defer done()
		c := openScriptedTransaction(t, raw, false, "one@example.test")
		_, err := c.BURL(testContext(t), burlURL, &BURLOptions{})
		requireFinalStatusKnown(t, err)
		// The server fails the whole transaction (RFC 4468 §3.2).
		if _, err := c.BURL(testContext(t), burlURL, nil); err == nil || !strings.Contains(err.Error(), "Reset") {
			t.Errorf("BURL LAST after a refused BURL: %v; want a local error naming Reset", err)
		}
	})
}

// A source that fails with io.ErrUnexpectedEOF, a truncated file for example,
// must not be mistaken for one that ended: BDAT LAST would commit the half.
func TestBDATTruncatedSourceIsNotCompleted(t *testing.T) {
	for _, content := range []string{"", "ab", "abcd", "abcdef"} {
		t.Run(fmt.Sprintf("%d octets", len(content)), func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(false, chunking, "one@example.test")
				if len(content) >= 4 {
					p.readThrough("BDAT 4\r\nabcd")
					p.send("250 chunk ok\r\n")
				}
				// Nothing but the caller's RSET may follow.
				p.expect("RSET")
				p.send("250 reset\r\n")
			})
			defer done()
			c := openScriptedTransaction(t, raw, false, "one@example.test")
			source := io.MultiReader(strings.NewReader(content), &failingReader{io.ErrUnexpectedEOF})
			got, err := c.Data(testContext(t), source, &DataOptions{UseChunking: true, ChunkSize: 4})
			if got != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Data = %+v, %v; want nil and io.ErrUnexpectedEOF", got, err)
			}
			if errors.Is(err, ErrFinalStatusUnknown) {
				t.Errorf("%v carries ErrFinalStatusUnknown although no LAST chunk was sent", err)
			}
			if err := c.Reset(testContext(t), nil); err != nil {
				t.Errorf("RSET: %v", err)
			}
		})
	}
}

// RcptBatch documents that an error which is neither an *smtp.Error nor a
// context error means nothing was sent. An over-long command late in the
// batch used to be refused only after the ones before it had been written.
func TestRcptBatchLocalRefusalSendsNothing(t *testing.T) {
	long := smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{DSN: &smtp.DSNRcptOptions{OriginalType: "rfc822", Original: strings.Repeat("a", 70*1024)}}}
	unadvertised := smtp.RcptOptions{Extra: []smtp.Param{{Keyword: "X-NEW"}}}
	for name, bad := range map[string]Recipient{
		"over-long command":      {Address: "two@example.test", Options: &long},
		"unadvertised parameter": {Address: "two@example.test", Options: &unadvertised},
		"malformed path":         {Address: "two@example.test\r\nDATA"},
		"tab in path":            {Address: "two\t@example.test"},
		"DEL in path":            {Address: "two\x7f@example.test"},
		"empty path":             {},
	} {
		for _, extensions := range [][]string{{"DSN"}, {"DSN", "PIPELINING"}} {
			t.Run(fmt.Sprintf("%s, %v", name, extensions), func(t *testing.T) {
				raw, done := startScriptPeer(t, func(p *scriptPeer) {
					p.open(false, extensions)
					p.expect("RCPT TO:<one@example.test>")
					p.send("250 ok\r\n")
				})
				defer done()
				c := openScriptedTransaction(t, raw, false)
				result, err := c.RcptBatch(testContext(t), []Recipient{{Address: "one@example.test"}, bad}, nil)
				var smtpErr *smtp.Error
				if err == nil || result != nil || errors.As(err, &smtpErr) {
					t.Fatalf("RcptBatch = %+v, %v; want a local error", result, err)
				}
				// The transaction is untouched: the good recipient can be sent
				// now, and its RCPT is the first one the server sees.
				if err := c.Rcpt(testContext(t), "one@example.test", nil, nil); err != nil {
					t.Errorf("RCPT after a refused batch: %v", err)
				}
			})
		}
	}
}

// scriptedReader returns one step per Read call.
type scriptedReader struct {
	steps []readStep
}

type readStep struct {
	data string
	err  error
}

func (r *scriptedReader) Read(p []byte) (int, error) {
	if len(r.steps) == 0 {
		return 0, io.EOF
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	return copy(p, step.data), step.err
}

func TestBDATChunkFraming(t *testing.T) {
	broken := errors.New("disk error")
	for _, tc := range []struct {
		name  string
		steps []readStep
		want  []string // chunks as "BDAT …\r\n<octets>"
		err   error
	}{
		{"empty", nil, []string{"BDAT 0 LAST\r\n"}, nil},
		{"short, EOF separate", []readStep{{"ab", nil}}, []string{"BDAT 2 LAST\r\nab"}, nil},
		{"short, EOF with the bytes", []readStep{{"ab", io.EOF}}, []string{"BDAT 2 LAST\r\nab"}, nil},
		{"full chunk, EOF separate", []readStep{{"abcd", nil}}, []string{"BDAT 4\r\nabcd", "BDAT 0 LAST\r\n"}, nil},
		{"full chunk, EOF with the bytes", []readStep{{"abcd", io.EOF}}, []string{"BDAT 4 LAST\r\nabcd"}, nil},
		{"two chunks, EOF with the bytes", []readStep{{"abcd", nil}, {"ef", nil}, {"gh", io.EOF}}, []string{"BDAT 4\r\nabcd", "BDAT 4 LAST\r\nefgh"}, nil},
		{"one octet at a time", []readStep{{"a", nil}, {"b", nil}, {"", nil}, {"c", nil}, {"d", nil}, {"e", io.EOF}}, []string{"BDAT 4\r\nabcd", "BDAT 1 LAST\r\ne"}, nil},
		{"error with a full chunk", []readStep{{"abcd", broken}}, nil, broken},
		{"error with a short chunk", []readStep{{"abcd", nil}, {"ef", broken}}, []string{"BDAT 4\r\nabcd"}, broken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(false, chunking, "one@example.test")
				for _, chunk := range tc.want {
					got := make([]byte, len(chunk))
					if _, err := io.ReadFull(p.r, got); err != nil || string(got) != chunk {
						t.Errorf("server read %q, %v; want %q", got, err, chunk)
						return
					}
					p.send("250 ok\r\n")
				}
				p.expect("RSET")
				p.send("250 reset\r\n")
			})
			defer done()
			c := openScriptedTransaction(t, raw, false, "one@example.test")
			got, err := c.Data(testContext(t), &scriptedReader{tc.steps}, &DataOptions{UseChunking: true, ChunkSize: 4})
			if !errors.Is(err, tc.err) || (err == nil) != (len(got) == 1) {
				t.Errorf("Data = %+v, %v; want error %v", got, err, tc.err)
			}
			if err := c.Reset(testContext(t), nil); err != nil {
				t.Errorf("RSET: %v", err)
			}
		})
	}
}

// Content sent after part of a message would be appended to that part: the
// server would store "abcdWHOLE" and report success.
func TestFailedBDATNeedsReset(t *testing.T) {
	opts := &DataOptions{UseChunking: true, ChunkSize: 4}
	broken := errors.New("disk error")
	for _, tc := range []struct {
		name   string
		reply  string
		source io.Reader
	}{
		{"source fails after a chunk", "250 ok\r\n", &scriptedReader{[]readStep{{"abcd", nil}, {"", broken}}}},
		{"server refuses a chunk", "452 full\r\n", strings.NewReader("abcdef")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, done := startScriptPeer(t, func(p *scriptPeer) {
				p.open(false, []string{"CHUNKING", "BURL imap"}, "one@example.test")
				p.readThrough("BDAT 4\r\nabcd")
				p.send(tc.reply)
				p.expect("NOOP")
				p.send("250 alive\r\n")
				p.expect("RSET")
				p.send("250 reset\r\n")
				p.expect("MAIL FROM:<sender@example.test>")
				p.send("250 ok\r\n")
				p.expect("RCPT TO:<one@example.test>")
				p.send("250 ok\r\n")
				p.readThrough("BDAT 4\r\nWHOL")
				p.send("250 ok\r\n")
				p.readThrough("BDAT 1 LAST\r\nE")
				p.send("250 queued\r\n")
			})
			defer done()
			ctx := testContext(t)
			c := openScriptedTransaction(t, raw, false, "one@example.test")
			if _, err := c.Data(ctx, tc.source, opts); err == nil {
				t.Fatal("Data succeeded")
			}
			// All of these fail locally: the server's next line is the NOOP.
			_, chunked := c.Data(ctx, strings.NewReader("WHOLE"), opts)
			_, plain := c.Data(ctx, strings.NewReader("WHOLE"), nil)
			_, burl := c.BURL(ctx, burlURL, nil)
			for name, err := range map[string]error{
				"BDAT": chunked, "DATA": plain, "BURL": burl,
				"RCPT": c.Rcpt(ctx, "two@example.test", nil, nil),
				"MAIL": c.Mail(ctx, "sender@example.test", nil, nil),
			} {
				if err == nil || !strings.Contains(err.Error(), "Reset") {
					t.Errorf("%s after a failed transfer: %v; want a local error naming Reset", name, err)
				}
			}
			if err := c.Noop(ctx, nil); err != nil {
				t.Errorf("NOOP: %v", err)
			}
			if err := c.Reset(ctx, nil); err != nil {
				t.Fatalf("RSET: %v", err)
			}
			if err := c.Mail(ctx, "sender@example.test", nil, nil); err != nil {
				t.Fatal(err)
			}
			if err := c.Rcpt(ctx, "one@example.test", nil, nil); err != nil {
				t.Fatal(err)
			}
			if got, err := c.Data(ctx, strings.NewReader("WHOLE"), opts); err != nil || len(got) != 1 {
				t.Errorf("Data after Reset = %+v, %v", got, err)
			}
		})
	}
}

// Nothing was sent when the source fails before its first chunk is full, so
// the transaction is still clean and the caller may try again.
func TestBDATSourceFailureBeforeFirstChunkKeepsTransaction(t *testing.T) {
	raw, done := startScriptPeer(t, func(p *scriptPeer) {
		p.open(false, chunking, "one@example.test")
		p.readThrough("BDAT 2 LAST\r\nok")
		p.send("250 queued\r\n")
	})
	defer done()
	c := openScriptedTransaction(t, raw, false, "one@example.test")
	opts := &DataOptions{UseChunking: true, ChunkSize: 4}
	if _, err := c.Data(testContext(t), &scriptedReader{[]readStep{{"ab", errors.New("disk error")}}}, opts); err == nil {
		t.Fatal("Data succeeded")
	}
	if got, err := c.Data(testContext(t), strings.NewReader("ok"), opts); err != nil || len(got) != 1 {
		t.Errorf("second Data = %+v, %v", got, err)
	}
}
