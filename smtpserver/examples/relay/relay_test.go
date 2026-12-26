package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
	"github.com/kiliant/go-smtp/smtpserver"
	"github.com/kiliant/go-smtp/smtpserver/backendtest"
	"github.com/kiliant/go-smtp/smtpserver/memory"
)

const message = "Subject: relay\r\n\r\n.leading dot\r\nbody\r\n"

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// serve starts a server for backend and returns its address.
func serve(t *testing.T, backend *smtpserver.Backend, mode smtpserver.Mode) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := smtpserver.NewServer(&smtpserver.ServerOptions{Listener: listener, Backend: backend, Mode: mode, GreetingIdentity: "relay.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(context.Background(), nil) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx, nil)
		<-done
	})
	return listener.Addr().String()
}

func relayTo(address string, lmtp bool) *smtpserver.Backend {
	return newBackend(&smtpclient.ClientOptions{Address: address, LMTP: lmtp, Identity: "relay.example.test"}, false)
}

func dial(t *testing.T, address string, mode smtpserver.Mode) *smtpclient.Client {
	t.Helper()
	client, err := smtpclient.Dial(testContext(t), &smtpclient.ClientOptions{Address: address, LMTP: mode == smtpserver.ModeLMTP, Identity: "client.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// begin sends MAIL and one RCPT for each recipient.
func begin(t *testing.T, client *smtpclient.Client, recipients ...string) {
	t.Helper()
	if err := client.Mail(testContext(t), "sender@example.test", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range recipients {
		if err := client.Rcpt(testContext(t), to, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// send transfers the message and returns the reply code for each recipient.
// smtpclient reports SMTP's one refusal as an error.
func send(t *testing.T, client *smtpclient.Client) []int {
	t.Helper()
	results, err := client.Data(testContext(t), strings.NewReader(message), nil)
	var refused *smtp.Error
	if errors.As(err, &refused) && len(results) == 0 {
		return []int{refused.Code}
	}
	if err != nil {
		t.Fatal(err)
	}
	var codes []int
	for _, result := range results {
		codes = append(codes, result.Code)
	}
	return codes
}

func wantReply(t *testing.T, what string, err error, code int, text string) {
	t.Helper()
	var reply *smtp.Error
	if !errors.As(err, &reply) || reply.Code != code || !strings.Contains(reply.Text, text) {
		t.Errorf("%s: %v, want %d %q", what, err, code, text)
	}
}

// upstream is a scripted server. The script maps a command verb to its reply;
// "." is the end of a message. An empty reply closes the connection. Verbs that
// are not in the script are accepted.
type upstream struct {
	address string
	script  map[string]string
	chunks  chan string // message lines as they arrive

	mu       sync.Mutex
	commands []string
}

func startUpstream(t *testing.T, script map[string]string) *upstream {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{address: listener.Addr().String(), script: script, chunks: make(chan string, 1000)}
	var running sync.WaitGroup
	running.Add(1)
	go func() {
		defer running.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			running.Add(1)
			go func() { defer running.Done(); u.talk(conn) }()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); running.Wait() })
	return u
}

func (u *upstream) talk(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	in := bufio.NewReader(conn)
	reply := func(verb, standard string) bool {
		text, scripted := u.script[verb]
		if !scripted {
			text = standard
		}
		_, _ = io.WriteString(conn, strings.ReplaceAll(text, "\n", "\r\n")+"\r\n")
		return text != ""
	}
	if !reply("greeting", "220 upstream") {
		return
	}
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			u.record("gone")
			return
		}
		line = strings.TrimRight(line, "\r\n")
		u.record(line)
		verb := strings.ToUpper(strings.Fields(line)[0])
		standard := "250 OK"
		if verb == "DATA" {
			standard = "354 go ahead"
		}
		if !reply(verb, standard) {
			return
		}
		if verb == "QUIT" {
			return
		}
		if verb == "DATA" && !strings.HasPrefix(u.script["DATA"], "4") && !strings.HasPrefix(u.script["DATA"], "5") {
			for {
				line, err := in.ReadString('\n')
				if err != nil {
					u.record("gone")
					return
				}
				if line == ".\r\n" {
					break
				}
				u.chunks <- line
			}
			u.record(".")
			if !reply(".", "250 queued") {
				return
			}
		}
	}
}

func (u *upstream) record(command string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.commands = append(u.commands, command)
}

func (u *upstream) saw(command string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.commands {
		if strings.HasPrefix(c, command) {
			return true
		}
	}
	return false
}

func (u *upstream) waitFor(t *testing.T, command string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !u.saw(command); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("upstream never saw %q, only %q", command, u.commands)
		}
	}
}

var modes = []smtpserver.Mode{smtpserver.ModeSMTP, smtpserver.ModeLMTP}

func TestConformance(t *testing.T) {
	for _, mode := range modes {
		for _, upstreamMode := range modes {
			t.Run(string(mode)+" to "+string(upstreamMode), func(t *testing.T) {
				address := serve(t, memory.New(nil).Backend(), upstreamMode)
				options := &backendtest.Options{Mode: mode}
				if mode == smtpserver.ModeSMTP && upstreamMode == smtpserver.ModeLMTP {
					options.Recipients = []string{"one@example.test"}
				}
				backendtest.Run(testContext(t), t, relayTo(address, upstreamMode == smtpserver.ModeLMTP), options)
			})
		}
	}
}

func TestRelaysTheMessageUnchanged(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			sink := memory.New(nil)
			client := dial(t, serve(t, relayTo(serve(t, sink.Backend(), mode), mode == smtpserver.ModeLMTP), mode), mode)
			for range 2 { // the second transaction reuses both connections
				begin(t, client, "one@example.test", "two@example.test", "one@example.test")
				results, err := client.Data(testContext(t), strings.NewReader(message), nil)
				if err != nil || len(results) != 3 || !results.AllAccepted() {
					t.Fatalf("results %+v, %v", results, err)
				}
			}
			stored := sink.Messages()
			if len(stored) != 2 {
				t.Fatalf("%d messages, want 2", len(stored))
			}
			for _, m := range stored {
				if m.ReversePath != "sender@example.test" || strings.Join(m.Recipients, " ") != "one@example.test two@example.test one@example.test" {
					t.Errorf("envelope %q %q", m.ReversePath, m.Recipients)
				}
				// One Received field from each server, then the original.
				if !bytes.HasSuffix(m.Data, []byte(message)) || bytes.Count(m.Data, []byte("Received: ")) != 2 {
					t.Errorf("message changed: %q", m.Data)
				}
			}
		})
	}
}

// TestStreamsWithoutBuffering sends the second half of a message only after the
// first has reached the upstream server.
func TestStreamsWithoutBuffering(t *testing.T) {
	u := startUpstream(t, nil)
	client := dial(t, serve(t, relayTo(u.address, false), smtpserver.ModeSMTP), smtpserver.ModeSMTP)
	begin(t, client, "one@example.test")
	reader, writer := io.Pipe()
	result := make(chan error, 1)
	go func() { _, err := client.Data(testContext(t), reader, nil); result <- err }()

	// More than all buffers on the way hold together would be needed without a
	// marker line; the padding pushes the marker through them.
	go func() {
		_, _ = io.WriteString(writer, "first half\r\n"+strings.Repeat(strings.Repeat("x", 70)+"\r\n", 4000))
	}()
	for deadline := time.After(10 * time.Second); ; {
		select {
		case line := <-u.chunks:
			if line != "first half\r\n" {
				continue
			}
		case <-deadline:
			t.Fatal("the first half did not arrive before the message was complete")
		}
		break
	}
	go func() {
		for range u.chunks {
		}
	}()
	t.Cleanup(func() { close(u.chunks) })
	if _, err := io.WriteString(writer, "second half\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestUpstreamRepliesReachTheClient(t *testing.T) {
	const multiline = "550-5.7.1 not welcome here,\n550 5.7.1 see https://example.test"
	for name, test := range map[string]struct {
		verb, reply string
		code        int
		text        string
	}{
		"sender refused":      {"MAIL", "550 5.7.1 no", 550, "no"},
		"sender, two lines":   {"MAIL", multiline, 550, "not welcome here,\n5.7.1 see https://example.test"},
		"recipient refused":   {"RCPT", "450 4.2.1 later", 450, "later"},
		"recipient, lines":    {"RCPT", multiline, 550, "see https"},
		"recipient, not text": {"RCPT", "550 5.1.1 unbekannt \x01\xfc", 550, "unbekannt ??"},
		"DATA refused":        {"DATA", "554 5.5.1 no", 554, "no"},
		"message refused":     {".", "552 5.3.4 too big", 552, "too big"},
		"message, two lines":  {".", multiline, 550, "see https"},
		"going down":          {"RCPT", "421 4.3.2 bye", 421, "next server is not available"},
		"going down at end":   {".", "421 4.3.2 bye", 451, "did not confirm"},
		"nonsense":            {"RCPT", "354 what", 421, "next server is not available"},
		"nonsense at end":     {".", "354 what", 451, "did not confirm"},
		"lost at end":         {".", "", 451, "did not confirm"},
	} {
		t.Run(name, func(t *testing.T) {
			u := startUpstream(t, map[string]string{test.verb: test.reply})
			client := dial(t, serve(t, relayTo(u.address, false), smtpserver.ModeSMTP), smtpserver.ModeSMTP)
			ctx := testContext(t)
			err := client.Mail(ctx, "sender@example.test", nil, nil)
			if test.verb != "MAIL" && err == nil {
				err = client.Rcpt(ctx, "one@example.test", nil, nil)
				if test.verb != "RCPT" && err == nil {
					var results smtp.DataResult
					if results, err = client.Data(ctx, strings.NewReader(message), nil); err == nil && len(results.Errors()) > 0 {
						err = results.Errors()[0]
					}
				}
			}
			wantReply(t, "reply", err, test.code, test.text)
		})
	}
}

func TestSessionGoesOnAfterARefusal(t *testing.T) {
	for _, verb := range []string{"MAIL", "RCPT", "DATA", "."} {
		t.Run(verb, func(t *testing.T) {
			u := startUpstream(t, map[string]string{verb: "550 5.7.1 no"})
			client := dial(t, serve(t, relayTo(u.address, false), smtpserver.ModeSMTP), smtpserver.ModeSMTP)
			ctx := testContext(t)
			for range 2 {
				if err := client.Mail(ctx, "sender@example.test", nil, nil); err != nil {
					wantReply(t, "MAIL", err, 550, "no")
					continue
				}
				if err := client.Rcpt(ctx, "one@example.test", nil, nil); err != nil {
					wantReply(t, "RCPT", err, 550, "no")
				} else if codes := send(t, client); len(codes) != 1 || codes[0] != 550 {
					t.Errorf("DATA: %d, want 550", codes)
				}
				if err := client.Reset(ctx, nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.Quit(ctx, nil); err != nil {
				t.Fatal(err)
			}
			u.waitFor(t, "QUIT")
		})
	}
}

// TestLMTPPassesOnEveryRecipientsResult includes an upstream connection lost
// between two results.
func TestLMTPPassesOnEveryRecipientsResult(t *testing.T) {
	for name, test := range map[string]struct {
		replies string
		codes   []int
	}{
		"different": {"250 ok\n552 5.2.2 full\n250 ok", []int{250, 552, 250}},
		"lost":      {"250 ok\n", []int{250, 451, 451}}, // an empty line is not a reply and ends the session
	} {
		t.Run(name, func(t *testing.T) {
			u := startUpstream(t, map[string]string{".": test.replies})
			client := dial(t, serve(t, relayTo(u.address, true), smtpserver.ModeLMTP), smtpserver.ModeLMTP)
			begin(t, client, "one@example.test", "two@example.test", "three@example.test")
			if codes := send(t, client); !slices.Equal(codes, test.codes) {
				t.Errorf("DATA: %d, want %d", codes, test.codes)
			}
		})
	}
}

func TestSMTPClientWithLMTPUpstreamSendsOneRecipient(t *testing.T) {
	u := startUpstream(t, map[string]string{".": "552 5.2.2 full"})
	client := dial(t, serve(t, relayTo(u.address, true), smtpserver.ModeSMTP), smtpserver.ModeSMTP)
	begin(t, client, "one@example.test")
	wantReply(t, "second RCPT", client.Rcpt(testContext(t), "two@example.test", nil, nil), 452, "one recipient")
	if codes := send(t, client); len(codes) != 1 || codes[0] != 552 {
		t.Fatalf("DATA: %d, want 552", codes)
	}
}

// TestClientLossDoesNotCompleteTheMessage breaks the client connection in the
// middle of the content.
func TestClientLossDoesNotCompleteTheMessage(t *testing.T) {
	u := startUpstream(t, nil)
	conn, err := net.Dial("tcp", serve(t, relayTo(u.address, false), smtpserver.ModeSMTP))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	in := bufio.NewReader(conn)
	_, _ = in.ReadString('\n')
	for _, command := range []string{"HELO client.example.test", "MAIL FROM:<sender@example.test>", "RCPT TO:<one@example.test>", "DATA"} {
		_, _ = io.WriteString(conn, command+"\r\n")
		if line, err := in.ReadString('\n'); err != nil || line[0] > '3' {
			t.Fatalf("%s: %q, %v", command, line, err)
		}
	}
	_, _ = io.WriteString(conn, "Subject: half\r\n\r\nhalf a mess")
	_ = conn.Close()
	u.waitFor(t, "gone")
	if u.saw(".") {
		t.Fatal("half a message was completed")
	}
}

func TestUnavailableUpstream(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unused := listener.Addr().String()
	_ = listener.Close()
	refusing := startUpstream(t, map[string]string{"greeting": "554 no"})
	for name, address := range map[string]string{"nobody listens": unused, "refuses": refusing.address} {
		t.Run(name, func(t *testing.T) {
			_, err := smtpclient.Dial(testContext(t), &smtpclient.ClientOptions{Address: serve(t, relayTo(address, false), smtpserver.ModeSMTP), Identity: "client.example.test"})
			wantReply(t, "greeting", err, 421, "next server is not available")
		})
	}
}

func TestVerifyNeitherConfirmsNorDenies(t *testing.T) {
	u := startUpstream(t, nil)
	conn, err := net.Dial("tcp", serve(t, relayTo(u.address, false), smtpserver.ModeSMTP))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "HELO client.example.test\r\nVRFY one@example.test\r\nQUIT\r\n")
	all, _ := io.ReadAll(conn)
	if !strings.Contains(string(all), "\r\n252 ") {
		t.Fatalf("dialogue %q, want a 252", all)
	}
}

// TestExtensionsTheUpstreamLacks covers parameters the framework offers, or the
// session would offer, although the next server cannot honour them.
func TestExtensionsTheUpstreamLacks(t *testing.T) {
	size := int64(100)
	dsn := &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{EnvelopeID: "id-1"}}}
	for name, test := range map[string]struct {
		ehlo    string
		options *smtp.MailOptions
		code    int
		sent    string
	}{
		"UTF-8 missing": {"250 upstream", &smtp.MailOptions{Transport: &smtp.TransportOptions{SMTPUTF8: true}}, 553, ""},
		"8-bit missing": {"250 upstream", &smtp.MailOptions{Transport: &smtp.TransportOptions{Body: smtp.BodyType8BitMIME}}, 554, ""},
		"SIZE missing":  {"250 upstream", &smtp.MailOptions{Transport: &smtp.TransportOptions{Size: &size}}, 0, "MAIL FROM:<sender@example.test>"},
		"SIZE":          {"250-upstream\n250 SIZE", &smtp.MailOptions{Transport: &smtp.TransportOptions{Size: &size}}, 0, "MAIL FROM:<sender@example.test> SIZE=100"},
		"UTF-8, 8-bit": {"250-upstream\n250-8BITMIME\n250 SMTPUTF8", &smtp.MailOptions{Transport: &smtp.TransportOptions{SMTPUTF8: true, Body: smtp.BodyType8BitMIME}}, 0,
			"MAIL FROM:<sender@example.test> BODY=8BITMIME SMTPUTF8"},
		"DSN": {"250-upstream\n250 DSN", dsn, 0, "MAIL FROM:<sender@example.test> ENVID=id-1"},
	} {
		t.Run(name, func(t *testing.T) {
			u := startUpstream(t, map[string]string{"EHLO": test.ehlo})
			client := dial(t, serve(t, relayTo(u.address, false), smtpserver.ModeSMTP), smtpserver.ModeSMTP)
			err := client.Mail(testContext(t), "sender@example.test", test.options, nil)
			if test.code != 0 {
				wantReply(t, "MAIL", err, test.code, "next server")
			} else if err != nil || !u.saw(test.sent) {
				t.Fatalf("MAIL: %v; upstream saw %q", err, u.commands)
			}
			if name != "DSN" {
				if _, offered := client.Extension(smtp.ExtDSN); offered {
					t.Error("DSN offered although the upstream server lacks it")
				}
			}
		})
	}
}
