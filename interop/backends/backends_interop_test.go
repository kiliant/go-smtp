//go:build interop

package backends

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/interop/harness"
	"github.com/kiliant/go-smtp/smtpclient"
	"github.com/kiliant/go-smtp/smtpserver"
	"github.com/kiliant/go-smtp/smtpserver/memory"
)

const (
	// The same image as interop/servers/gosmtp.
	postfixImage = "docker.io/boky/postfix@sha256:aafc772384232497bed875e1eb66b4d3e54ba1ebc86e2e185a6dc1dbc48182ef"

	sender  = "sender@example.test"
	alice   = "alice@example.test"
	bob     = "bob@example.test"
	refused = "refused@example.test"

	body = "first line\r\n.\r\n..\r\nlast line\r\n"
)

var modes = []smtpserver.Mode{smtpserver.ModeSMTP, smtpserver.ModeLMTP}

func requirePodman(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman is not installed")
	}
}

// startExample builds an example command, runs it on all interfaces so that a
// container can reach it, and returns its port. At the end of the test it must
// stop by itself after SIGTERM.
func startExample(t *testing.T, name string, args ...string) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), name)
	build := exec.Command("go", "build", "-race", "-o", binary, "github.com/kiliant/go-smtp/smtpserver/examples/"+name)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", name, err, output)
	}
	command := exec.Command(binary, append([]string{"-listen", "0.0.0.0:0"}, args...)...)
	log := &lockedBuffer{}
	command.Stderr = log
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Signal(syscall.SIGTERM)
		kill := time.AfterFunc(20*time.Second, func() { _ = command.Process.Kill() })
		defer kill.Stop()
		if err := command.Wait(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if t.Failed() {
			t.Logf("%s log:\n%s", name, log)
		}
	})
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil {
		t.Fatalf("%s did not start: %v\n%s", name, err, log)
	}
	_, port, err := net.SplitHostPort(strings.TrimSpace(strings.TrimPrefix(line, "listening on ")))
	if err != nil {
		t.Fatalf("%s said %q", name, line)
	}
	return port
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// upstream is a memory server that refuses one recipient with two lines of text.
func upstream(t *testing.T, address string, mode smtpserver.Mode) (*memory.Sink, string) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	sink := memory.New(nil)
	backend := &smtpserver.Backend{NewSession: func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
		session, err := sink.Backend().NewSession(ctx, conn, opts)
		if err != nil {
			return nil, err
		}
		accept := session.Rcpt
		session.Rcpt = func(ctx context.Context, to string, params *smtp.RcptOptions, opts *smtpserver.RcptOptions) (*smtpserver.RcptResult, error) {
			if to == refused {
				return nil, &smtp.Error{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Text: "not welcome here\nsee https://help.example.test"}
			}
			return accept(ctx, to, params, opts)
		}
		return session, nil
	}}
	server, err := smtpserver.NewServer(&smtpserver.ServerOptions{Listener: listener, Backend: backend, Mode: mode, GreetingIdentity: "upstream.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = server.Serve(context.Background(), nil) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx, nil)
		<-served
	})
	return sink, listener.Addr().String()
}

// startPostfix starts a Postfix that hands all mail to port on the host.
func startPostfix(t *testing.T, ctx context.Context, name string, mode smtpserver.Mode, port string) *harness.Handle {
	t.Helper()
	env := map[string]string{
		"ALLOWED_SENDER_DOMAINS":               "example.test",
		"POSTFIX_myhostname":                   "postfix-sender.example.test",
		"POSTFIX_relayhost":                    "[host.containers.internal]:" + port,
		"POSTFIX_smtpd_recipient_restrictions": "permit_mynetworks,reject_unauth_destination",
		"POSTFIX_smtpd_relay_restrictions":     "permit_mynetworks,reject_unauth_destination",
		"POSTFIX_smtp_tls_security_level":      "none",
		"POSTFIX_inet_protocols":               "ipv4",
		// host.containers.internal may be in /etc/hosts only; see
		// interop/servers/gosmtp.
		"POSTFIX_smtp_host_lookup": "dns, native",
		"POSTFIX_lmtp_host_lookup": "dns, native",
	}
	if mode == smtpserver.ModeLMTP {
		env["POSTFIX_default_transport"] = "lmtp"
		env["POSTFIX_relay_transport"] = "lmtp"
	}
	handle, err := harness.Run(ctx, harness.RunConfig{Name: harness.ContainerName("backends-" + name), Image: postfixImage, Env: env, Ports: []int{25}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if t.Failed() {
			if logs, err := handle.Logs(ctx); err == nil {
				t.Logf("Postfix log:\n%s", logs)
			}
		}
		if err := handle.Stop(ctx); err != nil {
			t.Errorf("stopping Postfix: %v", err)
		}
	})
	return handle
}

// submit hands Postfix one message for all recipients.
func submit(t *testing.T, ctx context.Context, postfix *harness.Handle, subject string, recipients ...string) {
	t.Helper()
	address, ok := postfix.HostAddr(25)
	if !ok {
		t.Fatal("Postfix has no SMTP address")
	}
	client, err := harness.WaitForEHLO(ctx, address, &smtpclient.ClientOptions{Identity: "submit.example.test", GreetingTimeout: 3 * time.Second, MailTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Mail(ctx, sender, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range recipients {
		if err := client.Rcpt(ctx, to, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	text := "From: " + sender + "\r\nTo: undisclosed-recipients:;\r\nSubject: " + subject + "\r\n\r\n" + body
	if _, err := client.Data(ctx, strings.NewReader(text), nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Quit(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, ctx context.Context, what string, condition func() bool) {
	t.Helper()
	for !condition() {
		select {
		case <-ctx.Done():
			t.Fatalf("%s: %v", what, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func queue(ctx context.Context, postfix *harness.Handle) string {
	output, _ := postfix.Exec(ctx, "postqueue", "-p")
	return string(output)
}

func waitQueueEmpty(t *testing.T, ctx context.Context, postfix *harness.Handle) {
	t.Helper()
	eventually(t, ctx, "Postfix still has mail", func() bool { return strings.Contains(queue(ctx, postfix), "Mail queue is empty") })
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// TestRelay sends one message to an accepted and a refused recipient. The
// accepted copy arrives unchanged. The refusal, which has two lines, reaches the
// sender in Postfix's bounce, and that bounce travels through the relay with a
// null sender.
func TestRelay(t *testing.T) {
	requirePodman(t)
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			ctx := testContext(t)
			sink, address := upstream(t, "127.0.0.1:0", mode)
			args := []string{"-upstream", address}
			if mode == smtpserver.ModeLMTP {
				args = append(args, "-lmtp", "-upstream-lmtp")
			}
			postfix := startPostfix(t, ctx, "relay-"+string(mode), mode, startExample(t, "relay", args...))
			submit(t, ctx, postfix, "relay", alice, refused, bob)
			eventually(t, ctx, "message and bounce did not arrive", func() bool { return len(sink.Messages()) == 2 })
			waitQueueEmpty(t, ctx, postfix)
			for _, m := range sink.Messages() {
				switch m.ReversePath {
				case sender:
					if strings.Join(m.Recipients, " ") != alice+" "+bob || !bytes.HasSuffix(m.Data, []byte("\r\n\r\n"+body)) {
						t.Errorf("for %q: %q", m.Recipients, m.Data)
					}
				case "":
					if strings.Join(m.Recipients, " ") != sender || !bytes.Contains(m.Data, []byte("see https://help.example.test")) {
						t.Errorf("bounce for %q without the second line of the refusal: %q", m.Recipients, m.Data)
					}
				default:
					t.Errorf("message from %q", m.ReversePath)
				}
			}
			if n := len(sink.Messages()); n != 2 {
				t.Errorf("%d messages, want 2", n)
			}
		})
	}
}

// TestRelayWhileTheUpstreamIsDown checks that Postfix keeps the message and
// delivers it once when the upstream server is back.
func TestRelayWhileTheUpstreamIsDown(t *testing.T) {
	requirePodman(t)
	t.Parallel()
	ctx := testContext(t)
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	_ = reserved.Close()
	postfix := startPostfix(t, ctx, "relay-down", smtpserver.ModeSMTP, startExample(t, "relay", "-upstream", address))
	submit(t, ctx, postfix, "later", alice)
	eventually(t, ctx, "Postfix did not defer the message", func() bool {
		return strings.Contains(queue(ctx, postfix), "next server is not available")
	})
	sink, _ := upstream(t, address, smtpserver.ModeSMTP)
	if _, err := postfix.Exec(ctx, "postqueue", "-f"); err != nil {
		t.Fatal(err)
	}
	waitQueueEmpty(t, ctx, postfix)
	if n := len(sink.Messages()); n != 1 {
		t.Errorf("%d messages, want 1", n)
	}
}

// TestMaildir delivers to two mailboxes, one of them over quota.
func TestMaildir(t *testing.T) {
	requirePodman(t)
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			ctx := testContext(t)
			root := t.TempDir()
			directory := func(name string) string { return filepath.Join(root, name) }
			const quota = 100_000
			args := []string{"-quota", "100000"}
			for name, address := range map[string]string{"alice": alice, "bob": bob, "sender": sender} {
				args = append(args, "-mailbox", address+"="+directory(name))
			}
			if mode == smtpserver.ModeLMTP {
				args = append(args, "-lmtp")
			}
			if err := os.MkdirAll(filepath.Join(directory("bob"), "cur"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory("bob"), "cur", "1.old:2,S"), make([]byte, quota-100), 0o600); err != nil {
				t.Fatal(err)
			}
			postfix := startPostfix(t, ctx, "maildir-"+string(mode), mode, startExample(t, "maildir", args...))

			submit(t, ctx, postfix, "stored", alice)
			waitQueueEmpty(t, ctx, postfix)
			stored := messages(t, directory("alice"))
			if len(stored) != 1 || !strings.HasPrefix(stored[0], "Return-Path: <"+sender+">\r\n") || !strings.HasSuffix(stored[0], "\r\n\r\n"+body) {
				t.Fatalf("alice has %q", stored)
			}

			// Postfix declares the size, so bob's copy waits in the queue: the
			// mailbox may have room later. Alice's does not wait for it.
			submit(t, ctx, postfix, "over quota", alice, bob)
			eventually(t, ctx, "bob's message was not deferred", func() bool {
				return strings.Contains(queue(ctx, postfix), "mailbox full")
			})
			if n := len(messages(t, directory("alice"))); n != 2 {
				t.Errorf("alice has %d messages, want 2", n)
			}
			if err := os.Remove(filepath.Join(directory("bob"), "cur", "1.old:2,S")); err != nil {
				t.Fatal(err)
			}
			if _, err := postfix.Exec(ctx, "postqueue", "-f"); err != nil {
				t.Fatal(err)
			}
			waitQueueEmpty(t, ctx, postfix)
			for name, want := range map[string]int{"alice": 2, "bob": 1, "sender": 0} {
				if n := len(messages(t, directory(name))); n != want {
					t.Errorf("%s has %d messages, want %d", name, n, want)
				}
			}
		})
	}
}

// messages returns what a mail reader would find in a mailbox.
func messages(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(directory, "new"))
	if err != nil {
		t.Fatal(err)
	}
	var contents []string
	for _, entry := range entries {
		file, err := os.Open(filepath.Join(directory, "new", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		contents = append(contents, string(data))
	}
	return contents
}
