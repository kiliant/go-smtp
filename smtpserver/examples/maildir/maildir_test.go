package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
	"github.com/kiliant/go-smtp/smtpserver"
	"github.com/kiliant/go-smtp/smtpserver/backendtest"
)

const (
	message = "Subject: maildir\r\n\r\n.leading dot\r\nbody\r\n"
	alice   = "alice@example.test"
	bob     = "bob@example.test"
)

// crashEnv makes the test binary serve one mailbox and die at a chosen moment.
const crashEnv = "MAILDIR_CRASH"

func TestMain(m *testing.M) {
	if directory := os.Getenv(crashEnv); directory != "" {
		serveUntilCrash(directory)
	}
	os.Exit(m.Run())
}

func serveUntilCrash(directory string) {
	store, err := newMaildir(map[string]string{alice: directory}, 0)
	if err != nil {
		panic(err)
	}
	store.afterMove = func() {
		self, _ := os.FindProcess(os.Getpid())
		_ = self.Kill()
		select {}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server, err := smtpserver.NewServer(&smtpserver.ServerOptions{Listener: listener, Backend: store.backend(), GreetingIdentity: "maildir.example.test"})
	if err != nil {
		panic(err)
	}
	fmt.Println(listener.Addr())
	panic(server.Serve(context.Background(), nil))
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// setup returns a store with two mailboxes and their directories.
func setup(t *testing.T, quota int64) (store *maildir, aliceDir, bobDir string) {
	t.Helper()
	root := t.TempDir()
	aliceDir, bobDir = filepath.Join(root, "alice"), filepath.Join(root, "bob")
	store, err := newMaildir(map[string]string{alice: aliceDir, "Bob@Example.Test": bobDir}, quota)
	if err != nil {
		t.Fatal(err)
	}
	return store, aliceDir, bobDir
}

func serve(t *testing.T, store *maildir, mode smtpserver.Mode) (*smtpserver.Server, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := smtpserver.NewServer(&smtpserver.ServerOptions{Listener: listener, Backend: store.backend(), Mode: mode, GreetingIdentity: "maildir.example.test"})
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
	return server, listener.Addr().String()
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

// send delivers text and returns the reply code of each recipient.
func send(t *testing.T, client *smtpclient.Client, text string, recipients ...string) []int {
	t.Helper()
	ctx := testContext(t)
	if err := client.Mail(ctx, "sender@example.test", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range recipients {
		if err := client.Rcpt(ctx, to, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	results, err := client.Data(ctx, strings.NewReader(text), nil)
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

// waitForReset returns once the files of a refused message are gone. Reset removes
// them after the reply, and the next command is answered after Reset.
func waitForReset(t *testing.T, client *smtpclient.Client) {
	t.Helper()
	if err := client.Noop(testContext(t), nil); err != nil {
		t.Fatal(err)
	}
}

// files returns the contents of one folder.
func files(t *testing.T, directory, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(directory, folder))
	if err != nil {
		t.Fatal(err)
	}
	var contents []string
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(directory, folder, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		contents = append(contents, string(data))
	}
	return contents
}

func wantFiles(t *testing.T, directory, folder string, want int) {
	t.Helper()
	if got := files(t, directory, folder); len(got) != want {
		t.Errorf("%s/%s has %d files, want %d", filepath.Base(directory), folder, len(got), want)
	}
}

var modes = []smtpserver.Mode{smtpserver.ModeSMTP, smtpserver.ModeLMTP}

func TestConformance(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			store, _, _ := setup(t, 0)
			backendtest.Run(testContext(t), t, store.backend(), &backendtest.Options{Mode: mode, Recipients: []string{alice, bob, alice}})
		})
	}
}

func TestDelivery(t *testing.T) {
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			store, aliceDir, bobDir := setup(t, 0)
			_, address := serve(t, store, mode)
			client := dial(t, address, mode)
			if codes := send(t, client, message, alice, "BOB@example.test", alice); !slices.Equal(codes, []int{250, 250, 250}) {
				t.Fatalf("codes %d", codes)
			}
			for _, directory := range []string{aliceDir, bobDir} {
				got := files(t, directory, "new")
				if len(got) != 1 {
					t.Fatalf("%d messages, want 1", len(got))
				}
				if !strings.HasPrefix(got[0], "Return-Path: <sender@example.test>\r\nReceived: ") || !strings.HasSuffix(got[0], "\r\n"+message) {
					t.Errorf("stored %q", got[0])
				}
				wantFiles(t, directory, "tmp", 0)
			}
		})
	}
}

func TestOnlyConfiguredMailboxes(t *testing.T) {
	store, aliceDir, _ := setup(t, 0)
	_, address := serve(t, store, smtpserver.ModeSMTP)
	client := dial(t, address, smtpserver.ModeSMTP)
	ctx := testContext(t)
	if err := client.Mail(ctx, "sender@example.test", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"carol@example.test", `"../alice"@example.test`, `"/etc/passwd"@example.test`, "alice@other.test"} {
		var refused *smtp.Error
		if err := client.Rcpt(ctx, to, nil, nil); !errors.As(err, &refused) || refused.Code != 550 {
			t.Errorf("RCPT %q: %v, want 550", to, err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(aliceDir))
	if err != nil || len(entries) != 2 {
		t.Errorf("directories %v, %v, want the two mailboxes", entries, err)
	}
}

func TestQuota(t *testing.T) {
	big := "Subject: big\r\n\r\n" + strings.Repeat(strings.Repeat("x", 70)+"\r\n", 40) // about 2900 bytes
	const quota = 4000
	t.Run("RCPT when full", func(t *testing.T) {
		store, aliceDir, _ := setup(t, quota)
		if err := os.WriteFile(filepath.Join(aliceDir, "cur", "old:2,S"), make([]byte, quota), 0o600); err != nil {
			t.Fatal(err)
		}
		_, address := serve(t, store, smtpserver.ModeSMTP)
		client := dial(t, address, smtpserver.ModeSMTP)
		if err := client.Mail(testContext(t), "", nil, nil); err != nil {
			t.Fatal(err)
		}
		var refused *smtp.Error
		if err := client.Rcpt(testContext(t), alice, nil, nil); !errors.As(err, &refused) || refused.Code != 452 {
			t.Errorf("RCPT: %v, want 452", err)
		}
		if err := client.Rcpt(testContext(t), bob, nil, nil); err != nil {
			t.Errorf("RCPT for the other mailbox: %v", err)
		}
	})
	t.Run("RCPT with declared size", func(t *testing.T) {
		store, _, _ := setup(t, quota)
		_, address := serve(t, store, smtpserver.ModeSMTP)
		client := dial(t, address, smtpserver.ModeSMTP)
		for size, accepted := range map[int64]bool{quota: true, quota + 1: false} {
			if err := client.Mail(testContext(t), "", &smtp.MailOptions{Transport: &smtp.TransportOptions{Size: &size}}, nil); err != nil {
				t.Fatal(err)
			}
			if err := client.Rcpt(testContext(t), alice, nil, nil); (err == nil) != accepted {
				t.Errorf("RCPT with SIZE=%d: %v", size, err)
			}
			if err := client.Reset(testContext(t), nil); err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, mode := range modes {
		t.Run("DATA, "+string(mode), func(t *testing.T) {
			store, aliceDir, bobDir := setup(t, quota)
			_, address := serve(t, store, mode)
			client := dial(t, address, mode)
			if codes := send(t, client, big, alice); !slices.Equal(codes, []int{250}) {
				t.Fatalf("first message: %d", codes)
			}
			codes := send(t, client, big, alice, bob)
			waitForReset(t, client)
			if mode == smtpserver.ModeLMTP {
				if !slices.Equal(codes, []int{552, 250}) {
					t.Errorf("codes %d, want 552 and 250", codes)
				}
				wantFiles(t, bobDir, "new", 1)
			} else {
				if !slices.Equal(codes, []int{552}) {
					t.Errorf("codes %d, want 552", codes)
				}
				wantFiles(t, bobDir, "new", 0)
			}
			wantFiles(t, aliceDir, "new", 1)
			wantFiles(t, aliceDir, "tmp", 0)
			wantFiles(t, bobDir, "tmp", 0)
		})
	}
	t.Run("many at once", func(t *testing.T) {
		store, aliceDir, _ := setup(t, quota)
		// Counting many files takes time, in which others could slip through.
		for i := range 500 {
			if err := os.WriteFile(filepath.Join(aliceDir, "cur", fmt.Sprint(i)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// The disk may sync one file at a time, so all are written before the
		// last step starts.
		start := make(chan struct{})
		var delivering sync.WaitGroup
		for range 8 {
			s := &session{maildir: store, mode: smtpserver.ModeSMTP, recipients: []recipient{{address: alice, directory: aliceDir}}}
			names, size, err := s.write(strings.NewReader(big))
			if err != nil {
				t.Fatal(err)
			}
			delivering.Add(1)
			go func() { defer delivering.Done(); <-start; s.deliver(names, size) }()
		}
		close(start)
		delivering.Wait()
		wantFiles(t, aliceDir, "new", 1)
	})
}

// TestStorageFailure makes one mailbox unwritable at the last step.
func TestStorageFailure(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			store, aliceDir, bobDir := setup(t, 0)
			if err := os.Chmod(filepath.Join(bobDir, "new"), 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(bobDir, "new"), 0o700) })
			_, address := serve(t, store, mode)
			client := dial(t, address, mode)
			codes := send(t, client, message, alice, bob)
			waitForReset(t, client)
			want, delivered := []int{451}, 0
			if mode == smtpserver.ModeLMTP {
				want, delivered = []int{250, 451}, 1
			}
			if !slices.Equal(codes, want) {
				t.Errorf("codes %d, want %d", codes, want)
			}
			// In SMTP mode alice's copy must go again: the client repeats the
			// message for both.
			wantFiles(t, aliceDir, "new", delivered)
			wantFiles(t, aliceDir, "tmp", 0)
			wantFiles(t, bobDir, "tmp", 0)
		})
	}
}

// startMessage opens a raw connection and sends half a message.
func startMessage(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	in := bufio.NewReader(conn)
	_, _ = in.ReadString('\n')
	for _, command := range []string{"HELO client.example.test", "MAIL FROM:<>", "RCPT TO:<" + alice + ">", "RCPT TO:<" + alice + ">", "DATA"} {
		_, _ = io.WriteString(conn, command+"\r\n")
		if line, err := in.ReadString('\n'); err != nil || line[0] > '3' {
			t.Fatalf("%s: %q, %v", command, line, err)
		}
	}
	_, _ = io.WriteString(conn, "Subject: half\r\n\r\nhalf a mess")
	return conn
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !condition(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

func TestLostClientLeavesNothing(t *testing.T) {
	store, aliceDir, _ := setup(t, 0)
	_, address := serve(t, store, smtpserver.ModeSMTP)
	conn := startMessage(t, address)
	eventually(t, "nothing was written", func() bool { return strings.Join(files(t, aliceDir, "tmp"), "") != "" })
	wantFiles(t, aliceDir, "tmp", 1) // although the mailbox was named twice
	_ = conn.Close()
	eventually(t, "the partial file stayed", func() bool { return len(files(t, aliceDir, "tmp")) == 0 })
	wantFiles(t, aliceDir, "new", 0)
}

// TestShutdownWaitsForTheDisk blocks a handler where a context cannot reach it.
func TestShutdownWaitsForTheDisk(t *testing.T) {
	store, aliceDir, _ := setup(t, 0)
	moved, release := make(chan struct{}), make(chan struct{})
	store.afterMove = func() { close(moved); <-release }
	server, address := serve(t, store, smtpserver.ModeSMTP)
	client := dial(t, address, smtpserver.ModeSMTP)
	codes := make(chan []int, 1)
	go func() { codes <- send(t, client, message, alice) }()
	<-moved
	stopped := make(chan error, 1)
	go func() { stopped <- server.Shutdown(testContext(t), nil) }()
	select {
	case err := <-stopped:
		t.Fatalf("Shutdown returned %v while a message was being stored", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if got := <-codes; !slices.Equal(got, []int{250}) {
		t.Errorf("codes %d, want 250: the message is stored", got)
	}
	if err := <-stopped; err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	wantFiles(t, aliceDir, "new", 1)
	wantFiles(t, aliceDir, "tmp", 0)
}

// TestCrash kills the process while a message is arriving, and again between the
// delivery and the reply.
func TestCrash(t *testing.T) {
	start := func(directory string) (*exec.Cmd, string) {
		command := exec.Command(os.Args[0])
		command.Env = append(os.Environ(), crashEnv+"="+directory)
		output, err := command.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = command.Process.Kill() })
		address, err := bufio.NewReader(output).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return command, strings.TrimSpace(address)
	}
	directory := filepath.Join(t.TempDir(), "alice")

	command, address := start(directory)
	startMessage(t, address)
	eventually(t, "nothing was written", func() bool { return len(files(t, directory, "tmp")) == 1 })
	_ = command.Process.Kill()
	_ = command.Wait()
	wantFiles(t, directory, "new", 0)
	wantFiles(t, directory, "tmp", 1)

	command, address = start(directory)
	wantFiles(t, directory, "tmp", 1) // not old enough to be certain
	client := dial(t, address, smtpserver.ModeSMTP)
	ctx := testContext(t)
	if err := client.Mail(ctx, "sender@example.test", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Rcpt(ctx, alice, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Data(ctx, strings.NewReader(message), nil); !errors.Is(err, smtpclient.ErrFinalStatusUnknown) {
		t.Errorf("Data: %v, want an unknown final status", err)
	}
	_ = command.Wait()
	if got := files(t, directory, "new"); len(got) != 1 || !strings.HasSuffix(got[0], message) {
		t.Errorf("after the crash: %q, want the complete message", got)
	}
}

func TestStartRemovesOldRemains(t *testing.T) {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, age := range map[string]time.Duration{"old": staleAfter + time.Hour, "young": time.Hour} {
		path := filepath.Join(directory, "tmp", name)
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		then := time.Now().Add(-age)
		if err := os.Chtimes(path, then, then); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := newMaildir(map[string]string{alice: directory}, 0); err != nil {
		t.Fatal(err)
	}
	if got := files(t, directory, "tmp"); !slices.Equal(got, []string{"young"}) {
		t.Errorf("tmp holds %q, want only the young file", got)
	}
}
