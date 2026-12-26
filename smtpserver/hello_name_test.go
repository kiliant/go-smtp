package smtpserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"slices"
	"sync"
	"testing"

	"github.com/kiliant/go-smtp"
)

// TestHelloName reads ConnInfo.HelloName at every point where its value
// changes. The backend keeps the ConnInfo it got before the greeting.
func TestHelloName(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	backend := &Backend{NewSession: func(_ context.Context, info *ConnInfo, _ *NewSessionOptions) (*Session, error) {
		record := func(event string) {
			mu.Lock()
			defer mu.Unlock()
			seen = append(seen, event+" "+info.HelloName())
		}
		record("new")
		session := extensionTestSession()
		session.Mail = func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) {
			record("mail")
			return nil, nil
		}
		session.Reset = func(_ context.Context, reason ResetReason, _ *ResetOptions) { record(string(reason)) }
		return session, nil
	}}
	serverTLS, clientTLS := testTLSConfigs(t)
	harness := newRawTestServer(t, ModeSMTP, backend, func(opts *ServerOptions) { opts.TLSConfig = serverTLS })
	harness.wantCommand("HELO first.example", 250)
	harness.wantCommand("MAIL FROM:<sender@example.test>", 250)
	harness.wantCommand("RSET", 250)
	harness.wantCommand("EHLO [192.0.2.1]", 250)
	harness.wantCommand("MAIL FROM:<sender@example.test>", 250)
	harness.wantCommand("RSET", 250)
	// A refused greeting changes nothing.
	harness.wantCommand("EHLO", 501)
	harness.wantCommand("MAIL FROM:<sender@example.test>", 250)
	harness.wantCommand("RSET", 250)
	harness.wantCommand("STARTTLS", 220)
	secure := tls.Client(harness.conn, clientTLS)
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	harness.conn, harness.reader = secure, bufio.NewReader(secure)
	harness.wantCommand("EHLO second.example", 250)
	harness.wantCommand("MAIL FROM:<sender@example.test>", 250)

	want := []string{
		"new ",
		"mail first.example", "explicit first.example",
		"mail [192.0.2.1]", "explicit [192.0.2.1]",
		"mail [192.0.2.1]", "explicit [192.0.2.1]",
		"starttls ",
		"mail second.example",
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(seen, want) {
		t.Errorf("names = %q\nwant    %q", seen, want)
	}
}
