package smtpserver

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/kiliant/go-smtp"
)

func TestValidateConstructionReportsEveryProblem(t *testing.T) {
	listener := &stubListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 25}}
	err := validateConstruction(constructionConfig{
		listener: listener,
		mode:     modeLMTP,
		chunking: true,
	})
	if err == nil {
		t.Fatal("invalid construction succeeded")
	}
	for _, problem := range []string{
		"Backend.NewSession",
		"LMTP",
		"MaxSpoolBytes",
		"MaxSpoolMemoryBytes",
		"MaxTotalSpoolBytes",
		"MaxTotalSpoolMemoryBytes",
		"MaxConcurrentSpools",
	} {
		if !strings.Contains(err.Error(), problem) {
			t.Errorf("error %q does not name %q", err, problem)
		}
	}
}

func TestValidateSessionReportsEveryMissingHandler(t *testing.T) {
	err := validateSession(&Session{Authenticate: func(context.Context, *Credentials, *AuthenticateOptions) (*AuthResult, error) {
		return nil, nil
	}})
	if err == nil {
		t.Fatal("invalid Session accepted")
	}
	for _, field := range []string{"Session.Mail", "Session.Rcpt", "Session.Data", "Session.Reset", "Session.Close", "Session.CommitAuth"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error %q does not name %s", err, field)
		}
	}
}

func TestValidateSessionAcceptsRequiredHandlers(t *testing.T) {
	session := &Session{
		Mail:  func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) { return nil, nil },
		Rcpt:  func(context.Context, string, *smtp.RcptOptions, *RcptOptions) (*RcptResult, error) { return nil, nil },
		Data:  func(context.Context, io.Reader, *DataOptions) (smtp.DataResult, error) { return nil, nil },
		Reset: func(context.Context, ResetReason, *ResetOptions) {},
		Close: func(context.Context, *CloseOptions) {},
	}
	if err := validateSession(session); err != nil {
		t.Fatal(err)
	}
}

func TestValidateConstructionRejectsBinaryMIMEWithoutChunking(t *testing.T) {
	listener := &stubListener{addr: testAddr("smtp")}
	err := validateConstruction(constructionConfig{
		listener:          listener,
		backendNewSession: true,
		binaryMIME:        true,
	})
	if err == nil || !strings.Contains(err.Error(), "BINARYMIME requires CHUNKING") {
		t.Fatalf("error = %v", err)
	}
}

func TestValidateConstructionAllowsOversubscribedSpoolProduct(t *testing.T) {
	listener := &stubListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2525}}
	config := validConstructionConfig(listener)
	config.chunking = true
	config.maxSpoolBytes = 1 << 20
	config.maxSpoolMemoryBytes = 1 << 16
	config.maxTotalSpoolBytes = 1 << 20
	config.maxTotalSpoolMemory = 1 << 16
	config.maxConcurrentSpools = 8
	config.maxConnections = 100
	err := validateConstruction(config)
	if err != nil {
		t.Fatalf("oversubscribed product rejected: %v", err)
	}
}

func TestValidateConstructionDoesNotRequireSpoolWhenChunkingDisabled(t *testing.T) {
	listener := &stubListener{addr: testAddr("smtp")}
	err := validateConstruction(validConstructionConfig(listener))
	if err != nil {
		t.Fatal(err)
	}
}

func validConstructionConfig(listener net.Listener) constructionConfig {
	return constructionConfig{
		listener:          listener,
		backendNewSession: true,
		greetingIdentity:  "smtp.example",
		commandTimeout:    defaultCommandTimeout,
		dataTimeout:       defaultDataTimeout,
		maxMessageBytes:   defaultMaxMessageBytes,
		maxRecipients:     defaultMaxRecipients,
	}
}

type stubListener struct {
	addr net.Addr
}

func (l *stubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *stubListener) Close() error              { return nil }
func (l *stubListener) Addr() net.Addr            { return l.addr }

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }
