package smtpserver

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
)

// TestDataNeedsAResult checks that nothing said about a message is not taken for
// accepting it.
func TestDataNeedsAResult(t *testing.T) {
	for name, result := range map[string]*DataResult{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			session := extensionTestSession()
			session.Data = func(_ context.Context, r io.Reader, _ *DataOptions) (*DataResult, error) {
				_, err := io.Copy(io.Discard, r)
				return result, err
			}
			log := &errorLog{}
			server := newRawTestServer(t, ModeSMTP, backendForSession(session), func(o *ServerOptions) { o.ErrorLog = log.record })
			server.wantCommand("EHLO client.example", 250)
			server.wantCommand("MAIL FROM:<sender@example.test>", 250)
			server.wantCommand("RCPT TO:<recipient@example.test>", 250)
			server.wantCommand("DATA", 354)
			server.wantCommand("text\r\n.", 451)
			if log.count(errBackendDataContract) != 1 {
				t.Error("not reported to ErrorLog")
			}
		})
	}
}

// TestVerifyAndExpandWithSMTPUTF8 covers the RFC 6531 section 3.7.4.2 parameter:
// it is not part of the address, and UTF-8 is sent only when it is given.
func TestVerifyAndExpandWithSMTPUTF8(t *testing.T) {
	var got string
	var utf8 bool
	reply := &SuccessReply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"<\u00fc@example.test>"}}
	session := extensionTestSession()
	session.Verify = func(_ context.Context, address string, opts *VerifyOptions) (*VerifyResult, error) {
		got, utf8 = address, opts.SMTPUTF8
		return &VerifyResult{Reply: reply}, nil
	}
	session.Expand = func(_ context.Context, list string, opts *ExpandOptions) (*ExpandResult, error) {
		got, utf8 = list, opts.SMTPUTF8
		return &ExpandResult{Reply: reply}, nil
	}
	const refused = "252 2.6.8 Showing the mailbox name requires SMTPUTF8"
	for _, command := range []string{"VRFY", "EXPN"} {
		for _, test := range []struct {
			hello, argument, value string
			utf8                   bool
			want                   string
		}{
			{"EHLO", "user", "user", false, refused},
			{"EHLO", "user SMTPUTF8", "user", true, "250 2.1.5 <\u00fc@example.test>"},
			{"EHLO", "Some User  smtputf8", "Some User", true, "250 2.1.5 <\u00fc@example.test>"},
			{"EHLO", "SMTPUTF8", "SMTPUTF8", false, refused},
			{"EHLO", "userSMTPUTF8", "userSMTPUTF8", false, refused},
			{"HELO", "user SMTPUTF8", "user SMTPUTF8", false, refused},
		} {
			log := &errorLog{}
			server := newRawTestServer(t, ModeSMTP, backendForSession(session), func(o *ServerOptions) { o.ErrorLog = log.record })
			server.wantCommand(test.hello+" client.example", 250)
			lines := server.replyLines(command + " " + test.argument)
			if len(lines) != 1 || lines[0] != test.want || got != test.value || utf8 != test.utf8 {
				t.Errorf("%s %q after %s: reply %q, value %q, SMTPUTF8 %t", command, test.argument, test.hello, lines, got, utf8)
			}
			if log.count(errSuccessReplyContract) != 0 {
				t.Errorf("%s %q: reported as a defect", command, test.argument)
			}
		}
	}
}

// TestForwardingAddressInUTF8 covers RFC 6531 section 3.7.4.1: codes 251 and 551
// may show a UTF-8 address after MAIL with SMTPUTF8, and must not otherwise. An
// address with replaced characters would be a valid wrong one.
func TestForwardingAddressInUTF8(t *testing.T) {
	const address = "<\u00fcser@example.net>"
	refusal := &smtp.Error{Code: 551, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 6}, Text: "User not local; please try " + address}
	forward := &SuccessReply{Code: 251, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"will forward to " + address}}
	other := &smtp.Error{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Text: "unbekannt: " + address}
	for name, test := range map[string]struct {
		err     error
		reply   *SuccessReply
		with    string // the reply when the client asked for UTF-8
		without string
	}{
		"551": {refusal, nil, "551 5.1.6 User not local; please try " + address, "550 5.6.8 User not local; showing the address requires SMTPUTF8"},
		"251": {nil, forward, "251 2.1.5 will forward to " + address, "250 2.1.5 Recipient OK"},
		"550": {other, nil, "550 5.1.1 unbekannt: <?ser@example.net>", "550 5.1.1 unbekannt: <?ser@example.net>"},
		"250": {nil, &SuccessReply{Code: 250, Lines: []string{"\u00fc"}}, "250 ?", "250 ?"},
	} {
		session := extensionTestSession()
		session.Rcpt = func(context.Context, string, *smtp.RcptOptions, *RcptOptions) (*RcptResult, error) {
			return &RcptResult{Reply: test.reply}, test.err
		}
		session.Data = func(_ context.Context, r io.Reader, _ *DataOptions) (*DataResult, error) {
			_, err := io.Copy(io.Discard, r)
			return &DataResult{Recipients: smtp.DataResult{{Code: 551, Enhanced: refusal.Enhanced, Text: refusal.Text}}}, err
		}
		server := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
		server.wantCommand("EHLO client.example", 250)
		for parameter, want := range map[string]string{" SMTPUTF8": test.with, "": test.without} {
			server.wantCommand("MAIL FROM:<sender@example.test>"+parameter, 250)
			if got := server.replyLines("RCPT TO:<recipient@example.test>"); len(got) != 1 || got[0] != want {
				t.Errorf("%s after MAIL%s: %q, want %q", name, parameter, got, want)
			}
			if name == "251" {
				server.wantCommand("DATA", 354)
				want := map[string]int{" SMTPUTF8": 551, "": 550}[parameter]
				server.wantCommand("text\r\n.", want)
			}
		}

	}
}

// TestLookupInUTF8 covers RFC 6531 section 3.7.4.2 for refusals. The text of a
// 553 is a list of possible addresses.
func TestLookupInUTF8(t *testing.T) {
	const address = "<\u00fcser@example.net>"
	const hidden = "550 5.6.8 Showing the mailbox name requires SMTPUTF8"
	for code, without := range map[int]string{551: hidden, 553: hidden, 450: "450 <?ser@example.net>"} {
		session := extensionTestSession()
		refusal := &smtp.Error{Code: code, Text: address}
		session.Verify = func(context.Context, string, *VerifyOptions) (*VerifyResult, error) { return nil, refusal }
		session.Expand = func(context.Context, string, *ExpandOptions) (*ExpandResult, error) { return nil, refusal }
		server := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
		server.wantCommand("EHLO client.example", 250)
		for _, command := range []string{"VRFY user", "EXPN user"} {
			with := fmt.Sprintf("%d %s", code, address)
			if got := server.replyLines(command + " SMTPUTF8"); len(got) != 1 || got[0] != with {
				t.Errorf("%s SMTPUTF8: %q, want %q", command, got, with)
			}
			if got := server.replyLines(command); len(got) != 1 || got[0] != without {
				t.Errorf("%s: %q, want %q", command, got, without)
			}
		}
	}
}

// TestETRNKeepsItsCode: 251 after ETRN means that nothing waits, and 250 that
// queuing has started (RFC 1985 section 5.1), so one must not become the other.
func TestETRNKeepsItsCode(t *testing.T) {
	session := extensionTestSession()
	session.ETRN = func(context.Context, string, *ETRNOptions) (*ETRNResult, error) {
		return &ETRNResult{Reply: &SuccessReply{Code: 251, Lines: []string{"nothing for \u00fc.example"}}}, nil
	}
	server := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
	server.wantCommand("EHLO client.example", 250)
	if got := server.replyLines("ETRN node.example"); len(got) != 1 || got[0] != "251 nothing for ?.example" {
		t.Errorf("ETRN: %q", got)
	}
}

// TestSessionIsReadOnce changes every kind of field after NewSession returned.
func TestSessionIsReadOnce(t *testing.T) {
	for _, limits := range []*smtp.Limits{nil, {RcptMax: 100}} {
		session := extensionTestSession()
		session.Limits = limits
		session.ParameterExtensions = []ParameterExtension{{Keyword: "X-FIRST"}}
		session.Mail = func(context.Context, string, *smtp.MailOptions, *MailOptions) (*MailResult, error) {
			session.Help = func(context.Context, string, *HelpOptions) (*HelpResult, error) { return nil, nil }
			session.ParameterExtensions[0].Keyword = "not valid"
			session.ParameterExtensions = append(session.ParameterExtensions, ParameterExtension{Keyword: "X-LATER"})
			return nil, nil
		}
		server := newRawTestServer(t, ModeSMTP, backendForSession(session), nil)
		server.wantCommand("EHLO client.example", 250)
		server.wantCommand("MAIL FROM:<sender@example.test>", 250)
		server.wantCommand("HELP", 502)
		_, text := server.command("EHLO client.example")
		if !strings.Contains(text, "X-FIRST") || strings.Contains(text, "X-LATER") || strings.Contains(text, "not valid") {
			t.Errorf("limits %v: EHLO after the change: %q", limits, text)
		}
	}
}

func TestUnknownAuthMechanismIsAConfigurationError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, name := range []string{"PLIAN", "SCRAM-SHA-512"} {
		for _, options := range []*ServerOptions{{AuthMechanismsBeforeTLS: []string{name}}, {AuthMechanismsAfterTLS: []string{"PLAIN", name}}} {
			options.Listener, options.Backend = listener, backendForSession(extensionTestSession())
			if _, err := NewServer(options); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s: %v, want an error naming it", name, err)
			}
		}
	}
	options := &ServerOptions{Listener: listener, Backend: backendForSession(extensionTestSession()), AuthMechanismsAfterTLS: []string{"plain", "Scram-Sha-256"}}
	if _, err := NewServer(options); err != nil {
		t.Errorf("known names in another case: %v", err)
	}
}

func TestETRNIsAdvertisedWhenAvailable(t *testing.T) {
	etrn := func(context.Context, string, *ETRNOptions) (*ETRNResult, error) { return nil, nil }
	for _, test := range []struct {
		mode    Mode
		hello   string
		handler func(context.Context, string, *ETRNOptions) (*ETRNResult, error)
		want    bool
	}{
		{ModeSMTP, "EHLO", etrn, true},
		{ModeSMTP, "EHLO", nil, false},
		{ModeLMTP, "LHLO", etrn, false},
	} {
		session := extensionTestSession()
		session.ETRN = test.handler
		server := newRawTestServer(t, test.mode, backendForSession(session), nil)
		if _, text := server.command(test.hello + " client.example"); strings.Contains(text, "ETRN") != test.want {
			t.Errorf("%s, handler %t: %q", test.mode, test.handler != nil, text)
		}
	}
}

// TestSCRAMFailureNeedsTheProof checks that only a client that knows the
// password learns that its account is disabled.
func TestSCRAMFailureNeedsTheProof(t *testing.T) {
	disabled := &AuthFailure{Err: &smtp.Error{Code: 535, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 13}, Text: "account disabled"}}
	salt := []byte("0123456789abcdef")
	salted, err := pbkdf2.Key(sha256.New, "secret", salt, 4096, sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	derive := func(label string) []byte {
		mac := hmac.New(sha256.New, salted)
		mac.Write([]byte(label))
		return mac.Sum(nil)
	}
	stored := sha256.Sum256(derive("Client Key"))
	for name, test := range map[string]struct {
		password string
		failure  *AuthFailure
		keys     bool
		want     string // empty means success
	}{
		"right password":           {"secret", nil, true, ""},
		"wrong password":           {"guess", nil, true, "Authentication credentials invalid"},
		"disabled, right password": {"secret", disabled, true, "account disabled"},
		"disabled, wrong password": {"guess", disabled, true, "Authentication credentials invalid"},
		"no such user":             {"guess", &AuthFailure{}, false, "Authentication credentials invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			commits := 0
			session := extensionTestSession()
			session.SCRAMCredentials = func(context.Context, *Credentials, *SCRAMOptions) (*SCRAMKeys, error) {
				keys := &SCRAMKeys{Result: AuthResult{Identity: "user", Failure: test.failure}}
				if test.keys {
					keys.Salt, keys.Iterations, keys.StoredKey, keys.ServerKey = salt, 4096, stored[:], derive("Server Key")
				}
				return keys, nil
			}
			session.CommitAuth = func(context.Context, *AuthResult, *CommitAuthOptions) { commits++ }
			listener, conn := newPipeListener()
			server, err := NewServer(&ServerOptions{Listener: listener, Backend: backendForSession(session), AuthMechanismsBeforeTLS: []string{"SCRAM-SHA-256"}})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- server.Serve(context.Background(), nil) }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			client, err := smtpclient.NewClient(ctx, conn, &smtpclient.ClientOptions{Identity: "client.example"})
			if err != nil {
				t.Fatal(err)
			}
			err = client.Auth(ctx, &smtpclient.AuthOptions{Username: "user", Password: test.password, AllowInsecureAuth: true})
			var refused *smtp.Error
			switch {
			case test.want == "":
				if err != nil || commits != 1 {
					t.Errorf("Auth: %v, %d commits", err, commits)
				}
			case !errors.As(err, &refused) || refused.Code != 535 || refused.Text != test.want || commits != 0:
				t.Errorf("Auth: %v, %d commits, want 535 %q", err, commits, test.want)
			}
			_ = client.Close()
			_ = server.Shutdown(ctx, nil)
			<-done
		})
	}
}
