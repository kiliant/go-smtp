// Package backendtest provides a reusable RFC 5321 SMTP and RFC 2033 LMTP
// conformance check for smtpserver backends. It drives only the backend
// contract; production command handling remains package smtpserver's
// responsibility.
package backendtest

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/internal/smtpwire"
	"github.com/kiliant/go-smtp/smtpserver"
)

// Options supplies one RFC 5321 SMTP or RFC 2033 LMTP transaction the backend
// is expected to accept. Nil selects deterministic defaults. Recipients retain
// order and duplicates so LMTP cardinality is checked exactly.
//
// Callers constructing an Options literal must use keyed fields.
type Options struct {
	// Mode selects SMTP or LMTP. Empty means SMTP.
	Mode smtpserver.Mode
	// ReversePath is the parsed MAIL FROM path used by the check. Empty selects
	// the default, so the null reverse-path cannot be checked here.
	ReversePath string
	// Recipients are parsed RCPT TO paths the backend is expected to accept.
	Recipients []string
	// Message is the transparent content passed to Session.Data.
	Message []byte

	_ struct{}
	_ notComparable
}

// Run checks RFC 5321 SMTP and RFC 2033 LMTP backend construction, required
// handlers, authentication field pairing, one complete transaction, result
// cardinality and order, every ResetReason and one unknown to the backend, and
// idempotent Close. It checks that every success reply can be sent, including
// those of the optional Verify, Expand, Help and ETRN handlers, which it calls
// once each when they are set; a refusal by one of those is not a defect. It
// reports each independent defect through t instead of stopping at the first.
//
// Run delivers a message and may start a queue run, so give it a backend that
// belongs to the test. A later version may check more of the contract.
func Run(ctx context.Context, t *testing.T, backend *smtpserver.Backend, opts *Options) {
	t.Helper()
	for _, problem := range check(ctx, backend, normalizedOptions(opts)) {
		t.Error(problem)
	}
}

// notComparable, as a blank field, makes a struct type that == does not accept.
// A comparable exported struct could never gain a slice, map or function field:
// a caller may already compare it or use it as a map key, so that addition
// would break them.
type notComparable [0]func()

type checkOptions struct {
	mode        smtpserver.Mode
	reversePath string
	recipients  []string
	message     []byte
}

func normalizedOptions(opts *Options) checkOptions {
	value := checkOptions{
		mode:        smtpserver.ModeSMTP,
		reversePath: "sender@example.test",
		recipients:  []string{"same@example.test", "same@example.test"},
		message:     []byte("Subject: backendtest\r\n\r\nbody\r\n"),
	}
	if opts == nil {
		return value
	}
	if opts.Mode != "" {
		value.mode = opts.Mode
	}
	if opts.ReversePath != "" {
		value.reversePath = opts.ReversePath
	}
	if opts.Recipients != nil {
		value.recipients = append([]string(nil), opts.Recipients...)
	}
	if opts.Message != nil {
		value.message = append([]byte(nil), opts.Message...)
	}
	return value
}

func check(ctx context.Context, backend *smtpserver.Backend, opts checkOptions) []string {
	var problems []string
	if ctx == nil {
		return []string{"backendtest: ctx is nil"}
	}
	if backend == nil || backend.NewSession == nil {
		return []string{"backendtest: Backend.NewSession is required"}
	}
	if opts.mode != smtpserver.ModeSMTP && opts.mode != smtpserver.ModeLMTP {
		return []string{fmt.Sprintf("backendtest: unsupported Mode %q", opts.mode)}
	}
	if len(opts.recipients) == 0 {
		return []string{"backendtest: at least one accepted recipient fixture is required"}
	}

	session, err := backend.NewSession(ctx, testConnInfo(opts.mode), nil)
	if err != nil {
		return []string{fmt.Sprintf("backendtest: NewSession: %v", err)}
	}
	problems = append(problems, inspectSession(session)...)
	if len(problems) != 0 {
		return problems
	}
	problems = append(problems, checkTransaction(ctx, session, opts)...)
	problems = append(problems, checkOptionalReplies(ctx, session, opts)...)
	problems = append(problems, checkCloseIdempotent(ctx, session)...)
	problems = append(problems, checkResetReasons(ctx, backend, opts)...)
	return problems
}

func inspectSession(session *smtpserver.Session) []string {
	if session == nil {
		return []string{"backendtest: NewSession returned a nil Session"}
	}
	var problems []string
	if session.Mail == nil {
		problems = append(problems, "backendtest: Session.Mail is required")
	}
	if session.Rcpt == nil {
		problems = append(problems, "backendtest: Session.Rcpt is required")
	}
	if session.Data == nil {
		problems = append(problems, "backendtest: Session.Data is required")
	}
	if session.Reset == nil {
		problems = append(problems, "backendtest: Session.Reset is required")
	}
	if session.Close == nil {
		problems = append(problems, "backendtest: Session.Close is required")
	}
	if (session.Authenticate != nil || session.ChallengeResponse != nil || session.SCRAMCredentials != nil) && session.CommitAuth == nil {
		problems = append(problems, "backendtest: Session.CommitAuth is required with authentication verification")
	}
	return problems
}

func checkTransaction(ctx context.Context, session *smtpserver.Session, opts checkOptions) []string {
	var problems []string
	mail, err := session.Mail(ctx, opts.reversePath, nil, nil)
	if err != nil {
		return []string{fmt.Sprintf("backendtest: Mail fixture was not accepted: %v", err)}
	}
	if mail != nil {
		problems = append(problems, inspectReply("Mail", mail.Reply)...)
	}
	for i, recipient := range opts.recipients {
		rcpt, err := session.Rcpt(ctx, recipient, nil, nil)
		if err != nil {
			return append(problems, fmt.Sprintf("backendtest: Rcpt fixture %d was not accepted: %v", i, err))
		}
		if rcpt != nil {
			problems = append(problems, inspectReply("Rcpt", rcpt.Reply)...)
		}
	}
	reader := &trackingReader{Reader: strings.NewReader(string(opts.message))}
	outcome, callErr := session.Data(ctx, reader, nil)
	var result smtp.DataResult
	if outcome != nil {
		result = outcome.Recipients
	}
	if !reader.exhausted {
		problems = append(problems, "backendtest: Session.Data did not consume the complete reader")
	}
	if callErr != nil && len(result) != 0 {
		problems = append(problems, "backendtest: Session.Data returned both a result and an error")
	} else if callErr != nil {
		problems = append(problems, fmt.Sprintf("backendtest: Data fixture failed without an authoritative outcome: %v", callErr))
	}
	want := 1
	if opts.mode == smtpserver.ModeLMTP {
		want = len(opts.recipients)
	}
	if len(result) != want {
		problems = append(problems, fmt.Sprintf("backendtest: Session.Data returned %d results, want %d", len(result), want))
	} else if opts.mode == smtpserver.ModeLMTP {
		for i, recipient := range opts.recipients {
			if result[i].Recipient != recipient {
				problems = append(problems, fmt.Sprintf("backendtest: LMTP result %d names %q, want %q", i, result[i].Recipient, recipient))
			}
		}
	}
	for i, item := range result {
		if class := item.Code / 100; class != 2 && class != 4 && class != 5 {
			problems = append(problems, fmt.Sprintf("backendtest: Data result %d has code %d, want 2yz, 4yz or 5yz", i, item.Code))
			continue
		}
		if item.Code/100 != item.Enhanced.Class && item.Enhanced.String() != "" {
			problems = append(problems, fmt.Sprintf("backendtest: Data result %d reply/enhanced classes disagree", i))
		}
	}
	if problem := callReset(ctx, session, smtpserver.ResetCompleted); problem != "" {
		problems = append(problems, problem)
	}
	return problems
}

// checkOptionalReplies calls each optional handler that answers a command with
// text. Whether the backend knows the fixture is its own business, so an error
// is fine; a success reply the framework cannot send is not.
func checkOptionalReplies(ctx context.Context, session *smtpserver.Session, opts checkOptions) []string {
	recipient := opts.recipients[0]
	_, domain, ok := strings.Cut(recipient, "@")
	if !ok {
		domain = "example.test"
	}
	var problems []string
	if session.Verify != nil {
		if result, err := session.Verify(ctx, recipient, nil); err == nil && result != nil {
			problems = append(problems, inspectReply("Verify", result.Reply)...)
		}
	}
	if session.Expand != nil {
		if result, err := session.Expand(ctx, recipient, nil); err == nil && result != nil {
			problems = append(problems, inspectReply("Expand", result.Reply)...)
		}
	}
	if session.Help != nil {
		if result, err := session.Help(ctx, "", nil); err == nil && result != nil {
			problems = append(problems, inspectReply("Help", result.Reply)...)
		}
	}
	if session.ETRN != nil {
		if result, err := session.ETRN(ctx, domain, nil); err == nil && result != nil {
			problems = append(problems, inspectReply("ETRN", result.Reply)...)
		}
	}
	return problems
}

// inspectReply applies the framework's own rule for a usable success reply.
func inspectReply(handler string, reply *smtpserver.SuccessReply) []string {
	if reply == nil {
		return nil
	}
	if reply.Code/100 != 2 {
		return []string{fmt.Sprintf("backendtest: Session.%s success reply has code %d, want 2yz", handler, reply.Code)}
	}
	if len(reply.Lines) == 0 {
		return []string{fmt.Sprintf("backendtest: Session.%s success reply has no line", handler)}
	}
	for i, line := range reply.Lines {
		if strings.IndexFunc(line, func(r rune) bool { return unicode.IsControl(r) && r != '\t' || r == utf8.RuneError }) >= 0 {
			return []string{fmt.Sprintf("backendtest: Session.%s success reply cannot be sent: control character or broken UTF-8 in line %d", handler, i+1)}
		}
	}
	var enhanced *smtpwire.EnhancedCode
	if reply.Enhanced.String() != "" {
		enhanced = &smtpwire.EnhancedCode{Class: reply.Enhanced.Class, Subject: reply.Enhanced.Subject, Detail: reply.Enhanced.Detail}
	}
	err := smtpwire.EncodeReply(io.Discard, smtpwire.Reply{Code: reply.Code, Lines: reply.Lines}, smtpwire.ReplyOptions{Enhanced: enhanced})
	if err != nil {
		return []string{fmt.Sprintf("backendtest: Session.%s success reply cannot be sent: %v", handler, err)}
	}
	return nil
}

func checkCloseIdempotent(ctx context.Context, session *smtpserver.Session) (problems []string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			problems = append(problems, fmt.Sprintf("backendtest: Session.Close is not idempotent: %v", recovered))
		}
	}()
	session.Close(ctx, nil)
	session.Close(ctx, nil)
	return problems
}

func checkResetReasons(ctx context.Context, backend *smtpserver.Backend, opts checkOptions) []string {
	reasons := []smtpserver.ResetReason{
		smtpserver.ResetExplicit,
		smtpserver.ResetNewMail,
		smtpserver.ResetCompleted,
		smtpserver.ResetFailed,
		smtpserver.ResetStartTLS,
		smtpserver.ResetSessionEnd,
		"backendtest-unknown-reason",
	}
	var problems []string
	for _, reason := range reasons {
		session, err := backend.NewSession(ctx, testConnInfo(opts.mode), nil)
		if err != nil {
			problems = append(problems, fmt.Sprintf("backendtest: NewSession for ResetReason(%q): %v", reason, err))
			continue
		}
		if fields := inspectSession(session); len(fields) != 0 {
			problems = append(problems, fields...)
			continue
		}
		if _, err := session.Mail(ctx, opts.reversePath, nil, nil); err != nil {
			problems = append(problems, fmt.Sprintf("backendtest: Mail before ResetReason(%q): %v", reason, err))
			session.Close(ctx, nil)
			continue
		}
		if problem := callReset(ctx, session, reason); problem != "" {
			problems = append(problems, problem)
		}
		session.Close(ctx, nil)
	}
	return problems
}

func callReset(ctx context.Context, session *smtpserver.Session, reason smtpserver.ResetReason) (problem string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			problem = fmt.Sprintf("backendtest: ResetReason(%q) panicked: %v", reason, recovered)
		}
	}()
	session.Reset(ctx, reason, nil)
	return ""
}

func testConnInfo(mode smtpserver.Mode) *smtpserver.ConnInfo {
	return &smtpserver.ConnInfo{
		Mode:       mode,
		LocalAddr:  testAddr("local"),
		RemoteAddr: testAddr("remote"),
		TLSState:   func() *tls.ConnectionState { return nil },
		HelloName:  func() string { return "client.example.test" },
	}
}

type trackingReader struct {
	io.Reader
	exhausted bool
}

func (r *trackingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.exhausted = true
	}
	return n, err
}

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }
