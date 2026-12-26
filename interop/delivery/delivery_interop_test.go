//go:build interop

// Package delivery drives smtpdeliver against real SMTP servers (T30). DNS is
// faked, SMTP is real: a scripted resolver hands out MX hosts and addresses,
// and the Dial hook maps each address to a running server's host port.
//
//	go test -count=1 -race -tags=interop ./interop/delivery
package delivery

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/interop/harness"
	_ "github.com/kiliant/go-smtp/interop/servers/exim"
	"github.com/kiliant/go-smtp/interop/servers/gosmtp"
	_ "github.com/kiliant/go-smtp/interop/servers/postfix"
	"github.com/kiliant/go-smtp/smtpdeliver"
	"github.com/kiliant/go-smtp/smtpserver"
	"github.com/kiliant/go-smtp/smtpserver/memory"
)

const (
	recipient = "interop@example.test"
	sender    = "sender@example.test"
)

// world is the fake DNS and network a scenario delivers through.
type world struct {
	security smtpdeliver.DNSSECStatus
	mx       []smtpdeliver.MX
	addrs    map[string][]netip.Addr
	txt      map[string][]string
	tlsa     map[string][]smtpdeliver.TLSA
	routes   map[netip.AddrPort]string // dial target → host:port of a real server
}

func newWorld(security smtpdeliver.DNSSECStatus) *world {
	return &world{security: security, addrs: map[string][]netip.Addr{}, txt: map[string][]string{}, tlsa: map[string][]smtpdeliver.TLSA{}, routes: map[netip.AddrPort]string{}}
}

// host publishes an MX host whose one address is served by real.
func (w *world) host(pref uint16, name, addr, real string) {
	w.mx = append(w.mx, smtpdeliver.MX{Host: name, Preference: pref})
	a := netip.MustParseAddr(addr)
	w.addrs[name] = []netip.Addr{a}
	if real != "" {
		w.routes[netip.AddrPortFrom(a, 25)] = real
	}
}

func (w *world) resolver() smtpdeliver.Resolver {
	return smtpdeliver.Resolver{
		LookupMX: func(ctx context.Context, req *smtpdeliver.LookupMXRequest) (smtpdeliver.MXLookup, error) {
			return smtpdeliver.MXLookup{State: smtpdeliver.LookupFound, Records: w.mx, Security: w.security}, nil
		},
		LookupIP: func(ctx context.Context, req *smtpdeliver.LookupIPRequest) (smtpdeliver.IPLookup, error) {
			a, ok := w.addrs[req.Name]
			if !ok {
				return smtpdeliver.IPLookup{State: smtpdeliver.LookupNotFound, Security: w.security}, nil
			}
			return smtpdeliver.IPLookup{State: smtpdeliver.LookupFound, Addresses: a, Security: w.security}, nil
		},
		LookupTXT: func(ctx context.Context, req *smtpdeliver.LookupTXTRequest) (smtpdeliver.TXTLookup, error) {
			r, ok := w.txt[req.Name]
			if !ok {
				return smtpdeliver.TXTLookup{State: smtpdeliver.LookupNotFound, Security: w.security}, nil
			}
			return smtpdeliver.TXTLookup{State: smtpdeliver.LookupFound, Records: r, Security: w.security}, nil
		},
		LookupTLSA: func(ctx context.Context, req *smtpdeliver.LookupTLSARequest) (smtpdeliver.TLSALookup, error) {
			r, ok := w.tlsa[req.Name]
			if !ok {
				return smtpdeliver.TLSALookup{State: smtpdeliver.LookupNotFound, Security: w.security}, nil
			}
			return smtpdeliver.TLSALookup{State: smtpdeliver.LookupFound, Records: r, Security: w.security}, nil
		},
	}
}

func (w *world) dial(ctx context.Context, req *smtpdeliver.DialRequest) (net.Conn, error) {
	real, ok := w.routes[req.Address]
	if !ok {
		return nil, fmt.Errorf("dial %s: connection refused", req.Address)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", real)
}

func message(subject string) smtpdeliver.MessageSource {
	body := "From: " + sender + "\r\nTo: " + recipient + "\r\nSubject: " + subject + "\r\n\r\nsmtpdeliver interop\r\n.\r\n..dot\r\n"
	return smtpdeliver.MessageSource{Open: func(context.Context, *smtpdeliver.OpenMessageOptions) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(body)), nil
	}}
}

func deliver(t *testing.T, ctx context.Context, opts *smtpdeliver.Options, subject string) smtpdeliver.DestinationResult {
	t.Helper()
	return deliverTo(t, ctx, opts, subject, sender, recipient)
}

func deliverTo(t *testing.T, ctx context.Context, opts *smtpdeliver.Options, subject, from string, rcpts ...string) smtpdeliver.DestinationResult {
	t.Helper()
	d, err := smtpdeliver.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	dest := smtpdeliver.Destination{Domain: "example.test"}
	for _, r := range rcpts {
		dest.Recipients = append(dest.Recipients, smtpdeliver.Recipient{Address: r})
	}
	res, err := d.Deliver(ctx, &smtpdeliver.Request{
		EnvelopeFrom: from,
		Message:      message(subject),
		Destinations: []smtpdeliver.Destination{dest},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Destinations[0]
}

// countSubject counts messages for recipient carrying subject.
func countSubject(t *testing.T, ctx context.Context, sink harness.Sink, subject string) int {
	t.Helper()
	msgs, err := sink.Fetch(ctx, recipient)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range msgs {
		// Maildir sinks store LF line endings; compare normalised.
		raw := strings.ReplaceAll(string(m.Raw), "\r\n", "\n")
		if strings.Contains(raw, "Subject: "+subject+"\n") {
			n++
		}
	}
	return n
}

// TestFailoverWithoutDuplicates routes through two MX hosts: the preferred
// one refuses connections, the second is the in-process go-smtp server.
// Exactly one copy must arrive (DELIVERY-DESIGN.md §7). No podman needed.
func TestFailoverWithoutDuplicates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	target, err := gosmtp.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Stop(context.Background())
	_ = target.Sink().Reset(ctx, recipient)

	w := newWorld(smtpdeliver.DNSSECInsecure)
	w.host(10, "down.example.test", "192.0.2.1", "")
	w.host(20, "up.example.test", "192.0.2.2", target.Addr())
	dr := deliver(t, ctx, &smtpdeliver.Options{Resolver: w.resolver(), Dial: w.dial, DisableLoopElimination: true}, "failover")

	out := dr.Recipients[0]
	if out.Disposition != smtpdeliver.DispositionDelivered || out.Attempt != 1 || len(dr.Attempts) != 2 {
		t.Fatalf("outcome = %+v, attempts = %+v", out, dr.Attempts)
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
	defer waitCancel()
	if _, err := harness.WaitForMessage(waitCtx, target.Sink(), recipient); err != nil {
		t.Fatal(err)
	}
	if n := countSubject(t, ctx, target.Sink(), "failover"); n != 1 {
		t.Errorf("go-smtp received %d copies, want exactly 1", n)
	}
}

// postfix starts the Postfix profile.
func postfix(t *testing.T, ctx context.Context) (addr string, sink harness.Sink) {
	t.Helper()
	return startProfile(t, ctx, "postfix")
}

// startProfile starts a registered server profile and asserts its claimed
// extensions. Without podman the test skips: the environment, not the code
// under test, is missing.
func startProfile(t *testing.T, ctx context.Context, name string) (addr string, sink harness.Sink) {
	t.Helper()
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman not available")
	}
	p, ok := harness.Lookup(name)
	if !ok {
		t.Fatalf("%s profile not registered", name)
	}
	h, err := harness.StartProfile(ctx, p)
	if err != nil {
		t.Fatalf("starting %s: %v", name, err)
	}
	t.Cleanup(func() { _ = h.Stop(context.Background()) })
	if res := harness.AssertProfile(ctx, harness.LoadConfig(), h, p); res.Outcome != harness.OutcomeOK {
		t.Fatalf("%s profile: %v", name, res)
	}
	addr, ok = h.HostAddr(25)
	if !ok {
		t.Fatalf("%s: no SMTP host port", name)
	}
	sink, err = h.NewSink(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = sink.Reset(ctx, recipient)
	return addr, sink
}

// requireCopies waits for want copies of subject and then watches a little
// longer, so that a late duplicate is seen too.
func requireCopies(t *testing.T, ctx context.Context, server string, sink harness.Sink, subject string, want int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for countSubject(t, ctx, sink, subject) < want && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	if n := countSubject(t, ctx, sink, subject); n != want {
		t.Errorf("%s holds %d copies of %q, want %d", server, n, subject, want)
	}
}

// startDeferring starts an in-process go-smtp server that answers 451 to
// deferred and accepts every other recipient.
func startDeferring(t *testing.T, ctx context.Context, deferred string) (addr string, stored func() []memory.Message) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New(nil)
	base := store.Backend()
	srv, err := smtpserver.NewServer(&smtpserver.ServerOptions{
		Listener:         ln,
		GreetingIdentity: "deferring.example.test",
		CommandTimeout:   10 * time.Second,
		DataTimeout:      30 * time.Second,
		Backend: &smtpserver.Backend{NewSession: func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
			session, err := base.NewSession(ctx, conn, opts)
			if err != nil {
				return nil, err
			}
			accept := session.Rcpt
			session.Rcpt = func(ctx context.Context, path string, params *smtp.RcptOptions, opts *smtpserver.RcptOptions) (*smtpserver.RcptResult, error) {
				if path == deferred {
					return nil, &smtp.Error{Code: 451, Text: "try again later"}
				}
				return accept(ctx, path, params, opts)
			}
			return session, nil
		}},
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(serveCtx, nil)
	}()
	t.Cleanup(func() {
		stopCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = srv.Shutdown(stopCtx, nil)
		cancel()
		<-done
	})
	return ln.Addr().String(), store.Messages
}

// TestTwoRealServers delivers through two independent MTAs and reads both
// stores back. The property under test is DELIVERY-DESIGN.md §7: every
// recipient gets exactly one copy, whichever MX took it.
//
// Exim verifies the sender and routes only the local part "interop", so these
// scenarios send from that mailbox.
func TestTwoRealServers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel) // not defer: the subtests outlive this function
	eximAddr, eximSink := startProfile(t, ctx, "exim")
	// Exim files both spellings in one mailbox and records which it was given.
	const other = "INTEROP@example.test"
	options := func(w *world) *smtpdeliver.Options {
		return &smtpdeliver.Options{Resolver: w.resolver(), Dial: w.dial, DANE: &smtpdeliver.DANEOptions{}, DisableLoopElimination: true}
	}

	t.Run("policy failure at Postfix, delivery to Exim", func(t *testing.T) {
		t.Parallel()
		postfixAddr, postfixSink := postfix(t, ctx)
		const subject = "failover postfix exim"
		w := newWorld(smtpdeliver.DNSSECSecure)
		w.host(10, "mx1.example.test", "192.0.2.30", postfixAddr)
		w.host(20, "mx2.example.test", "192.0.2.31", eximAddr)
		w.tlsa["_25._tcp.mx1.example.test"] = []smtpdeliver.TLSA{{Usage: 3, Selector: 1, MatchingType: 1, Association: make([]byte, 32)}}
		dr := deliverTo(t, ctx, options(w), subject, recipient, recipient)
		if out := dr.Recipients[0]; out.Disposition != smtpdeliver.DispositionDelivered || out.Attempt != 1 || len(dr.Attempts) != 2 {
			t.Fatalf("outcome = %+v, attempts = %+v", out, dr.Attempts)
		}
		requireCopies(t, ctx, "exim", eximSink, subject, 1)
		requireCopies(t, ctx, "postfix", postfixSink, subject, 0)
	})

	t.Run("mixed RCPT outcomes at Exim", func(t *testing.T) {
		t.Parallel()
		const subject = "mixed rcpt exim"
		w := newWorld(smtpdeliver.DNSSECInsecure)
		w.host(10, "mx1.example.test", "192.0.2.32", eximAddr)
		dr := deliverTo(t, ctx, options(w), subject, recipient, "a%b@example.test", recipient)
		refused, accepted := dr.Recipients[0], dr.Recipients[1]
		if refused.Disposition != smtpdeliver.DispositionPermanent || refused.Reply == nil || refused.Reply.Code != 550 || refused.Reply.Command != "RCPT" {
			t.Errorf("a%%b = %+v, want Exim's 550 to RCPT", refused)
		}
		if accepted.Disposition != smtpdeliver.DispositionDelivered {
			t.Errorf("interop = %+v, want delivered", accepted)
		}
		requireCopies(t, ctx, "exim", eximSink, subject, 1)
	})

	t.Run("recipient deferred by go-smtp goes to Exim alone", func(t *testing.T) {
		t.Parallel()
		const subject = "split go-smtp exim"
		firstAddr, stored := startDeferring(t, ctx, recipient)
		w := newWorld(smtpdeliver.DNSSECInsecure)
		w.host(10, "mx1.example.test", "192.0.2.33", firstAddr)
		w.host(20, "mx2.example.test", "192.0.2.34", eximAddr)
		dr := deliverTo(t, ctx, options(w), subject, recipient, recipient, other)
		for i, attempt := range []int{1, 0} {
			if out := dr.Recipients[i]; out.Disposition != smtpdeliver.DispositionDelivered || out.Attempt != attempt {
				t.Errorf("%s = %+v, want delivered by attempt %d", out.Address, out, attempt)
			}
		}
		requireCopies(t, ctx, "exim", eximSink, subject, 1)
		got := stored()
		if len(got) != 1 || len(got[0].Recipients) != 1 || got[0].Recipients[0] != other {
			t.Fatalf("go-smtp holds %+v, want one message for %s only", got, other)
		}
		// Exim must not have been offered the recipient go-smtp accepted.
		msgs, err := eximSink.Fetch(ctx, recipient)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range msgs {
			if raw := string(m.Raw); strings.Contains(raw, "Subject: "+subject) {
				head, _, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
				if !strings.Contains(head, recipient) || strings.Contains(head, other) {
					t.Errorf("exim's copy is not for %s alone:\n%s", recipient, head)
				}
			}
		}
	})
}

// probeCertificate performs STARTTLS by hand and returns the server's leaf.
func probeCertificate(t *testing.T, addr string) *x509.Certificate {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(conn)
	readReply := func() string {
		var last string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			last = l
			if len(l) < 4 || l[3] != '-' {
				return last
			}
		}
	}
	readReply()
	fmt.Fprintf(conn, "EHLO probe.example.test\r\n")
	readReply()
	fmt.Fprintf(conn, "STARTTLS\r\n")
	if l := readReply(); !strings.HasPrefix(l, "220") {
		t.Fatalf("STARTTLS refused: %q", l)
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- certificate probe only
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc.ConnectionState().PeerCertificates[0]
}

func tlsaEE(c *x509.Certificate) smtpdeliver.TLSA {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return smtpdeliver.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Association: sum[:]}
}

// TestDANEEEAgainstPostfix authenticates Postfix's real certificate with a
// DANE-EE(3) record computed from it, and refuses delivery when the record
// does not match (RFC 7672 §3.1.1, §3.2).
func TestDANEEEAgainstPostfix(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	addr, sink := postfix(t, ctx)
	leaf := probeCertificate(t, addr)

	for _, tc := range []struct {
		name      string
		record    smtpdeliver.TLSA
		delivered bool
	}{
		{"matching DANE-EE", tlsaEE(leaf), true},
		{"wrong DANE-EE", smtpdeliver.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Association: make([]byte, 32)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subject := "dane " + tc.name
			w := newWorld(smtpdeliver.DNSSECSecure)
			w.host(10, "mx.example.test", "192.0.2.10", addr)
			w.tlsa["_25._tcp.mx.example.test"] = []smtpdeliver.TLSA{tc.record}
			dr := deliver(t, ctx, &smtpdeliver.Options{Resolver: w.resolver(), Dial: w.dial, DANE: &smtpdeliver.DANEOptions{}, DisableLoopElimination: true}, subject)
			out := dr.Recipients[0]
			if tc.delivered {
				if out.Disposition != smtpdeliver.DispositionDelivered {
					t.Fatalf("outcome = %+v, attempts = %+v", out, dr.Attempts)
				}
				requireCopies(t, ctx, "postfix", sink, subject, 1)
				return
			}
			if out.Disposition != smtpdeliver.DispositionTemporary {
				t.Fatalf("outcome = %+v, want temporary: a failed DANE match must block delivery", out)
			}
			requireCopies(t, ctx, "postfix", sink, subject, 0)
		})
	}
}

// TestMTASTSEnforceAgainstPostfix applies an enforce policy whose mx pattern
// does or does not match the MX host, against Postfix's real certificate
// trusted as a root (RFC 8461 §4).
func TestMTASTSEnforceAgainstPostfix(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	addr, sink := postfix(t, ctx)
	leaf := probeCertificate(t, addr)
	names := leaf.DNSNames
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = []string{leaf.Subject.CommonName}
	}
	// Self-signed: the signature verifies under the certificate's own key. A
	// leaf need not be a CA for Verify to trust it when it is itself a root.
	selfSigned := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if len(names) == 0 || strings.HasPrefix(names[0], "*") || !selfSigned {
		t.Skipf("postfix certificate (names %v) is not a self-signed certificate for a usable host name", names)
	}
	mxName := strings.ToLower(names[0])
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	for _, tc := range []struct {
		name, mx, pattern string
		delivered         bool
	}{
		{"matching policy", mxName, mxName, true},
		{"policy for another MX", mxName, "other.invalid", false},
		{"certificate for another MX", "mx.example.test", "mx.example.test", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subject := "mta-sts " + tc.name
			policy := "version: STSv1\nmode: enforce\nmx: " + tc.pattern + "\nmax_age: 86400\n"
			client := policyClient(t, policy)
			w := newWorld(smtpdeliver.DNSSECInsecure)
			w.host(10, tc.mx, "192.0.2.20", addr)
			w.txt["_mta-sts.example.test"] = []string{"v=STSv1; id=interop1"}
			dr := deliver(t, ctx, &smtpdeliver.Options{
				Resolver:               w.resolver(),
				Dial:                   w.dial,
				MTASTS:                 &smtpdeliver.MTASTSOptions{Cache: smtpdeliver.NewMemoryPolicyCache(nil)},
				HTTPClient:             client,
				TLSConfig:              &tls.Config{RootCAs: roots},
				DisableLoopElimination: true,
			}, subject)
			out := dr.Recipients[0]
			if tc.delivered != (out.Disposition == smtpdeliver.DispositionDelivered) {
				t.Fatalf("outcome = %+v, attempts = %+v, policies = %+v", out, dr.Attempts, dr.Policies)
			}
			if !tc.delivered && out.Disposition != smtpdeliver.DispositionTemporary {
				t.Errorf("enforce failure = %s, want temporary (RFC 8461 §5)", out.Disposition)
			}
			want := 0
			if tc.delivered {
				want = 1
			}
			requireCopies(t, ctx, "postfix", sink, subject, want)
		})
	}
}

// policyClient serves policy as https://mta-sts.example.test/.well-known/mta-sts.txt
// from a local TLS server the returned client trusts.
func policyClient(t *testing.T, policy string) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, policy)
	}))
	t.Cleanup(srv.Close)
	// httptest's certificate is for example.com; the fetch names
	// mta-sts.example.test, so trust the test server's certificate for that
	// name explicitly.
	base := srv.Client().Transport.(*http.Transport).Clone()
	pool := base.TLSClientConfig.RootCAs
	base.TLSClientConfig = &tls.Config{
		RootCAs:    pool,
		ServerName: "example.com",
	}
	addr := srv.Listener.Addr().String()
	base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: base}
}
