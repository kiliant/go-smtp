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

	"github.com/kiliant/go-smtp/interop/harness"
	"github.com/kiliant/go-smtp/interop/servers/gosmtp"
	_ "github.com/kiliant/go-smtp/interop/servers/postfix"
	"github.com/kiliant/go-smtp/smtpdeliver"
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
	d, err := smtpdeliver.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	res, err := d.Deliver(ctx, &smtpdeliver.Request{
		EnvelopeFrom: sender,
		Message:      message(subject),
		Destinations: []smtpdeliver.Destination{{Domain: "example.test", Recipients: []smtpdeliver.Recipient{{Address: recipient}}}},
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

// postfix starts the Postfix profile. Without podman the test skips: the
// environment, not the code under test, is missing.
func postfix(t *testing.T, ctx context.Context) (addr string, sink harness.Sink) {
	t.Helper()
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman not available")
	}
	p, ok := harness.Lookup("postfix")
	if !ok {
		t.Fatal("postfix profile not registered")
	}
	h, err := harness.StartProfile(ctx, p)
	if err != nil {
		t.Fatalf("starting postfix: %v", err)
	}
	t.Cleanup(func() { _ = h.Stop(context.Background()) })
	if res := harness.AssertProfile(ctx, harness.LoadConfig(), h, p); res.Outcome != harness.OutcomeOK {
		t.Fatalf("postfix profile: %v", res)
	}
	addr, ok = h.HostAddr(25)
	if !ok {
		t.Fatal("postfix: no SMTP host port")
	}
	sink, err = h.NewSink(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = sink.Reset(ctx, recipient)
	return addr, sink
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
				waitCtx, waitCancel := context.WithTimeout(ctx, 30*time.Second)
				defer waitCancel()
				if _, err := harness.WaitForMessage(waitCtx, sink, recipient); err != nil {
					t.Fatal(err)
				}
				if n := countSubject(t, ctx, sink, subject); n != 1 {
					t.Errorf("postfix received %d copies, want 1", n)
				}
				return
			}
			if out.Disposition != smtpdeliver.DispositionTemporary {
				t.Fatalf("outcome = %+v, want temporary: a failed DANE match must block delivery", out)
			}
			time.Sleep(2 * time.Second)
			if n := countSubject(t, ctx, sink, subject); n != 0 {
				t.Errorf("postfix received %d copies despite a failed DANE match", n)
			}
		})
	}
}

// TestMTASTSEnforceAgainstPostfix applies an enforce policy whose mx pattern
// does or does not match the MX host, against Postfix's real certificate
// trusted as a root (RFC 8461 §4).
func TestMTASTSEnforceAgainstPostfix(t *testing.T) {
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
		name, pattern string
		delivered     bool
	}{
		{"matching policy", mxName, true},
		{"policy for another MX", "other.invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subject := "mta-sts " + tc.name
			policy := "version: STSv1\nmode: enforce\nmx: " + tc.pattern + "\nmax_age: 86400\n"
			client := policyClient(t, policy)
			w := newWorld(smtpdeliver.DNSSECInsecure)
			w.host(10, mxName, "192.0.2.20", addr)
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
			if tc.delivered {
				waitCtx, waitCancel := context.WithTimeout(ctx, 30*time.Second)
				defer waitCancel()
				if _, err := harness.WaitForMessage(waitCtx, sink, recipient); err != nil {
					t.Fatal(err)
				}
			}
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
