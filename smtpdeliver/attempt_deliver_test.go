package smtpdeliver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
)

const testBody = "Subject: hi\r\n\r\nhello\r\n"

// engine is a Deliverer wired to a fake resolver and a fake network.
type engine struct {
	d     *Deliverer
	dns   *fakeResolver
	net   *network
	opens atomic.Int32
}

func newEngine(t *testing.T, mutate func(*Options)) *engine {
	t.Helper()
	e := &engine{dns: newFakeResolver(DNSSECInsecure), net: newNetwork()}
	opts := &Options{Resolver: e.dns.resolver(), Dial: e.net.dial, DisableLoopElimination: true, Identity: "sender.test"}
	if mutate != nil {
		mutate(opts)
	}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	e.d = d
	return e
}

// mx publishes domain's MX hosts, each with one address served by a peer.
func (e *engine) mx(domain string, hosts ...any) {
	answer := MXLookup{State: LookupFound, Security: DNSSECInsecure}
	for i := 0; i < len(hosts); i += 3 {
		name, addr := hosts[i+1].(string), hosts[i+2].(string)
		answer.Records = append(answer.Records, MX{Preference: uint16(hosts[i].(int)), Host: name})
		e.dns.setIP(name, found(addr), nil)
	}
	e.dns.setMX(domain, answer, nil)
}

func (e *engine) source(body string) MessageSource {
	return MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
		e.opens.Add(1)
		return io.NopCloser(strings.NewReader(body)), nil
	}}
}

func (e *engine) deliver(t *testing.T, ctx context.Context, rcpts ...string) (Result, error) {
	t.Helper()
	return e.d.Deliver(ctx, &Request{
		EnvelopeFrom: "sender@sender.test",
		Message:      e.source(testBody),
		Destinations: oneDestination("example.com", rcpts...),
	}, nil)
}

func dispositions(dr DestinationResult) string {
	var out []string
	for _, r := range dr.Recipients {
		out = append(out, string(r.Disposition))
	}
	return strings.Join(out, ",")
}

func TestDeliverDelivered(t *testing.T) {
	e := newEngine(t, nil)
	p := newFakePeer(t, "PIPELINING", "ENHANCEDSTATUSCODES")
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
	var events []Event
	e.d.trace = func(ev Event) { events = append(events, ev) }

	res, err := e.deliver(t, context.Background(), "a@example.com", "b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if dispositions(dr) != "delivered,delivered" || len(dr.Attempts) != 1 || dr.Attempts[0].Stage != StageComplete || dr.Attempts[0].Cause != nil {
		t.Fatalf("result = %+v", dr)
	}
	out := dr.Recipients[0]
	if out.Reply == nil || out.Reply.Code != 250 || !strings.Contains(out.Reply.Text, "queued as Q1") || out.Status.Raw != "2.0.0" || out.Attempt != 0 {
		t.Errorf("outcome = %+v; the positive reply carries the queue id and must be kept", out)
	}
	got := p.delivered()
	if len(got) != 1 || len(got[0].rcpts) != 2 || got[0].body != testBody {
		t.Errorf("server received %+v; want one copy for both recipients (RFC 5321 §4.5.4.1)", got)
	}
	if e.opens.Load() != 1 {
		t.Errorf("Open called %d times", e.opens.Load())
	}
	var sawAttempt bool
	for _, ev := range events {
		sawAttempt = sawAttempt || ev.Kind == EventAttempt
	}
	if !sawAttempt {
		t.Error("no EventAttempt traced")
	}
}

func TestDeliverClassification(t *testing.T) {
	cases := []struct {
		name  string
		setup func(e *engine, p1, p2 *fakePeer)
		rcpts []string
		want  string
		check func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer)
	}{
		{"permanent MAIL reply is final for everyone", func(e *engine, p1, p2 *fakePeer) {
			p1.mail = func(string) string { return "550 5.7.1 sender rejected" }
		}, []string{"a@example.com", "b@example.com"}, "permanent-failure,permanent-failure", func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer) {
			if r := dr.Recipients[0].Reply; r == nil || r.Command != "MAIL" || r.Code != 550 || r.Recipient != "a@example.com" {
				t.Errorf("reply = %+v", r)
			}
			if p2.sessionCount() != 0 {
				t.Error("a permanent MAIL reply moved on to another MX")
			}
		}},
		{"permanent RCPT is final for that recipient only", func(e *engine, p1, p2 *fakePeer) {
			p1.rcpt = func(a string) string {
				if a == "b@example.com" {
					return "550 5.1.1 no such user"
				}
				return "250 ok"
			}
		}, []string{"a@example.com", "b@example.com"}, "delivered,permanent-failure", nil},
		{"permanent DATA reply is final for every accepted recipient", func(e *engine, p1, p2 *fakePeer) {
			p1.data = func(string) string { return "554 5.6.0 content rejected" }
		}, []string{"a@example.com", "b@example.com"}, "permanent-failure,permanent-failure", func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer) {
			if p2.sessionCount() != 0 {
				t.Error("a permanent DATA reply moved on to another MX")
			}
		}},
		{"4yz MAIL fails over to the next MX", func(e *engine, p1, p2 *fakePeer) {
			p1.mail = func(string) string { return "451 4.3.0 try later" }
		}, []string{"a@example.com"}, "delivered", func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer) {
			if len(dr.Attempts) != 2 || dr.Recipients[0].Attempt != 1 {
				t.Errorf("attempts = %+v", dr.Attempts)
			}
		}},
		{"temporary everywhere: temporary with the last reply", func(e *engine, p1, p2 *fakePeer) {
			p1.rcpt = func(string) string { return "450 4.2.1 mailbox busy" }
			p2.rcpt = func(string) string { return "452 4.2.2 over quota" }
		}, []string{"a@example.com"}, "temporary-failure", func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer) {
			if r := dr.Recipients[0].Reply; r == nil || r.Code != 452 || dr.Recipients[0].Attempt != 1 {
				t.Errorf("outcome = %+v, want the last temporary reply", dr.Recipients[0])
			}
		}},
		{"mixed RCPT across MX hosts: no copy is sent twice", func(e *engine, p1, p2 *fakePeer) {
			p1.rcpt = func(a string) string {
				if a == "b@example.com" {
					return "451 4.3.0 later"
				}
				return "250 ok"
			}
		}, []string{"a@example.com", "b@example.com"}, "delivered,delivered", func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer) {
			d1, d2 := p1.delivered(), p2.delivered()
			if len(d1) != 1 || strings.Join(d1[0].rcpts, ",") != "a@example.com" {
				t.Errorf("MX1 received %+v", d1)
			}
			if len(d2) != 1 || strings.Join(d2[0].rcpts, ",") != "b@example.com" {
				t.Errorf("MX2 received %+v; a must not be re-sent", d2)
			}
		}},
		{"lost final reply is indeterminate and never retried", func(e *engine, p1, p2 *fakePeer) {
			p1.dropAfterDot = true
		}, []string{"a@example.com", "b@example.com"}, "indeterminate,indeterminate", func(t *testing.T, dr DestinationResult, p1, p2 *fakePeer) {
			if p2.sessionCount() != 0 {
				t.Error("an indeterminate recipient was offered to another MX: possible duplicate delivery")
			}
			if dr.Recipients[0].Cause == nil {
				t.Error("indeterminate outcome without its cause")
			}
		}},
		{"duplicate recipients keep separate outcomes", nil, []string{"a@example.com", "a@example.com"}, "delivered,delivered", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, nil)
			p1, p2 := newFakePeer(t, "PIPELINING", "ENHANCEDSTATUSCODES"), newFakePeer(t, "PIPELINING", "ENHANCEDSTATUSCODES")
			e.net.add("192.0.2.1", p1)
			e.net.add("192.0.2.2", p2)
			e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
			if tc.setup != nil {
				tc.setup(e, p1, p2)
			}
			res, err := e.deliver(t, context.Background(), tc.rcpts...)
			if err != nil {
				t.Fatal(err)
			}
			dr := res.Destinations[0]
			if got := dispositions(dr); got != tc.want {
				t.Fatalf("dispositions = %s, want %s (%+v)", got, tc.want, dr)
			}
			if tc.check != nil {
				tc.check(t, dr, p1, p2)
			}
		})
	}
}

func TestDeliverMixedRCPTOpensTwice(t *testing.T) {
	e := newEngine(t, nil)
	p1, p2 := newFakePeer(t), newFakePeer(t)
	p1.rcpt = func(a string) string {
		if a == "b@example.com" {
			return "451 later"
		}
		return "250 ok"
	}
	e.net.add("192.0.2.1", p1)
	e.net.add("192.0.2.2", p2)
	e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
	if _, err := e.deliver(t, context.Background(), "a@example.com", "b@example.com"); err != nil {
		t.Fatal(err)
	}
	if e.opens.Load() != 2 {
		t.Errorf("Open called %d times, want once per content transfer", e.opens.Load())
	}
}

func TestDeliverConnectionFailover(t *testing.T) {
	e := newEngine(t, nil)
	p2 := newFakePeer(t)
	e.net.add("192.0.2.2", p2) // 192.0.2.1 refuses
	e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if dispositions(dr) != "delivered" || len(dr.Attempts) != 2 || dr.Attempts[0].Stage != StageConnect || dr.Attempts[0].Cause == nil {
		t.Fatalf("result = %+v", dr)
	}
}

func TestDeliverRoutingOutcomes(t *testing.T) {
	e := newEngine(t, nil)
	e.dns.setMX("example.com", mxs(0, "."), nil)
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	out := res.Destinations[0].Recipients[0]
	if out.Disposition != DispositionPermanent || out.Status.Raw != "5.1.10" || out.Attempt != -1 || !errors.Is(out.Cause, errNullMX) {
		t.Errorf("null MX outcome = %+v", out)
	}
	if len(e.net.dialed()) != 0 {
		t.Error("dialled for a null-MX domain")
	}
}

func TestDeliverMTASTS(t *testing.T) {
	t.Run("enforce: an MX outside the policy is skipped; exhaustion stays temporary", func(t *testing.T) {
		cache := newScriptedCache()
		e := newEngine(t, func(o *Options) { o.MTASTS = &MTASTSOptions{Cache: cache.cache()} })
		e.d.mtasts.now = time.Now
		cache.put(t, "id1", "version: STSv1\nmode: enforce\nmx: good.example.com\nmax_age: 604800\n", time.Now().Add(-time.Hour))
		p := newFakePeer(t)
		e.net.add("192.0.2.1", p)
		e.mx("example.com", 10, "evil.example.com", "192.0.2.1")
		res, err := e.deliver(t, context.Background(), "a@example.com")
		if err != nil {
			t.Fatal(err)
		}
		dr := res.Destinations[0]
		if dispositions(dr) != "temporary-failure" || p.sessionCount() != 0 {
			t.Fatalf("result = %+v, sessions %d; RFC 8461 §5 makes enforce failures temporary", dr, p.sessionCount())
		}
		if len(dr.Attempts) != 1 || dr.Attempts[0].Stage != StageResolve || !errors.Is(dr.Attempts[0].Cause, errMTASTSMXMismatch) {
			t.Errorf("attempts = %+v", dr.Attempts)
		}
		if len(dr.Policies) != 1 || dr.Policies[0].Kind != PolicyMTASTS || !dr.Policies[0].Applied {
			t.Errorf("destination policies = %+v", dr.Policies)
		}
	})
	t.Run("cache load failure defers the destination before DNS", func(t *testing.T) {
		cache := newScriptedCache()
		cache.loadErr = errors.New("db down")
		e := newEngine(t, func(o *Options) { o.MTASTS = &MTASTSOptions{Cache: cache.cache()} })
		res, err := e.deliver(t, context.Background(), "a@example.com")
		if err != nil {
			t.Fatal(err)
		}
		out := res.Destinations[0].Recipients[0]
		if out.Disposition != DispositionTemporary || out.Status.Raw != "4.3.0" {
			t.Errorf("outcome = %+v", out)
		}
		for _, q := range e.dns.queried() {
			if strings.HasPrefix(q, "MX ") {
				t.Error("MX lookup ran although the policy cache was unreadable")
			}
		}
	})
}

func TestDeliverRequireTLS(t *testing.T) {
	reqTLS := &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{RequireTLS: true}}
	// A Web PKI-trusted certificate, so that only the property under test
	// can fail: REQUIRETLS demands an authenticated session.
	pki := newTestPKI(t)
	cert := pki.leaf(t, "mx.example.com", []string{"mx.example.com"}, false).tlsCert()
	trusted := func(o *Options) { o.TLSConfig = &tls.Config{RootCAs: pki.roots} }
	cases := []struct {
		name   string
		ext    []string
		cert   bool
		secure bool
		status string
	}{
		{"insecure MX without MTA-STS", []string{"STARTTLS", "REQUIRETLS"}, true, false, "5.7.10"},
		{"no STARTTLS", []string{"REQUIRETLS"}, false, true, "5.7.10"},
		{"TLS but no REQUIRETLS", []string{"STARTTLS"}, true, true, "5.7.30"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, trusted)
			p := newFakePeer(t, tc.ext...)
			if tc.cert {
				p.cert = &cert
			}
			e.net.add("192.0.2.1", p)
			e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
			if tc.secure {
				a := mxs(10, "mx.example.com")
				a.Security = DNSSECSecure
				e.dns.setMX("example.com", a, nil)
			}
			res, err := e.d.Deliver(context.Background(), &Request{EnvelopeFrom: "s@sender.test", MailOptions: reqTLS, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}, nil)
			if err != nil {
				t.Fatal(err)
			}
			out := res.Destinations[0].Recipients[0]
			if out.Disposition != DispositionPermanent || out.Status.Raw != tc.status {
				t.Errorf("outcome = %+v, want permanent %s (RFC 8689 §4.2.1)", out, tc.status)
			}
			if len(p.delivered()) != 0 {
				t.Error("a REQUIRETLS message was transmitted without meeting its requirements")
			}
		})
	}
	t.Run("requirements met: delivered with REQUIRETLS", func(t *testing.T) {
		e := newEngine(t, trusted)
		p := newFakePeer(t, "STARTTLS", "REQUIRETLS")
		p.cert = &cert
		e.net.add("192.0.2.1", p)
		e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
		a := mxs(10, "mx.example.com")
		a.Security = DNSSECSecure
		e.dns.setMX("example.com", a, nil)
		res, err := e.d.Deliver(context.Background(), &Request{MailOptions: reqTLS, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}, nil)
		if err != nil || dispositions(res.Destinations[0]) != "delivered" {
			t.Fatalf("result = %+v, %v", res, err)
		}
		var mail string
		for _, l := range p.received() {
			if strings.HasPrefix(l, "MAIL") {
				mail = l
			}
		}
		if !strings.Contains(mail, "REQUIRETLS") {
			t.Errorf("MAIL line %q lacks REQUIRETLS", mail)
		}
	})
	t.Run("a refused connection leaves the ordinary temporary outcome", func(t *testing.T) {
		e := newEngine(t, nil)
		a := mxs(10, "mx.example.com")
		a.Security = DNSSECSecure
		e.dns.setMX("example.com", a, nil)
		e.dns.setIP("mx.example.com", found("192.0.2.9"), nil)
		res, _ := e.d.Deliver(context.Background(), &Request{MailOptions: reqTLS, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}, nil)
		if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionTemporary {
			t.Errorf("outcome = %+v", out)
		}
	})
}

func TestDeliverOpportunisticTLS(t *testing.T) {
	e := newEngine(t, nil)
	p := newFakePeer(t, "STARTTLS")
	cert := selfSigned(t, "mx.example.com").tlsCert()
	p.cert = &cert
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil || dispositions(res.Destinations[0]) != "delivered" {
		t.Fatalf("result = %+v, %v; unauthenticated opportunistic TLS (RFC 7435) must deliver", res, err)
	}
	var sawSTARTTLS bool
	for _, l := range p.received() {
		sawSTARTTLS = sawSTARTTLS || l == "STARTTLS"
	}
	if !sawSTARTTLS {
		t.Error("STARTTLS was advertised but not used")
	}
}

func TestDeliverSIZEOnlyWhenAdvertised(t *testing.T) {
	size := int64(len(testBody))
	for _, ext := range [][]string{nil, {"SIZE 100000"}} {
		e := newEngine(t, nil)
		p := newFakePeer(t, ext...)
		e.net.add("192.0.2.1", p)
		e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
		src := e.source(testBody)
		src.Size = &size
		res, err := e.d.Deliver(context.Background(), &Request{Message: src, Destinations: oneDestination("example.com", "a@example.com")}, nil)
		if err != nil || dispositions(res.Destinations[0]) != "delivered" {
			t.Fatalf("ext %v: %+v, %v", ext, res, err)
		}
		var mail string
		for _, l := range p.received() {
			if strings.HasPrefix(l, "MAIL") {
				mail = l
			}
		}
		if want := len(ext) > 0; strings.Contains(mail, "SIZE=") != want {
			t.Errorf("ext %v: MAIL line %q, want SIZE sent %v (RFC 1870)", ext, mail, want)
		}
	}
}

func TestDeliverCallErrors(t *testing.T) {
	t.Run("cancelled before any work", func(t *testing.T) {
		e := newEngine(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := e.deliver(t, ctx, "a@example.com"); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("cancelled mid-destination: partial result, untouched recipients not attempted", func(t *testing.T) {
		e := newEngine(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := e.dns.resolver()
		lookupIP := r.LookupIP
		r.LookupIP = func(c context.Context, req *LookupIPRequest) (IPLookup, error) {
			cancel()
			return lookupIP(c, req)
		}
		e.d.resolver = r
		e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
		res, err := e.d.Deliver(ctx, &Request{Message: e.source(testBody), Destinations: append(oneDestination("example.com", "a@example.com"), oneDestination("example.org", "b@example.org")...)}, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		if len(res.Destinations) != 2 || dispositions(res.Destinations[0]) != "not-attempted" || dispositions(res.Destinations[1]) != "not-attempted" {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("message source failure", func(t *testing.T) {
		e := newEngine(t, nil)
		p := newFakePeer(t)
		e.net.add("192.0.2.1", p)
		e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
		srcErr := errors.New("spool unreadable")
		res, err := e.d.Deliver(context.Background(), &Request{Message: MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
			return nil, srcErr
		}}, Destinations: oneDestination("example.com", "a@example.com")}, nil)
		if !errors.Is(err, srcErr) || !errors.Is(err, errMessageSource) {
			t.Fatalf("err = %v", err)
		}
		if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionNotAttempted || len(p.delivered()) != 0 {
			t.Errorf("outcome = %+v", out)
		}
	})
	t.Run("message reader failure mid-content is a source failure, not a remote one", func(t *testing.T) {
		e := newEngine(t, nil)
		p := newFakePeer(t)
		e.net.add("192.0.2.1", p)
		e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
		srcErr := errors.New("disk read error")
		res, err := e.d.Deliver(context.Background(), &Request{Message: MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
			return io.NopCloser(io.MultiReader(strings.NewReader("partial"), &errReader{srcErr})), nil
		}}, Destinations: oneDestination("example.com", "a@example.com")}, nil)
		if !errors.Is(err, srcErr) {
			t.Fatalf("err = %v", err)
		}
		if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionNotAttempted {
			t.Errorf("outcome = %+v", out)
		}
	})
}

type errReader struct{ err error }

func (r *errReader) Read([]byte) (int, error) { return 0, r.err }

func TestDeliverMultipleDestinations(t *testing.T) {
	e := newEngine(t, nil)
	p := newFakePeer(t)
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
	e.dns.setMX("example.org", mxs(0, "."), nil)
	res, err := e.d.Deliver(context.Background(), &Request{Message: e.source(testBody), Destinations: append(oneDestination("example.org", "x@example.org"), oneDestination("example.com", "a@example.com")...)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Destinations) != 2 || res.Destinations[0].Domain != "example.org" || dispositions(res.Destinations[0]) != "permanent-failure" || dispositions(res.Destinations[1]) != "delivered" {
		t.Errorf("result = %+v; destinations are independent and in request order", res)
	}
}

func TestDeliverDoesNotLeakGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	func() {
		e := newEngine(t, nil)
		p := newFakePeer(t, "PIPELINING")
		e.net.add("192.0.2.1", p)
		e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
		for range 5 {
			if _, err := e.deliver(t, context.Background(), "a@example.com"); err != nil {
				t.Fatal(err)
			}
		}
		_ = p.ln.Close()
		p.wg.Wait()
	}()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		t.Errorf("goroutines: %d before, %d after", before, n)
	}
}

// TestApplyContentResultLMTPPrefix covers the LMTP row through the mapping
// function directly: no public route selects LMTP yet (T29 spec, S8), and a
// later route field would reach this same code.
func TestApplyContentResultLMTPPrefix(t *testing.T) {
	d, _ := New(&Options{DisableLoopElimination: true})
	in := attemptInput{recipients: []Recipient{{Address: "a@x"}, {Address: "b@x"}, {Address: "c@x"}}, indices: []int{0, 1, 2}}
	accepted := []int{0, 1, 2}
	unknown := &smtp.Error{Command: "DATA", Err: smtpclientUnknownForTest()}
	prefix := smtp.DataResult{{Recipient: "a@x", Command: "DATA", Code: 250}, {Recipient: "b@x", Command: "DATA", Code: 550}}
	out := d.applyContentResult(context.Background(), attemptOutcome{}, in, accepted, prefix, unknown)
	var got []string
	for _, dec := range out.decisions {
		got = append(got, string(dec.disposition))
	}
	if strings.Join(got, ",") != "delivered,permanent-failure,indeterminate" {
		t.Errorf("decisions = %v; the received prefix is authoritative and the rest is indeterminate", got)
	}

	coded := &smtp.Error{Command: "DATA", Code: 451, Text: "later"}
	out = d.applyContentResult(context.Background(), attemptOutcome{}, in, accepted, nil, coded)
	for _, dec := range out.decisions {
		if dec.disposition != DispositionTemporary || dec.reply == nil || dec.reply.Code != 451 || dec.reply.Recipient == "" {
			t.Errorf("coded 4yz decision = %+v", dec)
		}
	}
	transport := &smtp.Error{Command: "DATA", Err: io.ErrUnexpectedEOF}
	out = d.applyContentResult(context.Background(), attemptOutcome{}, in, accepted, nil, transport)
	for _, dec := range out.decisions {
		if dec.disposition != DispositionTemporary {
			t.Errorf("transport failure before completion = %+v, want temporary", dec)
		}
	}
}

func smtpclientUnknownForTest() error {
	return fmt.Errorf("lost: %w", smtpclient.ErrFinalStatusUnknown)
}

// A failed advertised STARTTLS is never followed by cleartext on the same
// address (DELIVERY-DESIGN.md §6). A 454 reply leaves the session usable, so
// this is the case where falling back would actually transmit.
func TestDeliverNoCleartextAfterFailedSTARTTLS(t *testing.T) {
	e := newEngine(t, nil)
	p := newFakePeer(t, "STARTTLS") // no certificate: STARTTLS answers 454
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if dispositions(dr) != "temporary-failure" || len(p.delivered()) != 0 {
		t.Fatalf("result = %+v, deliveries %d; the message went out in cleartext after STARTTLS failed", dr, len(p.delivered()))
	}
	if dr.Attempts[0].Stage != StageTLS {
		t.Errorf("stage = %s, want tls", dr.Attempts[0].Stage)
	}
}

func TestDeliverMandatoryDANEInsecureMX(t *testing.T) {
	e := newEngine(t, func(o *Options) { o.DANE = &DANEOptions{Mode: DANEMandatory} })
	p := newFakePeer(t)
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx.example.com", "192.0.2.1") // insecure answers
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if dispositions(dr) != "temporary-failure" || p.sessionCount() != 0 {
		t.Fatalf("result = %+v", dr)
	}
	if len(dr.Policies) != 1 || dr.Policies[0].Kind != PolicyDANE || !errors.Is(dr.Policies[0].Cause, errDANEInsecureMX) {
		t.Errorf("destination policies = %+v, want the mandatory-DANE failure recorded once", dr.Policies)
	}
}

// --- T29 review regressions -------------------------------------------------

func twoMX(t *testing.T, mutate func(*Options), ext ...string) (*engine, *fakePeer, *fakePeer) {
	t.Helper()
	e := newEngine(t, mutate)
	p1, p2 := newFakePeer(t, ext...), newFakePeer(t, ext...)
	e.net.add("192.0.2.1", p1)
	e.net.add("192.0.2.2", p2)
	e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
	return e, p1, p2
}

func countFor(ds []fakeDelivery, rcpt string) int {
	n := 0
	for _, d := range ds {
		for _, r := range d.rcpts {
			if r == rcpt {
				n++
			}
		}
	}
	return n
}

func TestReviewUnexpected2yzRcptNeverDuplicates(t *testing.T) {
	e, p1, p2 := twoMX(t, nil)
	p1.rcpt = func(a string) string {
		if a == "a@example.com" {
			return "252 2.1.5 cannot verify, will try"
		}
		return "250 ok"
	}
	res, err := e.deliver(t, context.Background(), "a@example.com", "b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(p1.delivered()) != 0 {
		t.Errorf("MX1 received content after an unaccountable 2yz RCPT: %+v", p1.delivered())
	}
	all := append(p1.delivered(), p2.delivered()...)
	for _, r := range []string{"a@example.com", "b@example.com"} {
		if n := countFor(all, r); n != 1 {
			t.Errorf("%s received %d copies, want exactly 1", r, n)
		}
	}
	for _, out := range res.Destinations[0].Recipients {
		if out.Disposition != DispositionDelivered || out.Reply == nil || out.Reply.Recipient != out.Address {
			t.Errorf("outcome %+v; a reply must belong to its own recipient", out)
		}
	}
}

func TestReviewMismatchedResultIsIndeterminate(t *testing.T) {
	d, _ := New(&Options{DisableLoopElimination: true})
	in := attemptInput{recipients: []Recipient{{Address: "a@x"}, {Address: "b@x"}}, indices: []int{0, 1}}
	out := d.applyContentResult(context.Background(), attemptOutcome{}, in, []int{0, 1}, smtp.DataResult{{Recipient: "b@x", Code: 250}}, nil)
	for _, dec := range out.decisions {
		if dec.disposition != DispositionIndeterminate {
			t.Errorf("decision %+v; an unmatched result must never become temporary or delivered", dec)
		}
	}
}

func TestReviewRequireTLSNotPermanentAfterAQualifyingCandidate(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "mx2.example.com", []string{"mx1.example.com", "mx2.example.com"}, false).tlsCert()
	e, p1, p2 := twoMX(t, func(o *Options) { o.TLSConfig = &tls.Config{RootCAs: pki.roots} }, "STARTTLS")
	p1.cert, p2.cert = &cert, &cert
	p2.ext = append(p2.ext, "REQUIRETLS")
	p2.dropOnDATA = true
	a := mxs(10, "mx1.example.com", 20, "mx2.example.com")
	a.Security = DNSSECSecure
	e.dns.setMX("example.com", a, nil)
	res, err := e.d.Deliver(context.Background(), &Request{MailOptions: &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{RequireTLS: true}}, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionTemporary {
		t.Errorf("outcome = %+v; MX2 met every REQUIRETLS requirement, so a transient fault there is not a permanent bounce", out)
	}
}

func TestReviewRequireTLS454IsNotPermanent(t *testing.T) {
	e, _, _ := twoMX(t, nil, "STARTTLS", "REQUIRETLS") // no certificate: STARTTLS answers 454
	a := mxs(10, "mx1.example.com", 20, "mx2.example.com")
	a.Security = DNSSECSecure
	e.dns.setMX("example.com", a, nil)
	res, _ := e.d.Deliver(context.Background(), &Request{MailOptions: &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{RequireTLS: true}}, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}, nil)
	if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionTemporary {
		t.Errorf("outcome = %+v; a 454 is a temporary condition, not proof the requirements cannot be met", out)
	}
}

func TestReviewAttemptCauseOnlyForNonReplyEndings(t *testing.T) {
	e, p1, _ := twoMX(t, nil)
	p1.data = func(string) string { return "554 5.6.0 rejected" }
	res, _ := e.deliver(t, context.Background(), "a@example.com")
	if at := res.Destinations[0].Attempts[0]; at.Stage != StageComplete || at.Cause != nil {
		t.Errorf("attempt = %+v; an attempt ending on a final reply has no Cause", at)
	}
	e2, q1, _ := twoMX(t, nil)
	q1.dropOnDATA = true
	res, _ = e2.deliver(t, context.Background(), "a@example.com")
	if at := res.Destinations[0].Attempts[0]; at.Stage != StageContent || at.Cause == nil {
		t.Errorf("attempt = %+v; a connection lost at DATA is a content-stage failure with a Cause", at)
	}
}

func TestReviewTransientMAILKeepsReplyAndStatus(t *testing.T) {
	e, p1, p2 := twoMX(t, nil, "ENHANCEDSTATUSCODES")
	p1.mail = func(string) string { return "451 4.3.0 try later" }
	p2.mail = func(string) string { return "451 4.3.0 try later" }
	res, _ := e.deliver(t, context.Background(), "a@example.com")
	out := res.Destinations[0].Recipients[0]
	if out.Disposition != DispositionTemporary || out.Reply == nil || out.Reply.Code != 451 || out.Reply.Command != "MAIL" || out.Status.Raw != "4.3.0" {
		t.Errorf("outcome = %+v; the 4yz that decided it must be kept for RFC 3464 reports", out)
	}
	if at := res.Destinations[0].Attempts[0]; at.Cause != nil {
		t.Errorf("attempt Cause = %v; it ended on a reply", at.Cause)
	}
}

func TestReviewCancelledBeforeWorkReturnsEveryRecipient(t *testing.T) {
	e := newEngine(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := e.d.Deliver(ctx, &Request{Message: e.source(testBody), Destinations: append(oneDestination("example.com", "a@example.com", "b@example.com"), oneDestination("example.org", "c@example.org")...)}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Destinations) != 2 || dispositions(res.Destinations[0]) != "not-attempted,not-attempted" || dispositions(res.Destinations[1]) != "not-attempted" {
		t.Errorf("result = %+v; a queue requeues exactly these recipients", res)
	}
}

func TestReviewRequestErrorsFailBeforeIO(t *testing.T) {
	cases := []struct {
		name string
		req  func(e *engine) *Request
	}{
		{"framing character in recipient", func(e *engine) *Request {
			return &Request{Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com", "b>@example.com")}
		}},
		{"line break in sender", func(e *engine) *Request {
			return &Request{EnvelopeFrom: "s@x\r\nRCPT TO:<evil@x>", Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}
		}},
		{"non-ASCII without SMTPUTF8", func(e *engine) *Request {
			return &Request{Message: e.source(testBody), Destinations: oneDestination("example.com", "jörg@example.com")}
		}},
		{"extra parameter keyword starting with '-'", func(e *engine) *Request {
			return &Request{Message: e.source(testBody), Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: &smtp.RcptOptions{Extra: []smtp.Param{{Keyword: "-X"}}}}}}}}
		}},
		{"malformed extra parameter", func(e *engine) *Request {
			return &Request{MailOptions: &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "X FOO"}}}, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, nil)
			if _, err := e.d.Deliver(context.Background(), tc.req(e), nil); err == nil {
				t.Fatal("Deliver accepted a request no SMTP command can carry")
			}
			if len(e.dns.queried()) != 0 || len(e.net.dialed()) != 0 {
				t.Error("I/O happened before the request was rejected")
			}
		})
	}
}

func TestReviewCapabilities(t *testing.T) {
	t.Run("DSN parameters are dropped for a server without DSN", func(t *testing.T) {
		e, p1, _ := twoMX(t, nil)
		res, err := e.d.Deliver(context.Background(), &Request{
			MailOptions:  &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{Return: smtp.DSNReturnHeaders}}},
			Message:      e.source(testBody),
			Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: &smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{DSN: &smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{smtp.DSNNotifyFailure}}}}}}}},
		}, nil)
		if err != nil || dispositions(res.Destinations[0]) != "delivered" {
			t.Fatalf("result = %+v, %v", res, err)
		}
		for _, l := range p1.received() {
			if strings.Contains(l, "NOTIFY=") || strings.Contains(l, "RET=") {
				t.Errorf("sent %q to a server without DSN", l)
			}
		}
	})
	for _, tc := range []struct {
		name      string
		transport *smtp.TransportOptions
		status    string
	}{
		{"SMTPUTF8 missing everywhere", &smtp.TransportOptions{SMTPUTF8: true}, "5.6.7"},
		{"8BITMIME missing everywhere", &smtp.TransportOptions{Body: smtp.BodyType8BitMIME}, "5.6.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, p1, p2 := twoMX(t, nil)
			res, err := e.d.Deliver(context.Background(), &Request{MailOptions: &smtp.MailOptions{Transport: tc.transport}, Message: e.source(testBody), Destinations: oneDestination("example.com", "a@example.com")}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionPermanent || out.Status.Raw != tc.status {
				t.Errorf("outcome = %+v; RFC 6531 §3.5 / RFC 6152 §3 make this undeliverable, not retryable forever", out)
			}
			if len(p1.delivered())+len(p2.delivered()) != 0 {
				t.Error("the message was sent to a server lacking a required extension")
			}
		})
	}
}

func TestReviewStopKeepsEarlierFailures(t *testing.T) {
	e, p1, _ := twoMX(t, nil)
	p1.rcpt = func(string) string { return "450 4.2.1 busy" }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dial := e.net.dial
	e.d.dial = func(c context.Context, req *DialRequest) (net.Conn, error) {
		if req.Address.Addr() == netip.MustParseAddr("192.0.2.2") {
			cancel()
			return nil, c.Err()
		}
		return dial(c, req)
	}
	res, err := e.deliver(t, ctx, "a@example.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionTemporary || out.Reply == nil || out.Reply.Code != 450 {
		t.Errorf("outcome = %+v; a recipient that already got a 4yz is not 'not attempted'", out)
	}
}

func TestReviewCancellationStages(t *testing.T) {
	t.Run("mid-RCPT", func(t *testing.T) {
		e, p1, _ := twoMX(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p1.rcpt = func(string) string { cancel(); time.Sleep(50 * time.Millisecond); return "250 ok" }
		res, err := e.deliver(t, ctx, "a@example.com")
		if !errors.Is(err, context.Canceled) || dispositions(res.Destinations[0]) != "not-attempted" || len(p1.delivered()) != 0 {
			t.Errorf("result = %+v, %v", res, err)
		}
	})
	t.Run("mid-content", func(t *testing.T) {
		e, p1, _ := twoMX(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.d.resolver = e.dns.resolver()
		src := MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
			return io.NopCloser(&cancelOnRead{cancel: cancel, data: strings.Repeat("x", 200000)}), nil
		}}
		res, err := e.d.Deliver(ctx, &Request{Message: src, Destinations: oneDestination("example.com", "a@example.com")}, nil)
		if !errors.Is(err, context.Canceled) || len(p1.delivered()) != 0 {
			t.Fatalf("result = %+v, %v", res, err)
		}
		if d := dispositions(res.Destinations[0]); d != "not-attempted" && d != "temporary-failure" {
			t.Errorf("disposition %s; cancellation before the terminator is never delivered or indeterminate", d)
		}
	})
	t.Run("after the terminator", func(t *testing.T) {
		e, p1, p2 := twoMX(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p1.data = func(string) string { cancel(); time.Sleep(200 * time.Millisecond); return "250 ok" }
		res, err := e.deliver(t, ctx, "a@example.com")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		if d := dispositions(res.Destinations[0]); d != "indeterminate" && d != "delivered" {
			t.Errorf("disposition %s; after the terminator only delivered or indeterminate is honest", d)
		}
		if p2.sessionCount() != 0 {
			t.Error("contacted another MX after the terminator was sent")
		}
	})
}

type cancelOnRead struct {
	cancel context.CancelFunc
	data   string
	n      int
}

func (c *cancelOnRead) Read(p []byte) (int, error) {
	if c.n >= len(c.data) {
		return 0, io.EOF
	}
	if c.n > 0 {
		c.cancel()
		time.Sleep(20 * time.Millisecond)
	}
	k := copy(p, c.data[c.n:])
	c.n += k
	return k, nil
}

func TestReviewOpenFailsOnSecondCall(t *testing.T) {
	e, p1, _ := twoMX(t, nil)
	p1.data = func(string) string { return "451 4.3.0 later" }
	calls := 0
	srcErr := errors.New("spool gone")
	src := MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
		calls++
		if calls == 2 {
			return nil, srcErr
		}
		return io.NopCloser(strings.NewReader(testBody)), nil
	}}
	res, err := e.d.Deliver(context.Background(), &Request{Message: src, Destinations: oneDestination("example.com", "a@example.com")}, nil)
	if !errors.Is(err, srcErr) {
		t.Fatalf("err = %v", err)
	}
	out := res.Destinations[0].Recipients[0]
	if out.Disposition != DispositionTemporary || out.Reply == nil || out.Reply.Code != 451 {
		t.Errorf("outcome = %+v; the 451 from the first attempt stays the recipient's outcome", out)
	}
}

// --- T29 review round 2 regressions -----------------------------------------

func requireTLSRequest(e *engine) *Request {
	return &Request{
		MailOptions:  &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{RequireTLS: true}},
		Message:      e.source(testBody),
		Destinations: oneDestination("example.com", "a@example.com"),
	}
}

// secureMX makes both MX hosts of twoMX qualify for REQUIRETLS by DNSSEC.
func secureMX(e *engine) {
	a := mxs(10, "mx1.example.com", 20, "mx2.example.com")
	a.Security = DNSSECSecure
	e.dns.setMX("example.com", a, nil)
}

// A 2yz where 354 was expected accepts nothing: the content was never sent.
func TestReview2NoDeliveryWithoutContent(t *testing.T) {
	check := func(t *testing.T, e *engine, p1, p2 *fakePeer) {
		t.Helper()
		res, err := e.deliver(t, context.Background(), "a@example.com")
		if err != nil {
			t.Fatal(err)
		}
		dr := res.Destinations[0]
		if len(p1.delivered()) != 0 || len(p2.delivered()) != 1 || dispositions(dr) != "delivered" || dr.Recipients[0].Attempt != 1 {
			t.Fatalf("result = %+v, mx1 %d, mx2 %d; the message must go to the MX that took the content", dr, len(p1.delivered()), len(p2.delivered()))
		}
		if at := dr.Attempts[0]; at.Stage != StageContent || !errors.Is(at.Cause, errUnexpectedDataReply) {
			t.Errorf("attempt = %+v; want a content-stage failure", at)
		}
	}
	t.Run("250 to the DATA command", func(t *testing.T) {
		e, p1, p2 := twoMX(t, nil)
		p1.dataCommand = "250 2.0.0 ok"
		check(t, e, p1, p2)
	})
	t.Run("client one reply behind after a doubled MAIL reply", func(t *testing.T) {
		e, p1, p2 := twoMX(t, nil)
		p1.mail = func(string) string { return "250 ok\r\n250 ok" }
		check(t, e, p1, p2)
	})
	for _, tc := range []struct {
		reply string
		want  Disposition
	}{
		{"554 5.5.1 no valid recipients", DispositionPermanent},
		{"451 4.3.0 later", DispositionTemporary},
	} {
		t.Run(tc.reply+" to the DATA command", func(t *testing.T) {
			e, p1, p2 := twoMX(t, nil)
			p1.dataCommand, p2.dataCommand = tc.reply, tc.reply
			res, err := e.deliver(t, context.Background(), "a@example.com")
			if err != nil {
				t.Fatal(err)
			}
			dr := res.Destinations[0]
			if out := dr.Recipients[0]; out.Disposition != tc.want || out.Reply == nil {
				t.Errorf("outcome = %+v, want %s with the reply", out, tc.want)
			}
			if at := dr.Attempts[0]; at.Stage != StageContent || at.Cause != nil {
				t.Errorf("attempt = %+v; a refused DATA command ends the content stage on a reply", at)
			}
		})
	}
}

// Only 2yz, 4yz and 5yz decide once the content is complete.
func TestReview2OddFinalReplyIsIndeterminate(t *testing.T) {
	for _, tc := range []struct {
		final string
		want  Disposition
	}{
		{"354 go ahead\r\n250 2.0.0 queued", DispositionIndeterminate},
		{"300 what", DispositionIndeterminate},
		{"252 maybe", DispositionDelivered},
	} {
		t.Run(tc.final, func(t *testing.T) {
			e, p1, p2 := twoMX(t, nil)
			p1.data = func(string) string { return tc.final }
			res, err := e.deliver(t, context.Background(), "a@example.com")
			if err != nil {
				t.Fatal(err)
			}
			if out := res.Destinations[0].Recipients[0]; out.Disposition != tc.want || out.Attempt != 0 || !finalReplyRecorded(out, tc.final) {
				t.Errorf("outcome = %+v, want %s from mx1", out, tc.want)
			}
			if p2.sessionCount() != 0 {
				t.Error("a possibly accepted message was offered to another MX")
			}
		})
	}
}

// A source may return its last bytes together with io.EOF. The content is
// complete then too, so the reply after it is a final one.
func TestReview2SourceEndingWithItsLastBytes(t *testing.T) {
	e, p1, p2 := twoMX(t, nil)
	p1.data = func(string) string { return "354 again" }
	src := MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
		return io.NopCloser(iotest.DataErrReader(strings.NewReader(testBody))), nil
	}}
	res, err := e.d.Deliver(context.Background(), &Request{Message: src, Destinations: oneDestination("example.com", "a@example.com")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionIndeterminate || p2.sessionCount() != 0 {
		t.Errorf("outcome = %+v, mx2 sessions %d; mx1 has the whole message", out, p2.sessionCount())
	}

	// io.ReadFull, which BDAT chunking uses, hides an EOF that arrives with a
	// full buffer. The chunk just read is then not the last one yet.
	r := &sourceReader{r: iotest.DataErrReader(strings.NewReader("12345678"))}
	if n, err := io.ReadFull(r, make([]byte, 8)); n != 8 || err != nil || r.complete() {
		t.Errorf("ReadFull = %d, %v, complete %v; the end has not been reported", n, err, r.complete())
	}
	if n, err := io.ReadFull(r, make([]byte, 8)); n != 0 || err != io.EOF || !r.complete() {
		t.Errorf("ReadFull = %d, %v, complete %v; want the end", n, err, r.complete())
	}
}

func TestReview2BinaryMIME(t *testing.T) {
	body := "Subject: hi\r\n\r\n\x00binary\n.\n" + strings.Repeat("x", 32<<10)
	req := func(e *engine) *Request {
		return &Request{
			MailOptions:  &smtp.MailOptions{Transport: &smtp.TransportOptions{Body: smtp.BodyTypeBinaryMIME}},
			Message:      e.source(body),
			Destinations: oneDestination("example.com", "a@example.com"),
		}
	}
	t.Run("is sent with BDAT", func(t *testing.T) {
		e, p1, _ := twoMX(t, nil, "8BITMIME", "CHUNKING", "BINARYMIME")
		res, err := e.d.Deliver(context.Background(), req(e), nil)
		if err != nil || dispositions(res.Destinations[0]) != "delivered" {
			t.Fatalf("result = %+v, %v", res, err)
		}
		if got := p1.delivered(); len(got) != 1 || got[0].body != body {
			t.Errorf("mx1 received %d messages; want the exact octets once", len(got))
		}
	})
	for _, ext := range [][]string{{"8BITMIME"}, {"8BITMIME", "BINARYMIME"}, {"8BITMIME", "CHUNKING"}} {
		t.Run(fmt.Sprintf("only %v everywhere is permanent", ext), func(t *testing.T) {
			e, p1, _ := twoMX(t, nil, ext...)
			res, err := e.d.Deliver(context.Background(), req(e), nil)
			if err != nil {
				t.Fatal(err)
			}
			if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionPermanent || out.Status.Raw != "5.6.3" {
				t.Errorf("outcome = %+v, want permanent 5.6.3", out)
			}
			for _, l := range p1.received() {
				if strings.HasPrefix(l, "MAIL") {
					t.Errorf("sent %q to a server that cannot take the message", l)
				}
			}
		})
	}
}

func TestReview2DeclaredSizeAndUTF8Capability(t *testing.T) {
	size := int64(len(testBody))
	for _, tc := range []struct {
		name      string
		ext1      []string
		ext2      []string
		transport *smtp.TransportOptions
		want      string
		status    string
		attempt   int
	}{
		{"too big everywhere", []string{"SIZE 5"}, []string{"SIZE 6"}, nil, "permanent-failure", "5.3.4", 1},
		{"too big for the first only", []string{"SIZE 5"}, []string{"SIZE 100000"}, nil, "delivered", "", 1},
		{"SIZE 0 states no maximum", []string{"SIZE 0"}, nil, nil, "delivered", "", 0},
		{"SMTPUTF8 without 8BITMIME is unusable", []string{"SMTPUTF8"}, []string{"SMTPUTF8"}, &smtp.TransportOptions{SMTPUTF8: true}, "permanent-failure", "5.6.7", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, p1, p2 := twoMX(t, nil)
			p1.ext, p2.ext = tc.ext1, tc.ext2
			src := e.source(testBody)
			src.Size = &size
			res, err := e.d.Deliver(context.Background(), &Request{MailOptions: &smtp.MailOptions{Transport: tc.transport}, Message: src, Destinations: oneDestination("example.com", "a@example.com")}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if out := res.Destinations[0].Recipients[0]; string(out.Disposition) != tc.want || out.Status.Raw != tc.status || out.Attempt != tc.attempt {
				t.Errorf("outcome = %+v, want %s %s at attempt %d", out, tc.want, tc.status, tc.attempt)
			}
		})
	}
}

// One recipient's unsupported parameter costs only that recipient this MX.
func TestReview2UnsupportedRcptParameterIsPerRecipient(t *testing.T) {
	for name, opts := range map[string]*smtp.RcptOptions{
		"future parameter in Extra": {Extra: []smtp.Param{{Keyword: "X-NEW", Value: "1"}}},
		"RRVS":                      {Delivery: &smtp.RecipientDeliveryOptions{RRVS: &smtp.RRVSOptions{Timestamp: "2026-01-01T00:00:00Z"}}},
		"CONNEG":                    {Legacy: &smtp.RecipientLegacyOptions{ConNeg: true}},
	} {
		t.Run(name, func(t *testing.T) {
			e, p1, p2 := twoMX(t, nil, "PIPELINING")
			p2.ext = []string{"X-NEW", "RRVS", "CONNEG"}
			res, err := e.d.Deliver(context.Background(), &Request{Message: e.source(testBody), Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{
				{Address: "a@example.com"}, {Address: "b@example.com", Options: opts}, {Address: "c@example.com"},
			}}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			dr := res.Destinations[0]
			if dispositions(dr) != "delivered,delivered,delivered" || dr.Recipients[0].Attempt != 0 || dr.Recipients[1].Attempt != 1 || dr.Recipients[2].Attempt != 0 {
				t.Fatalf("outcomes = %+v", dr.Recipients)
			}
			for addr, want := range map[string][2]int{"a@example.com": {1, 0}, "b@example.com": {0, 1}, "c@example.com": {1, 0}} {
				if got := [2]int{countFor(p1.delivered(), addr), countFor(p2.delivered(), addr)}; got != want {
					t.Errorf("%s copies at mx1, mx2 = %v, want %v", addr, got, want)
				}
			}
			for _, l := range p1.received() {
				if strings.Contains(l, "b@example.com") {
					t.Errorf("mx1 was sent %q without advertising the parameter", l)
				}
			}
		})
	}
	t.Run("alone and supported nowhere", func(t *testing.T) {
		e, p1, _ := twoMX(t, nil)
		res, err := e.d.Deliver(context.Background(), &Request{Message: e.source(testBody), Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{
			{Address: "a@example.com", Options: &smtp.RcptOptions{Extra: []smtp.Param{{Keyword: "X-NEW"}}}},
		}}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		dr := res.Destinations[0]
		if out := dr.Recipients[0]; out.Disposition != DispositionTemporary || out.Cause == nil || out.Reply != nil {
			t.Errorf("outcome = %+v", out)
		}
		if at := dr.Attempts[0]; at.Stage != StageRcpt || at.Cause == nil {
			t.Errorf("attempt = %+v; no RCPT was sent, so no reply ended it", at)
		}
		if len(p1.delivered()) != 0 {
			t.Error("content was sent without a recipient")
		}
	})
}

func TestReview2EndedCallKeepsReceivedFailures(t *testing.T) {
	t.Run("4yz at RCPT, then the source fails", func(t *testing.T) {
		e, p1, _ := twoMX(t, nil)
		p1.rcpt = func(a string) string {
			if a == "a@example.com" {
				return "450 4.2.1 busy"
			}
			return "250 ok"
		}
		srcErr := errors.New("spool gone")
		res, err := e.d.Deliver(context.Background(), &Request{Message: MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) { return nil, srcErr }}, Destinations: oneDestination("example.com", "a@example.com", "b@example.com")}, nil)
		if !errors.Is(err, srcErr) {
			t.Fatalf("err = %v", err)
		}
		dr := res.Destinations[0]
		if out := dr.Recipients[0]; out.Disposition != DispositionTemporary || out.Reply == nil || out.Reply.Code != 450 || out.Attempt != 0 {
			t.Errorf("a = %+v; its 450 decided it", out)
		}
		if out := dr.Recipients[1]; out.Disposition != DispositionNotAttempted {
			t.Errorf("b = %+v; it got no content and no refusal", out)
		}
	})
	t.Run("an attempt's own timeout, then the call is cancelled", func(t *testing.T) {
		e, _, _ := twoMX(t, func(o *Options) { o.Timeouts.Connect = 50 * time.Millisecond })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.d.dial = func(c context.Context, req *DialRequest) (net.Conn, error) {
			if req.Address.Addr() == netip.MustParseAddr("192.0.2.2") {
				cancel()
				return nil, c.Err()
			}
			<-c.Done()
			return nil, c.Err()
		}
		res, err := e.deliver(t, ctx, "a@example.com")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionTemporary || out.Attempt != 0 || !errors.Is(out.Cause, context.DeadlineExceeded) {
			t.Errorf("outcome = %+v; mx1 timed out before the call was cancelled", out)
		}
	})
}

// REQUIRETLS becomes a permanent failure only when every candidate failed on
// a requirement (RFC 8689 §4.2.1).
func TestReview2RequireTLSClassification(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "mx1.example.com", []string{"mx1.example.com", "mx2.example.com"}, false).tlsCert()
	trust := func(o *Options) { o.TLSConfig = &tls.Config{RootCAs: pki.roots} }
	for _, tc := range []struct {
		name  string
		setup func(e *engine, p1, p2 *fakePeer)
		want  Disposition
		stage AttemptStage
	}{
		{"5yz to the EHLO after STARTTLS", func(e *engine, p1, p2 *fakePeer) {
			for _, p := range []*fakePeer{p1, p2} {
				p.cert = &cert
				p.ehlo = func(tlsActive bool) string {
					if tlsActive {
						return "554 5.3.2 not now"
					}
					return ""
				}
			}
		}, DispositionTemporary, StageHello},
		{"5yz to STARTTLS itself", func(e *engine, p1, p2 *fakePeer) {
			p1.startTLS, p2.startTLS = "554 5.5.1 no", "554 5.5.1 no"
		}, DispositionPermanent, StageTLS},
		{"connection lost in the handshake", func(e *engine, p1, p2 *fakePeer) {
			p1.dropInHandshake, p2.dropInHandshake = true, true
		}, DispositionTemporary, StageTLS},
		{"no STARTTLS at one, the other unreachable", func(e *engine, p1, p2 *fakePeer) {
			p1.ext = nil
			delete(e.net.peers, netip.MustParseAddrPort("192.0.2.2:25"))
		}, DispositionTemporary, StageTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, p1, p2 := twoMX(t, trust, "STARTTLS")
			secureMX(e)
			tc.setup(e, p1, p2)
			res, err := e.d.Deliver(context.Background(), requireTLSRequest(e), nil)
			if err != nil {
				t.Fatal(err)
			}
			dr := res.Destinations[0]
			if out := dr.Recipients[0]; out.Disposition != tc.want {
				t.Errorf("outcome = %+v, want %s", out, tc.want)
			}
			if at := dr.Attempts[0]; at.Stage != tc.stage {
				t.Errorf("attempt = %+v, want stage %s", at, tc.stage)
			}
		})
	}
}

// A truncated source must not become a truncated message: io.ErrUnexpectedEOF
// is also how io.ReadFull reports a short last BDAT chunk.
func TestReview3TruncatedSourceIsNotCompleted(t *testing.T) {
	for _, body := range []smtp.BodyType{"", smtp.BodyTypeBinaryMIME} {
		for _, srcErr := range []error{io.ErrUnexpectedEOF, errors.New("disk error")} {
			t.Run(fmt.Sprintf("body %q, %v", body, srcErr), func(t *testing.T) {
				e, p1, p2 := twoMX(t, nil, "8BITMIME", "CHUNKING", "BINARYMIME")
				res, err := e.d.Deliver(context.Background(), &Request{
					MailOptions: &smtp.MailOptions{Transport: &smtp.TransportOptions{Body: body}},
					Message: MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
						return io.NopCloser(io.MultiReader(strings.NewReader("half of the mess"), iotest.ErrReader(srcErr))), nil
					}},
					Destinations: oneDestination("example.com", "a@example.com"),
				}, nil)
				if !errors.Is(err, srcErr) || dispositions(res.Destinations[0]) != "not-attempted" {
					t.Errorf("result = %+v, %v; want not-attempted and the source's error", res, err)
				}
				if n := len(p1.delivered()) + len(p2.delivered()); n != 0 {
					t.Errorf("%d servers accepted half a message", n)
				}
			})
		}
	}
}

func TestReview3RefusedHELOIsAHelloFailure(t *testing.T) {
	e, p1, p2 := twoMX(t, nil)
	p1.ehlo = func(bool) string { return "502 5.5.1 unknown" }
	p1.helo = "554 5.7.1 go away"
	p2.ehlo, p2.helo = p1.ehlo, p1.helo
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if at := dr.Attempts[0]; at.Stage != StageHello || at.Cause != nil {
		t.Errorf("attempt = %+v, want stage hello ended by a reply", at)
	}
	if out := dr.Recipients[0]; out.Reply == nil || out.Reply.Command != "HELO" || out.Reply.Code != 554 {
		t.Errorf("outcome = %+v, want the 554 to HELO", out)
	}
}

// smtpclient wraps the 421 that closes a session; it is still a reply.
func TestReview2EHLO421IsAReply(t *testing.T) {
	e, p1, p2 := twoMX(t, nil)
	p1.ehlo = func(bool) string { return "421 4.3.2 shutting down" }
	p2.ehlo = p1.ehlo
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if out := dr.Recipients[0]; out.Disposition != DispositionTemporary || out.Reply == nil || out.Reply.Code != 421 || out.Reply.Command != "EHLO" {
		t.Errorf("outcome = %+v, want the 421 to EHLO", out)
	}
	if at := dr.Attempts[0]; at.Stage != StageHello || at.Cause != nil {
		t.Errorf("attempt = %+v; it ended on a reply", at)
	}
}

func TestReview2UnaccountableRcptHasACause(t *testing.T) {
	e, p1, p2 := twoMX(t, nil)
	p1.rcpt = func(string) string { return "252 hmm" }
	p2.rcpt = p1.rcpt
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dr := res.Destinations[0]
	if out := dr.Recipients[0]; out.Disposition != DispositionTemporary || !errors.Is(out.Cause, errUnexpectedRcptReply) || out.Reply == nil || out.Reply.Code != 252 {
		t.Errorf("outcome = %+v; a positive reply does not explain a failure by itself", out)
	}
	if !errors.Is(dr.Attempts[0].Cause, errUnexpectedRcptReply) {
		t.Errorf("attempt = %+v; this side ended it", dr.Attempts[0])
	}
}

func TestReview2QuotedLocalPart(t *testing.T) {
	for addr, ok := range map[string]bool{
		`"john doe"@example.com`:   true,
		`"a\" b"@example.com`:      true,
		`john doe@example.com`:     false,
		`"john" doe@example.com`:   false,
		`"a>b"@example.com`:        false,
		"\"a\\\r\nb\"@example.com": false,
	} {
		e, p1, _ := twoMX(t, nil)
		res, err := e.deliver(t, context.Background(), addr)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v, want accepted %v", addr, err, ok)
			continue
		}
		if ok && (dispositions(res.Destinations[0]) != "delivered" || countFor(p1.delivered(), addr) != 1) {
			t.Errorf("%q: result = %+v", addr, res.Destinations[0])
		}
	}
}

// TestRequestRulesMatchClient holds request validation to smtpclient's own
// rules: whatever smtpclient would refuse at every server, Deliver refuses
// before any I/O, and what it can send, Deliver accepts.
func TestRequestRulesMatchClient(t *testing.T) {
	dsn := func(d smtp.DSNRcptOptions) *smtp.RcptOptions {
		return &smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{DSN: &d}}
	}
	rrvs := func(r smtp.RRVSOptions) *smtp.RcptOptions {
		return &smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{RRVS: &r}}
	}
	delivery := func(d smtp.DeliveryOptions) *smtp.MailOptions { return &smtp.MailOptions{Delivery: &d} }
	envid := &smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{EnvelopeID: "x@host.example"}}
	negative := int64(-1)
	cases := []struct {
		name string
		mail *smtp.MailOptions
		rcpt *smtp.RcptOptions
		ok   bool
	}{
		{"NOTIFY list", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"FAILURE", "delay"}}), true},
		{"NOTIFY future value", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"X-LATER"}}), true},
		{"NOTIFY NEVER with another", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"NEVER", "FAILURE"}}), false},
		{"NOTIFY duplicate", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"DELAY", "delay"}}), false},
		{"NOTIFY empty value", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{""}}), false},
		{"NOTIFY with a space", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"A B"}}), false},
		{"ORCPT", nil, dsn(smtp.DSNRcptOptions{OriginalType: "rfc822", Original: "a+b@example.com"}), true},
		{"ORCPT without type", nil, dsn(smtp.DSNRcptOptions{Original: "a@example.com"}), false},
		{"ORCPT type not an atom", nil, dsn(smtp.DSNRcptOptions{OriginalType: "rfc 822", Original: "a@example.com"}), false},
		{"RRVS", nil, rrvs(smtp.RRVSOptions{Timestamp: "2026-01-01T00:00:00Z", Disposition: "c"}), true},
		{"RRVS bad timestamp", nil, rrvs(smtp.RRVSOptions{Timestamp: "yesterday"}), false},
		{"RRVS bad disposition", nil, rrvs(smtp.RRVSOptions{Timestamp: "2026-01-01T00:00:00Z", Disposition: "X"}), false},
		{"RCPT Extra", nil, &smtp.RcptOptions{Extra: []smtp.Param{{Keyword: "X-NEW", Value: "1"}}}, true},
		{"SIZE negative", &smtp.MailOptions{Transport: &smtp.TransportOptions{Size: &negative}}, nil, false},
		{"BY notify in the past", delivery(smtp.DeliveryOptions{DeliverBy: &smtp.DeliverByOptions{Seconds: -5, Mode: "n"}}), nil, true},
		{"BY return in the past", delivery(smtp.DeliveryOptions{DeliverBy: &smtp.DeliverByOptions{Seconds: 0, Mode: "R"}}), nil, false},
		{"BY without mode", delivery(smtp.DeliveryOptions{DeliverBy: &smtp.DeliverByOptions{Seconds: 5}}), nil, false},
		{"BY too long", delivery(smtp.DeliveryOptions{DeliverBy: &smtp.DeliverByOptions{Seconds: 1e9, Mode: "R"}}), nil, false},
		{"HOLDFOR", delivery(smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldForSeconds: 60}}), nil, true},
		{"HOLDFOR negative", delivery(smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldForSeconds: -1}}), nil, false},
		{"HOLDFOR and HOLDUNTIL", delivery(smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldForSeconds: 1, HoldUntil: "2026-12-27T00:00:00Z"}}), nil, false},
		{"HOLDUNTIL malformed", delivery(smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldUntil: "soon"}}), nil, false},
		{"FUTURERELEASE empty", delivery(smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{}}), nil, false},
		{"MT-PRIORITY", delivery(smtp.DeliveryOptions{MTPriority: "-3"}), nil, true},
		{"MT-PRIORITY not a number", delivery(smtp.DeliveryOptions{MTPriority: "+-3"}), nil, false},
		{"SOLICIT", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Solicit: "net.example:ADV,org.example:X"}}, nil, true},
		{"SOLICIT empty keyword", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Solicit: "a,,b"}}, nil, false},
		{"SOLICIT bad character", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Solicit: "a/b"}}, nil, false},
		{"MTRK", &smtp.MailOptions{Delivery: envid, Legacy: &smtp.LegacyOptions{TransitID: "YWJj:60"}}, nil, true},
		{"MTRK without ENVID", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{TransitID: "YWJj"}}, nil, false},
		{"MTRK bad timeout", &smtp.MailOptions{Delivery: envid, Legacy: &smtp.LegacyOptions{TransitID: "YWJj:x"}}, nil, false},
		{"SUBMITTER", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@example.com"}}, nil, true},
		{"SUBMITTER quoted", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: `"a \" b"@example.com`}}, nil, true},
		{"SUBMITTER IPv4 literal", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a.b@[192.0.2.1]"}}, nil, true},
		{"SUBMITTER IPv6 literal", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@[IPv6:2001:db8::1]"}}, nil, true},
		{"SUBMITTER not a mailbox", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "nobody"}}, nil, false},
		{"SUBMITTER two at signs", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@@b"}}, nil, false},
		{"SUBMITTER empty atom", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a..b@example.com"}}, nil, false},
		{"SUBMITTER at the length limit", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: strings.Repeat("a", maxMailbox-12) + "@example.com"}}, nil, true},
		{"SUBMITTER over the length limit", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: strings.Repeat("a", maxMailbox-11) + "@example.com"}}, nil, false},
		{"SUBMITTER text after the quote", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: `"a"b@example.com`}}, nil, false},
		{"SUBMITTER open quote", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: `"a@example.com`}}, nil, false},
		{"SUBMITTER general literal", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@[x-tag:content]"}}, nil, true},
		{"SUBMITTER untagged IPv6", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@[::1]"}}, nil, false},
		{"SUBMITTER IPv4 tagged as IPv6", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@[ipv6:192.0.2.1]"}}, nil, false},
		{"SUBMITTER bad domain", &smtp.MailOptions{Legacy: &smtp.LegacyOptions{Submitter: "a@-example.com"}}, nil, false},
		{"BODY future value", &smtp.MailOptions{Transport: &smtp.TransportOptions{Body: "X-LATER"}}, nil, true},
		{"BODY with a space", &smtp.MailOptions{Transport: &smtp.TransportOptions{Body: "8BIT MIME"}}, nil, false},
		{"RET future value", delivery(smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{Return: "X-LATER"}}), nil, true},
		{"RET with a space", delivery(smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{Return: "FULL X"}}), nil, false},
		{"RET with =", delivery(smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{Return: "A=B"}}), nil, false},
		{"NOTIFY with =", nil, dsn(smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"="}}), false},
		{"ORCPT type with =", nil, dsn(smtp.DSNRcptOptions{OriginalType: "a=b", Original: "a@example.com"}), false},
	}
	everything := []string{
		"8BITMIME", "SIZE", "DSN", "RRVS", "DELIVERBY", "FUTURERELEASE 86400 2030-01-01T00:00:00Z",
		"MT-PRIORITY", "NO-SOLICITING", "MTRK", "SUBMITTER", "X-NEW",
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p := newFakePeer(t, everything...)
			p.start()
			conn, err := net.Dial("tcp", p.ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			client, err := smtpclient.NewClient(ctx, conn, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			clientErr := client.Mail(ctx, "sender@sender.test", tc.mail, nil)
			if clientErr == nil {
				clientErr = client.Rcpt(ctx, "a@example.com", tc.rcpt, nil)
			}
			if (clientErr == nil) != tc.ok {
				t.Fatalf("smtpclient: %v, want accepted %v; the case is wrong or the client's rules changed", clientErr, tc.ok)
			}

			e, p1, p2 := twoMX(t, nil, everything...)
			res, err := e.d.Deliver(ctx, &Request{
				EnvelopeFrom: "sender@sender.test",
				MailOptions:  tc.mail,
				Message:      e.source(testBody),
				Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: tc.rcpt}}}},
			}, nil)
			if !tc.ok {
				if err == nil || len(e.dns.queried()) != 0 || p1.sessionCount()+p2.sessionCount() != 0 {
					t.Errorf("Deliver = %+v, %v; want a call error before any I/O", res, err)
				}
				return
			}
			if err != nil || dispositions(res.Destinations[0]) != "delivered" {
				t.Errorf("Deliver = %+v, %v; want delivered", res, err)
			}
		})
	}
}

func TestReview2ReservedAndOversizeRequests(t *testing.T) {
	size := int64(1)
	long := strings.Repeat("x", maxCommandText+1)
	for name, req := range map[string]*Request{
		"REQUIRETLS in Extra":      {MailOptions: &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "requiretls"}}}},
		"SMTPUTF8 in Extra":        {MailOptions: &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "SMTPUTF8"}}}},
		"BODY in Extra":            {MailOptions: &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "BODY", Value: "BINARYMIME"}}}},
		"SIZE in Extra":            {MailOptions: &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "SIZE", Value: "1"}}}},
		"FUTURERELEASE for a DSN":  {MailOptions: &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldForSeconds: 1}}}},
		"oversize MAIL parameter":  {MailOptions: &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "X", Value: long}}}},
		"oversize sender":          {EnvelopeFrom: long},
		"oversize recipient":       {Destinations: oneDestination("example.com", long)},
		"oversize RCPT parameters": {Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: &smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{DSN: &smtp.DSNRcptOptions{OriginalType: "rfc822", Original: long}}}}}}}},
		"Size disagreement":        {Message: MessageSource{Size: &size}, MailOptions: &smtp.MailOptions{Transport: &smtp.TransportOptions{Size: new(int64)}}},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _ := twoMX(t, nil, "SMTPUTF8", "8BITMIME", "FUTURERELEASE 86400 2030-01-01T00:00:00Z")
			req.Message.Open = e.source(testBody).Open
			if req.Destinations == nil {
				req.Destinations = oneDestination("example.com", "a@example.com")
			}
			if _, err := e.d.Deliver(context.Background(), req, nil); err == nil || len(e.dns.queried()) != 0 {
				t.Errorf("Deliver err = %v after %d lookups; want a call error before any I/O", err, len(e.dns.queried()))
			}
		})
	}
}

// lateTimerContext has a deadline but never reports it through Err or Done:
// the moment between a socket's deadline firing and the context's own timer.
type lateTimerContext struct {
	context.Context
	deadline time.Time
}

func (c lateTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }

// TestDeadlineSeenByTheNetworkFirst: whichever timer fires first, a passed
// caller deadline ends the call with context.DeadlineExceeded, and nothing
// that happened after it is taken for an answer.
func TestDeadlineSeenByTheNetworkFirst(t *testing.T) {
	const budget = 150 * time.Millisecond
	// pastDeadline waits for the lookup's deadline, then fails the way a DNS
	// client does whose socket timed out.
	pastDeadline := func(ctx context.Context) error {
		deadline, _ := ctx.Deadline()
		time.Sleep(time.Until(deadline))
		return &net.DNSError{Err: "i/o timeout", IsTimeout: true, IsTemporary: true}
	}
	// stall answers long after the caller's deadline.
	stall := func(string) string { time.Sleep(4 * budget); return "250 too late" }
	secure := func(e *engine) {
		e.dns.setMX("example.com", MXLookup{State: LookupFound, Security: DNSSECSecure, Records: []MX{{Host: "mx1.example.com", Preference: 10}, {Host: "mx2.example.com", Preference: 20}}}, nil)
		for i, name := range []string{"mx1.example.com", "mx2.example.com"} {
			ip := found(fmt.Sprintf("192.0.2.%d", i+1))
			ip.Security = DNSSECSecure
			e.dns.setIP(name, ip, nil)
		}
	}
	cases := []struct {
		name    string
		options func(*Options)
		peer    func(*fakePeer)
		setup   func(*engine)
		want    Disposition
	}{
		{"MX lookup", func(o *Options) {
			o.Resolver.LookupMX = func(ctx context.Context, _ *LookupMXRequest) (MXLookup, error) { return MXLookup{}, pastDeadline(ctx) }
		}, nil, nil, DispositionNotAttempted},
		{"address lookup", func(o *Options) {
			o.Resolver.LookupIP = func(ctx context.Context, _ *LookupIPRequest) (IPLookup, error) { return IPLookup{}, pastDeadline(ctx) }
		}, nil, nil, DispositionNotAttempted},
		{"MTA-STS TXT lookup", func(o *Options) {
			o.MTASTS = &MTASTSOptions{Cache: NewMemoryPolicyCache(nil)}
			o.Resolver.LookupTXT = func(ctx context.Context, _ *LookupTXTRequest) (TXTLookup, error) {
				return TXTLookup{}, pastDeadline(ctx)
			}
		}, nil, nil, DispositionNotAttempted},
		{"policy cache", func(o *Options) {
			cache := NewMemoryPolicyCache(nil)
			cache.Load = func(ctx context.Context, _ *PolicyCacheLoadRequest) (PolicyCacheEntry, bool, error) {
				return PolicyCacheEntry{}, false, pastDeadline(ctx)
			}
			o.MTASTS = &MTASTSOptions{Cache: cache}
		}, nil, nil, DispositionNotAttempted},
		{"TLSA lookup", func(o *Options) {
			o.DANE = &DANEOptions{}
			o.Resolver.LookupTLSA = func(ctx context.Context, _ *LookupTLSARequest) (TLSALookup, error) {
				return TLSALookup{}, pastDeadline(ctx)
			}
		}, nil, secure, DispositionNotAttempted},
		{"MAIL reply", nil, func(p *fakePeer) { p.mail = stall }, nil, DispositionNotAttempted},
		{"final reply", nil, func(p *fakePeer) { p.data = stall }, nil, DispositionIndeterminate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, tc.options)
			p1, p2 := newFakePeer(t), newFakePeer(t)
			if tc.peer != nil {
				tc.peer(p1)
			}
			e.net.add("192.0.2.1", p1)
			e.net.add("192.0.2.2", p2)
			e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
			if tc.setup != nil {
				tc.setup(e)
			}
			ctx := lateTimerContext{context.Background(), time.Now().Add(budget)}
			res, err := e.deliver(t, ctx, "a@example.com")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want the caller's deadline", err)
			}
			if got := res.Destinations[0].Recipients[0].Disposition; got != tc.want {
				t.Errorf("disposition = %s, want %s", got, tc.want)
			}
			if n := p2.sessionCount(); n != 0 {
				t.Errorf("%d sessions on the second MX after the deadline", n)
			}
		})
	}
	t.Run("message source", func(t *testing.T) {
		e := newEngine(t, nil)
		e.net.add("192.0.2.1", newFakePeer(t))
		e.mx("example.com", 10, "mx1.example.com", "192.0.2.1")
		ctx := lateTimerContext{context.Background(), time.Now().Add(budget)}
		res, err := e.d.Deliver(ctx, &Request{
			EnvelopeFrom: "sender@sender.test",
			Message:      MessageSource{Open: func(ctx context.Context, _ *OpenMessageOptions) (io.ReadCloser, error) { return nil, pastDeadline(ctx) }},
			Destinations: oneDestination("example.com", "a@example.com"),
		}, nil)
		if !errors.Is(err, context.DeadlineExceeded) || dispositions(res.Destinations[0]) != "not-attempted" {
			t.Errorf("err = %v, disposition %s; want the caller's deadline and not-attempted", err, dispositions(res.Destinations[0]))
		}
	})
	t.Run("before the call", func(t *testing.T) {
		e := newEngine(t, nil)
		_, err := e.deliver(t, lateTimerContext{context.Background(), time.Now().Add(-time.Second)}, "a@example.com")
		if !errors.Is(err, context.DeadlineExceeded) || len(e.dns.queried()) != 0 {
			t.Errorf("err = %v after %v, want the deadline before any lookup", err, e.dns.queried())
		}
	})
}
