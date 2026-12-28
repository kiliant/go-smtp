package smtpdeliver

// hardening_test.go — T30's adversarial fixtures: hostile DNS, policy and
// SMTP behaviour that the per-task tests did not cover.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
)

func TestHostileManyEqualPreferenceMX(t *testing.T) {
	f := newFakeResolver(DNSSECInsecure)
	mx := MXLookup{State: LookupFound, Security: DNSSECInsecure}
	for i := range 1000 {
		host := fmt.Sprintf("mx%d.example.com", i)
		mx.Records = append(mx.Records, MX{Host: host, Preference: 10})
		f.setIP(host, found("192.0.2.1"), nil)
	}
	f.setMX("example.com", mx, nil)
	p := newTestPlanner(t, f, func(o *Options) { o.MaxAddresses = 3; o.Resolver = f.resolver() })
	plan, failure, err := p.plan(context.Background(), "example.com")
	if err != nil || failure != nil {
		t.Fatal(failure, err)
	}
	if len(plan.steps) != 3 {
		t.Errorf("plan has %d steps, want the cap of 3", len(plan.steps))
	}
	// One equal-preference group must be resolved whole for loop
	// elimination; that is the bound with a single group.
	ipQueries := 0
	for _, q := range f.queried() {
		if strings.HasPrefix(q, "IP ") {
			ipQueries++
		}
	}
	if ipQueries > 1000 {
		t.Errorf("%d address lookups", ipQueries)
	}

	// With groups, lookups stop at the first group that meets the cap.
	f2 := newFakeResolver(DNSSECInsecure)
	mx2 := MXLookup{State: LookupFound, Security: DNSSECInsecure}
	for i := range 500 {
		host := fmt.Sprintf("h%d.example.com", i)
		mx2.Records = append(mx2.Records, MX{Host: host, Preference: uint16(i)})
		f2.setIP(host, found("192.0.2.1"), nil)
	}
	f2.setMX("example.com", mx2, nil)
	p2 := newTestPlanner(t, f2, func(o *Options) { o.MaxAddresses = 3; o.Resolver = f2.resolver() })
	if _, failure, err := p2.plan(context.Background(), "example.com"); err != nil || failure != nil {
		t.Fatal(failure, err)
	}
	n := 0
	for _, q := range f2.queried() {
		if strings.HasPrefix(q, "IP ") {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d address lookups for 500 MX hosts with a cap of 3, want 3", n)
	}
}

func TestHostileDNSSECStateChangeBetweenLookups(t *testing.T) {
	f := newFakeResolver(DNSSECSecure)
	f.setMX("example.com", MXLookup{State: LookupFound, Records: []MX{{Host: "a.example.com", Preference: 10}, {Host: "b.example.com", Preference: 20}}, Security: DNSSECSecure}, nil)
	bogus := found("192.0.2.1")
	bogus.Security = DNSSECBogus
	f.setIP("a.example.com", bogus, nil)
	ok := found("192.0.2.2")
	ok.Security = DNSSECSecure
	f.setIP("b.example.com", ok, nil)
	p := newTestPlanner(t, f, func(o *Options) { o.DANE = &DANEOptions{}; o.Resolver = f.resolver() })
	plan, failure, err := p.plan(context.Background(), "example.com")
	if err != nil || failure != nil {
		t.Fatal(failure, err)
	}
	if got := describe(plan); strings.Join(got, ",") != "10:a.example.com:skip,20:b.example.com:192.0.2.2" {
		t.Errorf("plan = %v; a bogus address answer skips only that MX (RFC 7672 §2.1.2)", got)
	}
}

func TestHostileFinalReplyStall(t *testing.T) {
	e := newEngine(t, nil)
	p1, p2 := newFakePeer(t), newFakePeer(t)
	p1.stallAfterDot = true
	e.net.add("192.0.2.1", p1)
	e.net.add("192.0.2.2", p2)
	e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	res, err := e.deliver(t, ctx, "a@example.com")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the caller's deadline", err)
	}
	if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionIndeterminate {
		t.Errorf("outcome = %+v: after the terminator a stalled reply leaves the status unknown", out)
	}
	if p2.sessionCount() != 0 {
		t.Error("an indeterminate recipient was offered to another MX")
	}
}

func TestHostileGarbageAfterDataReply(t *testing.T) {
	e := newEngine(t, nil)
	p := newFakePeer(t)
	p.garbageAfterData = true
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx.example.com", "192.0.2.1")
	res, err := e.deliver(t, context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Destinations[0].Recipients[0]; out.Disposition != DispositionDelivered {
		t.Errorf("outcome = %+v: the 250 was authoritative; noise after it changes nothing", out)
	}
}

// finalReplyRecorded reports whether out shows the server's final reply where
// a caller looks for it: in Reply when it decided the recipient, and in Cause,
// with ErrFinalStatusUnknown, when it decided nothing.
func finalReplyRecorded(out RecipientOutcome, final string) bool {
	if out.Disposition != DispositionIndeterminate {
		return out.Reply != nil && strings.HasPrefix(final, fmt.Sprint(out.Reply.Code))
	}
	return out.Reply == nil && errors.Is(out.Cause, smtpclient.ErrFinalStatusUnknown) && strings.Contains(out.Cause.Error(), final[:3])
}

// TestContentDecisionUnknownClass: smtpclient reports a final reply outside
// 2yz, 4yz and 5yz as unknown before it gets here. Should one arrive anyway,
// it must not count as a refusal, which another MX could then repeat.
func TestContentDecisionUnknownClass(t *testing.T) {
	for _, code := range []int{0, 100, 354, 399} {
		if got := contentDecision(0, &smtp.RecipientResult{Code: code}); got.disposition != DispositionIndeterminate {
			t.Errorf("code %d: %s, want indeterminate", code, got.disposition)
		}
	}
}

// TestHostileOddFinalReply: a final reply that is not 2yz, 4yz or 5yz refuses
// nothing, so the message must not be offered to another MX.
func TestHostileOddFinalReply(t *testing.T) {
	for _, tc := range []struct {
		final string
		want  Disposition
	}{
		{"354 go ahead", DispositionIndeterminate},
		{"300 what", DispositionIndeterminate},
		{"252 maybe", DispositionDelivered},
		{"200 fine", DispositionDelivered},
	} {
		t.Run(tc.final, func(t *testing.T) {
			e := newEngine(t, nil)
			p1, p2 := newFakePeer(t), newFakePeer(t)
			p1.data = func(string) string { return tc.final }
			e.net.add("192.0.2.1", p1)
			e.net.add("192.0.2.2", p2)
			e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
			res, err := e.deliver(t, context.Background(), "a@example.com")
			if err != nil {
				t.Fatal(err)
			}
			out := res.Destinations[0].Recipients[0]
			if out.Disposition != tc.want || out.Attempt != 0 || !finalReplyRecorded(out, tc.final) {
				t.Errorf("outcome = %+v, want %s from the first MX with its reply", out, tc.want)
			}
			if p2.sessionCount() != 0 {
				t.Error("a possibly accepted message was offered to another MX")
			}
		})
	}
}

// TestHostileGreetings: a refused or broken greeting costs only that
// candidate. A refusal is a server reply, so the attempt has no Cause; bytes
// that are not SMTP are a failure and have one.
func TestHostileGreetings(t *testing.T) {
	for _, tc := range []struct {
		greeting string
		cause    bool
	}{
		{"554 5.3.2 no service", false},
		{"421 4.3.2 going away", false},
		{"not smtp at all", true},
	} {
		t.Run(tc.greeting, func(t *testing.T) {
			e := newEngine(t, nil)
			bad, good := newFakePeer(t), newFakePeer(t)
			bad.greeting = tc.greeting
			e.net.add("192.0.2.1", bad)
			e.net.add("192.0.2.2", good)
			e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			res, err := e.deliver(t, ctx, "a@example.com")
			if err != nil {
				t.Fatal(err)
			}
			dr := res.Destinations[0]
			if dispositions(dr) != "delivered" || len(dr.Attempts) != 2 {
				t.Fatalf("result = %+v; a broken greeting fails only that candidate", dr)
			}
			if at := dr.Attempts[0]; at.Stage != StageGreeting || (at.Cause != nil) != tc.cause {
				t.Errorf("attempt = %+v, want stage greeting and a Cause only for a non-reply (%v)", at, tc.cause)
			}
		})
	}
}

// TestHostileCNAME: a CNAME loop reaches this package as a failed lookup, and
// a CNAME to a domain with null MX as that domain's answer under another
// canonical name.
func TestHostileCNAME(t *testing.T) {
	loop := errors.New("CNAME loop")
	t.Run("loop at the domain defers the destination", func(t *testing.T) {
		f := newFakeResolver(DNSSECInsecure)
		f.setMX("example.com", MXLookup{}, loop)
		_, failure, err := newTestPlanner(t, f, nil).plan(context.Background(), "example.com")
		if err != nil || failure == nil || failure.disposition != DispositionTemporary || !errors.Is(failure, loop) {
			t.Fatalf("failure = %+v, err = %v; want temporary", failure, err)
		}
	})
	t.Run("loop at one MX skips only that MX", func(t *testing.T) {
		f := newFakeResolver(DNSSECInsecure)
		f.setMX("example.com", mxs(10, "loop.example.com", 20, "ok.example.com"), nil)
		f.setIP("loop.example.com", IPLookup{}, loop)
		f.setIP("ok.example.com", found("192.0.2.2"), nil)
		plan, failure, err := newTestPlanner(t, f, nil).plan(context.Background(), "example.com")
		if err != nil || failure != nil {
			t.Fatal(failure, err)
		}
		if got := strings.Join(describe(plan), ","); got != "10:loop.example.com:skip,20:ok.example.com:192.0.2.2" {
			t.Errorf("plan = %s", got)
		}
	})
	t.Run("alias of a null MX domain accepts no mail", func(t *testing.T) {
		f := newFakeResolver(DNSSECInsecure)
		null := mxs(0, ".")
		null.CanonicalName = "nomail.example.net"
		f.setMX("example.com", null, nil)
		_, failure, err := newTestPlanner(t, f, nil).plan(context.Background(), "example.com")
		if err != nil || failure == nil || failure.disposition != DispositionPermanent || !errors.Is(failure, errNullMX) {
			t.Fatalf("failure = %+v, err = %v; want permanent null MX", failure, err)
		}
		if q := f.queried(); len(q) != 1 {
			t.Errorf("queries = %v; a null MX must not fall through to addresses", q)
		}
	})
}

// TestHostileLocalPeerBehindAddressCap: loop elimination looks at a whole
// equal-preference group, even when the first host of it already fills
// MaxAddresses. Otherwise a domain that lists this sender next to another
// host could route the message in a circle (RFC 5321 §5.1).
func TestHostileLocalPeerBehindAddressCap(t *testing.T) {
	f := newFakeResolver(DNSSECInsecure)
	f.setMX("example.com", mxs(10, "a.example.com", 10, "b.example.com"), nil)
	f.setIP("a.example.com", found("192.0.2.1"), nil)
	f.setIP("b.example.com", found("198.51.100.25"), nil) // this sender
	p := newTestPlanner(t, f, func(o *Options) { o.MaxAddresses = 1; o.AllowSingleAddress = true })
	plan, failure, err := p.plan(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if failure == nil || !errors.Is(failure, errRoutingLoop) {
		t.Errorf("plan = %v, failure = %v; want the routing loop", describe(plan), failure)
	}
}

// TestHostileTLSAUnknownState: a secure answer in a state this package does
// not know is a failed lookup, never permission to go on without DANE.
func TestHostileTLSAUnknownState(t *testing.T) {
	f := newFakeResolver(DNSSECSecure)
	f.setTLSA("_25._tcp.mx.example.com", TLSALookup{State: "future", Security: DNSSECSecure}, nil)
	d := daneDeliverer(t, f, DANEOpportunistic, nil)
	got, err := d.lookupDANE(context.Background(), "example.com", secureStep("mx.example.com"))
	if err != nil || !errors.Is(got.err, errTLSALookup) {
		t.Errorf("lookupDANE = %+v, %v; want errTLSALookup", got, err)
	}
}

// TestTestingPolicyMismatchProceeds: an MX outside a "testing" policy is
// reported and still used (RFC 8461 §5); only "enforce" skips it.
func TestTestingPolicyMismatchProceeds(t *testing.T) {
	d := daneDeliverer(t, newFakeResolver(DNSSECSecure), DANEOpportunistic, nil)
	for mode, skipped := range map[string]bool{"testing": false, "enforce": true} {
		a := d.planTLS(tlsInput{domain: "example.com", step: secureStep("other.example.net"), sts: stsDecision(mode)})
		if (a.skip != nil) != skipped {
			t.Errorf("%s: skip = %v, want skipped = %v", mode, a.skip, skipped)
		}
		if p := a.report.policies()[0]; p.Kind != PolicyMTASTS || !errors.Is(p.Cause, errMTASTSMXMismatch) {
			t.Errorf("%s: report = %+v, want the MX mismatch", mode, p)
		}
	}
}

// recordingJar offers a cookie for every request and records the answers.
type recordingJar struct{ set int }

func (j *recordingJar) SetCookies(*url.URL, []*http.Cookie) { j.set++ }
func (j *recordingJar) Cookies(*url.URL) []*http.Cookie {
	return []*http.Cookie{{Name: "session", Value: "secret"}}
}

// TestPolicyFetchIgnoresCallerCookies: Options.HTTPClient may be shared with
// other code. Its cookies must neither reach a policy host nor be set by one.
func TestPolicyFetchIgnoresCallerCookies(t *testing.T) {
	ps := newPolicyServer(t)
	ps.setHandler(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "track", Value: "1"})
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(enforcePolicy))
	})
	jar := &recordingJar{}
	ps.client.Jar = jar
	d, err := New(&Options{HTTPClient: ps.client, DisableLoopElimination: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.fetchPolicy(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if got := ps.sent[0].Get("Cookie"); got != "" || jar.set != 0 {
		t.Errorf("policy fetch sent Cookie %q and stored %d answers in the caller's jar", got, jar.set)
	}
	if ps.client.Jar != jar {
		t.Error("the caller's client was changed")
	}
}

// TestRecipientDecidedTwicePanics: a second decision for one recipient is a
// bug in this package that could turn a delivered recipient into a retried
// one, so it must not pass silently.
func TestRecipientDecidedTwicePanics(t *testing.T) {
	o := newDestinationOutcomes("example.com", []Recipient{{Address: "a@example.com"}})
	o.finish(0, DispositionDelivered, nil, statusNone, nil, 0)
	defer func() {
		if recover() == nil {
			t.Error("the second decision was accepted")
		}
		if got := o.result.Recipients[0].Disposition; got != DispositionDelivered {
			t.Errorf("disposition = %s, want the first decision", got)
		}
	}()
	o.finish(0, DispositionTemporary, nil, statusNone, nil, 0)
}

// TestCapNeverProvesNoMXCanTakeIt: "no MX host can take the message" is a
// permanent verdict about every MX, so it must not be drawn while
// MaxAddresses left one untried.
func TestCapNeverProvesNoMXCanTakeIt(t *testing.T) {
	deliver := func(e *engine, opts *smtp.MailOptions) RecipientOutcome {
		res, err := e.d.Deliver(context.Background(), &Request{
			EnvelopeFrom: "sender@sender.test",
			Message:      e.source(testBody),
			MailOptions:  opts,
			Destinations: oneDestination("example.com", "a@example.com"),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Destinations[0].Recipients[0]
	}
	eightBit := &smtp.MailOptions{Transport: &smtp.TransportOptions{Body: smtp.BodyType8BitMIME}}
	requireTLS := &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{RequireTLS: true}}
	cases := []struct {
		name  string
		limit int
		opts  *smtp.MailOptions
		setup func(*engine)
		want  Disposition
	}{
		{"no cap: every MX was asked", 0, eightBit, nil, DispositionPermanent},
		{"cap equal to the number of addresses", 3, eightBit, nil, DispositionPermanent},
		{"an MX was not tried", 2, eightBit, nil, DispositionTemporary},
		{"an MX was not tried, REQUIRETLS", 2, requireTLS, nil, DispositionTemporary},
		{"no cap, REQUIRETLS", 0, requireTLS, nil, DispositionPermanent},
		{"the untried MX has a failing address lookup", 2, eightBit, func(e *engine) {
			e.dns.setIP("mx3.example.com", IPLookup{}, errors.New("SERVFAIL"))
		}, DispositionTemporary},
		{"an address of a tried MX was not tried", 3, eightBit, func(e *engine) {
			e.dns.setIP("mx3.example.com", found("192.0.2.3", "192.0.2.4"), nil)
		}, DispositionTemporary},
		{"the rest was removed by loop elimination, not by the cap", 2, eightBit, func(e *engine) {
			e.dns.setIP("mx2.example.com", found("198.51.100.25"), nil) // this sender
		}, DispositionPermanent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, func(o *Options) {
				o.MaxAddresses = tc.limit
				o.DisableLoopElimination = false
				o.LocalNames = []string{"sender.test"}
				o.LocalAddresses = addrs("198.51.100.25")
			})
			for i := 1; i <= 4; i++ {
				e.net.add(fmt.Sprintf("192.0.2.%d", i), newFakePeer(t))
			}
			e.mx("example.com", 10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2", 30, "mx3.example.com", "192.0.2.3")
			if tc.setup != nil {
				tc.setup(e)
			}
			if out := deliver(e, tc.opts); out.Disposition != tc.want {
				t.Errorf("outcome = %+v, want %s", out, tc.want)
			}
		})
	}
}

// movableDeadline is a context whose deadline a test moves into the past; its
// own timer never fires.
type movableDeadline struct {
	context.Context
	past *atomic.Bool
}

func newMovableDeadline() movableDeadline {
	return movableDeadline{context.Background(), new(atomic.Bool)}
}

func (c movableDeadline) Deadline() (time.Time, bool) {
	if c.past.Load() {
		return time.Now().Add(-time.Second), true
	}
	return time.Now().Add(time.Minute), true
}

// expireAfter moves the deadline into the past once the client has read reply.
// The peer cannot do that itself: when it answers, the client may not be waiting
// for the reply yet, and would then rightly find that its time is up.
func (c movableDeadline) expireAfter(reply string) func(*Options) {
	return func(o *Options) {
		dial := o.Dial
		o.Dial = func(ctx context.Context, req *DialRequest) (net.Conn, error) {
			conn, err := dial(ctx, req)
			if err != nil {
				return nil, err
			}
			return replyWatcher{conn, []byte(reply), func() { c.past.Store(true) }}, nil
		}
	}
}

type replyWatcher struct {
	net.Conn
	reply []byte
	seen  func()
}

func (w replyWatcher) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if bytes.Contains(p[:n], w.reply) {
		w.seen()
	}
	return n, err
}

type closeFunc struct {
	io.Reader
	onClose func()
}

func (c closeFunc) Close() error { c.onClose(); return nil }

// TestDeadlineAfterTheReply: a reply that arrived in time decides its
// recipients. The deadline passing right after it is a call error only when
// it kept a recipient from the next MX host.
func TestDeadlineAfterTheReply(t *testing.T) {
	cases := []struct {
		name, mail, final string
		mxs               int
		want              Disposition
		callErr           bool
	}{
		{"accepted", "", "250 2.0.0 ok", 2, DispositionDelivered, false},
		{"refused for good", "", "550 5.7.1 no", 2, DispositionPermanent, false},
		{"refused for now, no other MX", "", "451 4.3.0 later", 1, DispositionTemporary, false},
		{"refused for now, another MX left", "", "451 4.3.0 later", 2, DispositionTemporary, true},
		{"MAIL refused, no other MX", "451 4.3.0 later", "", 1, DispositionTemporary, false},
		{"MAIL refused, another MX left", "451 4.3.0 later", "", 2, DispositionTemporary, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := newMovableDeadline()
			var mutate func(*Options)
			p1, p2 := newFakePeer(t), newFakePeer(t)
			if tc.mail != "" {
				mutate = ctx.expireAfter(tc.mail)
				p1.mail = func(string) string { return tc.mail }
			}
			e := newEngine(t, mutate)
			p1.data = func(string) string { return tc.final }
			e.net.add("192.0.2.1", p1)
			e.net.add("192.0.2.2", p2)
			hosts := []any{10, "mx1.example.com", "192.0.2.1", 20, "mx2.example.com", "192.0.2.2"}
			e.mx("example.com", hosts[:3*tc.mxs]...)
			res, err := e.d.Deliver(ctx, &Request{
				EnvelopeFrom: "sender@sender.test",
				Message: MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
					return closeFunc{strings.NewReader(testBody), func() { ctx.past.Store(true) }}, nil
				}},
				Destinations: oneDestination("example.com", "a@example.com"),
			}, nil)
			if tc.callErr != errors.Is(err, context.DeadlineExceeded) || (err != nil) != tc.callErr {
				t.Errorf("err = %v, want the deadline: %v", err, tc.callErr)
			}
			out := res.Destinations[0].Recipients[0]
			if out.Disposition != tc.want || out.Reply == nil {
				t.Errorf("outcome = %+v, want %s with the server's reply", out, tc.want)
			}
			if n := len(res.Destinations[0].Attempts); n != 1 || p2.sessionCount() != 0 {
				t.Errorf("%d attempts, %d sessions on the second MX; want one attempt", n, p2.sessionCount())
			}
		})
	}
}

// TestDeadlineBeforeALocalRefusal: when the deadline passes before a RCPT the
// client refuses to send, the call ended; the recipient did not fail here.
func TestDeadlineBeforeALocalRefusal(t *testing.T) {
	ctx := newMovableDeadline()
	const accepted = "250 2.1.0 sender accepted"
	e := newEngine(t, ctx.expireAfter(accepted))
	p := newFakePeer(t)
	p.mail = func(string) string { return accepted }
	e.net.add("192.0.2.1", p)
	e.mx("example.com", 10, "mx1.example.com", "192.0.2.1")
	res, err := e.d.Deliver(ctx, &Request{
		EnvelopeFrom: "sender@sender.test",
		Message:      e.source(testBody),
		// The peer does not advertise X-NEW, so the client refuses the RCPT.
		Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: &smtp.RcptOptions{Extra: []smtp.Param{{Keyword: "X-NEW", Value: "1"}}}}}}},
	}, nil)
	if !errors.Is(err, context.DeadlineExceeded) || dispositions(res.Destinations[0]) != "not-attempted" {
		t.Errorf("err = %v, disposition %s; want the deadline and not-attempted", err, dispositions(res.Destinations[0]))
	}
}

// TestDateTimeRule: only RFC 3339 §5.6 date-times that stay valid in UTC.
// time.Parse accepts more, and validation cannot be tightened after release.
func TestDateTimeRule(t *testing.T) {
	for s, want := range map[string]bool{
		"2027-01-01T00:00:00Z":          true,
		"2027-01-01T00:00:00.25Z":       true,
		"2027-01-01T00:00:00+23:59":     true,
		"2027-01-01T00:00:00.123-05:30": true,
		"2027-01-01T0:00:00Z":           false,
		"2027-01-01T0:00:00.123Z":       false,
		"2027-01-01T00:00:00,25Z":       false,
		"2027-01-01T00:00:00+24:00":     false,
		"2027-01-01T00:00:00+05:60":     false,
		"2027-01-01T00:00:00":           false,
		"2027-01-01 00:00:00Z":          false,
		"9999-12-31T23:59:59Z":          true,
		"9999-12-31T23:59:59-00:01":     false, // year 10000 in UTC
		"0000-01-01T00:00:00+00:01":     false, // year -1 in UTC
		"":                              false,
	} {
		if got := isDateTime(s); got != want {
			t.Errorf("isDateTime(%q) = %v, want %v", s, got, want)
		}
	}
}

// TestSubmitterLiteralWithQuote: found by FuzzRequestRules. smtpclient
// refuses such a mailbox at every MX.
func TestSubmitterLiteralWithQuote(t *testing.T) {
	for s, want := range map[string]bool{`a@[x:0"]`: false, "a@[x:0]": true} {
		if got := isMailbox(s); got != want {
			t.Errorf("isMailbox(%q) = %v, want %v", s, got, want)
		}
	}
}
