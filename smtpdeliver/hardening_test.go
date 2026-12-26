package smtpdeliver

// hardening_test.go — T30's adversarial fixtures: hostile DNS, policy and
// SMTP behaviour that the per-task tests did not cover.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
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
			if out.Disposition != tc.want || out.Attempt != 0 || out.Reply == nil {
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
