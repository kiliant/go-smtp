package smtpdeliver

// Fuzz targets for routing, TLSA matching and outcome assembly (T30). The
// invariants hold for arbitrary resolver answers: no panic, routes ordered
// by preference and within the address cap, and every recipient decided
// exactly once.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
)

var fuzzStates = []LookupState{LookupFound, LookupNotFound, "garbage"}
var fuzzSecurity = []DNSSECStatus{DNSSECSecure, DNSSECInsecure, DNSSECBogus, DNSSECIndeterminate, DNSSECUnvalidated, "odd"}

// FuzzRoutePlan builds an MX answer and address answers from the input and
// checks the route invariants.
func FuzzRoutePlan(f *testing.F) {
	f.Add([]byte{0, 1, 10, 'a', 20, 'b'}, "mx.sender.test", uint8(0), false)
	f.Add([]byte{0, 0}, "", uint8(2), true)
	f.Add([]byte{0, 1, 0, '.'}, "", uint8(1), false)
	f.Add([]byte{0, 1, 10, 1, 20, 2}, "ok.example.com,"+strings.Repeat("a", 64)+".example.com,"+strings.Repeat("a.", 200)+"com", uint8(0), false)
	f.Fuzz(func(t *testing.T, data []byte, hosts string, maxAddr uint8, dane bool) {
		if len(data) < 2 {
			return
		}
		fr := newFakeResolver(DNSSECInsecure)
		mx := MXLookup{State: fuzzStates[int(data[0])%len(fuzzStates)], Security: fuzzSecurity[int(data[1])%len(fuzzSecurity)]}
		names := strings.Split(hosts, ",")
		rest := data[2:]
		for i := 0; i+1 < len(rest) && i < 40; i += 2 {
			name := names[int(rest[i+1])%len(names)]
			if rest[i+1]%7 == 0 {
				name = "h" + fmt.Sprint(rest[i+1]) + ".example.com"
			}
			mx.Records = append(mx.Records, MX{Host: name, Preference: uint16(rest[i])})
			addrs := []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, rest[i]}), netip.AddrFrom4([4]byte{127, 0, 0, 1}), {}}
			fr.setIP(strings.ToLower(strings.TrimSuffix(name, ".")), IPLookup{State: fuzzStates[int(rest[i])%len(fuzzStates)], Addresses: addrs[:1+int(rest[i+1])%3], Security: fuzzSecurity[int(rest[i])%len(fuzzSecurity)]}, nil)
		}
		fr.setMX("example.com", mx, nil)
		opts := &Options{Resolver: fr.resolver(), LocalNames: []string{"mx.sender.test"}, MaxAddresses: int(maxAddr % 6), AllowSingleAddress: true}
		if dane {
			opts.DANE = &DANEOptions{}
		}
		d, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		plan, failure, err := d.newRoutePlanner().plan(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("unexpected call error %v", err)
		}
		if failure != nil {
			switch failure.disposition {
			case DispositionTemporary, DispositionPermanent:
			default:
				t.Fatalf("failure disposition %q", failure.disposition)
			}
			if failure.cause == nil || !failure.status.Valid() {
				t.Fatalf("failure without cause or status: %+v", failure)
			}
			return
		}
		addresses, last := 0, -1
		for _, s := range plan.steps {
			if int(s.host.pref) < last {
				t.Fatalf("route not ordered by preference: %v", describe(plan))
			}
			last = int(s.host.pref)
			if s.host.name == "mx.sender.test" {
				t.Fatal("route includes this sender's own name")
			}
			if !s.skipped() {
				addresses++
				if s.addr.IsLoopback() || !usableAddress(s.addr) {
					t.Fatalf("route dials %s", s.addr)
				}
			}
		}
		if addresses == 0 {
			t.Fatal("a successful plan has no address to try")
		}
		if d.maxAddresses > 0 && addresses > d.maxAddresses {
			t.Fatalf("%d addresses exceed the cap %d", addresses, d.maxAddresses)
		}
	})
}

// FuzzVerifyDANE matches arbitrary TLSA records against a fixed chain: no
// panic, and success only for a usable record that genuinely matches.
func FuzzVerifyDANE(f *testing.F) {
	p := newTestPKI(f)
	leaf := p.leaf(f, "mx.example.com", []string{"mx.example.com"}, false)
	spki := sha256.Sum256(leaf.cert.RawSubjectPublicKeyInfo)
	f.Add(uint8(3), uint8(1), uint8(1), spki[:])
	f.Add(uint8(2), uint8(0), uint8(0), p.root.Raw)
	f.Add(uint8(1), uint8(1), uint8(1), spki[:])
	f.Add(uint8(3), uint8(9), uint8(1), []byte{})
	f.Fuzz(func(t *testing.T, usage, selector, mtype uint8, assoc []byte) {
		r := TLSA{Usage: usage, Selector: selector, MatchingType: mtype, Association: assoc}
		if !usableTLSA(r) {
			return // lookupDANE never passes unusable records on
		}
		err := verifyDANE(leaf.chain, []TLSA{r}, []string{"mx.example.com"}, time.Now())
		if err != nil {
			return
		}
		matched := false
		for _, c := range leaf.chain {
			matched = matched || tlsaMatches(r, c)
		}
		if !matched {
			t.Fatalf("record %d %d %d authenticated without matching any certificate", usage, selector, mtype)
		}
	})
}

// FuzzOutcomes drives destinationOutcomes with an arbitrary sequence of
// decisions and checks that every recipient ends decided exactly once, in
// input order, with a known disposition.
func FuzzOutcomes(f *testing.F) {
	f.Add(uint8(3), []byte{0, 1, 2, 3, 4, 5})
	f.Add(uint8(1), []byte{})
	f.Fuzz(func(t *testing.T, n uint8, ops []byte) {
		count := int(n%8) + 1
		var rcpts []Recipient
		for i := range count {
			rcpts = append(rcpts, Recipient{Address: fmt.Sprintf("r%d@x", i%3)})
		}
		o := newDestinationOutcomes("example.com", rcpts)
		dispositions := []Disposition{DispositionDelivered, DispositionPermanent, DispositionIndeterminate, DispositionTemporary}
		for k, op := range ops {
			pending := o.pending()
			if len(pending) == 0 {
				break
			}
			i := pending[int(op)%len(pending)]
			d := dispositions[int(op>>4)%len(dispositions)]
			reply := &smtp.RecipientResult{Code: 250 + int(op)%300}
			if d == DispositionTemporary {
				o.defer_(i, reply, nil, k)
				continue
			}
			o.finish(i, d, reply, smtp.EnhancedCode{}, nil, k)
		}
		o.exhaust(exhaustionTally{requireTLS: len(ops)%2 == 0, tlsRequirement: len(ops) % 3})
		if len(o.result.Recipients) != count {
			t.Fatalf("%d outcomes for %d recipients", len(o.result.Recipients), count)
		}
		for i, r := range o.result.Recipients {
			if r.Address != rcpts[i].Address {
				t.Fatalf("outcome %d is for %q, want %q: input order lost", i, r.Address, rcpts[i].Address)
			}
			switch r.Disposition {
			case DispositionDelivered, DispositionPermanent, DispositionIndeterminate, DispositionTemporary:
			default:
				t.Fatalf("outcome %d left undecided: %+v", i, r)
			}
			if !o.final[i] {
				t.Fatalf("outcome %d not final", i)
			}
		}
	})
}

// FuzzLookupDANE feeds arbitrary TLSA answers to TLS discovery. Records may
// authenticate a server only when a secure, found answer carried them, and an
// answer whose validation failed is never permission to fall back.
func FuzzLookupDANE(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte{3, 1, 1}, uint8(32), false)
	f.Add(uint8(0), uint8(2), []byte{3, 1, 1}, uint8(32), false)
	f.Add(uint8(2), uint8(0), []byte{}, uint8(0), true)
	f.Add(uint8(0), uint8(0), []byte{1, 1, 1, 2, 0, 0}, uint8(200), true)
	f.Fuzz(func(t *testing.T, state, security uint8, records []byte, size uint8, lookupFails bool) {
		answer := TLSALookup{State: fuzzStates[int(state)%len(fuzzStates)], Security: fuzzSecurity[int(security)%len(fuzzSecurity)]}
		for i := 0; i+2 < len(records) && i < 60; i += 3 {
			answer.Records = append(answer.Records, TLSA{Usage: records[i], Selector: records[i+1], MatchingType: records[i+2], Association: bytes.Repeat([]byte{records[i]}, int(size))})
		}
		var lookupErr error
		if lookupFails {
			lookupErr = errors.New("SERVFAIL")
		}
		fr := newFakeResolver(DNSSECSecure)
		fr.setTLSA("_25._tcp.mx.example.com", answer, lookupErr)
		d, err := New(&Options{Resolver: fr.resolver(), DANE: &DANEOptions{}, DisableLoopElimination: true})
		if err != nil {
			t.Fatal(err)
		}
		step := routeStep{host: routeHost{name: "mx.example.com", security: DNSSECSecure}, addr: netip.MustParseAddr("192.0.2.1"), addrSecurity: DNSSECSecure}
		got, err := d.lookupDANE(context.Background(), "example.com", step)
		if err != nil {
			t.Fatalf("unexpected call error %v", err)
		}
		validated := answer.Security == DNSSECSecure || answer.Security == DNSSECInsecure
		if (lookupFails || !validated) && got.err == nil {
			t.Fatalf("a failed lookup (%v, security %q) was not a failure: %+v", lookupErr, answer.Security, got)
		}
		usable := 0
		for _, r := range answer.Records {
			if usableTLSA(r) {
				usable++
			}
		}
		secureFound := !lookupFails && answer.State == LookupFound && answer.Security == DNSSECSecure && len(answer.Records) > 0
		switch got.state {
		case daneUsable:
			if !secureFound || len(got.records) != usable || usable == 0 {
				t.Fatalf("usable records from %+v: %+v", answer, got)
			}
		case daneUnusable:
			if !secureFound || usable != 0 {
				t.Fatalf("state unusable for %+v", answer)
			}
		case daneNone:
			if secureFound && got.err == nil {
				t.Fatalf("a secure TLSA RRset was ignored: %+v", answer)
			}
		}
	})
}

// policyTransport answers every policy fetch with one body.
type policyTransport struct{ body string }

func (p policyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader(p.body)),
		Request:    r,
	}, nil
}

// FuzzDiscoverPolicy feeds arbitrary TXT answers and policy bodies to MTA-STS
// discovery. A policy may apply only when exactly one STS record was found
// and the body parses on its own.
func FuzzDiscoverPolicy(f *testing.F) {
	f.Add(uint8(0), uint8(1), "v=STSv1; id=a1;", enforcePolicy, false)
	f.Add(uint8(0), uint8(1), "v=STSv1; id=a1;\nv=STSv1; id=a2;", enforcePolicy, false)
	f.Add(uint8(1), uint8(1), "v=STSv1; id=a1;", enforcePolicy, false)
	f.Add(uint8(2), uint8(5), "v=spf1 -all", "", true)
	f.Fuzz(func(t *testing.T, state, security uint8, records, body string, lookupFails bool) {
		answer := TXTLookup{State: fuzzStates[int(state)%len(fuzzStates)], Security: fuzzSecurity[int(security)%len(fuzzSecurity)]}
		if records != "" {
			answer.Records = strings.Split(records, "\n")
		}
		var lookupErr error
		if lookupFails {
			lookupErr = errors.New("SERVFAIL")
		}
		fr := newFakeResolver(DNSSECInsecure)
		fr.setTXT("_mta-sts.example.com", answer, lookupErr)
		d, err := New(&Options{
			Resolver:               fr.resolver(),
			HTTPClient:             &http.Client{Transport: policyTransport{body}},
			MTASTS:                 &MTASTSOptions{Cache: NewMemoryPolicyCache(nil)},
			DisableLoopElimination: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		dec, err := d.mtasts.evaluate(context.Background(), "example.com", false)
		if err != nil {
			t.Fatalf("unexpected call error %v", err)
		}
		if dec.deferred {
			t.Fatal("deferred without a cache failure")
		}
		if dec.policy == nil {
			if dec.result.Applied {
				t.Fatalf("applied without a policy: %+v", dec.result)
			}
			return
		}
		parsed, parseErr := parsePolicy([]byte(body))
		if lookupFails || answer.State != LookupFound || countSTSCandidates(answer.Records) != 1 || parseErr != nil || parsed.Mode != dec.policy.Mode {
			t.Fatalf("policy %+v applied from TXT %+v and body %q (parse error %v)", dec.policy, answer, body, parseErr)
		}
	})
}

// pumpConn is the server end of a net.Pipe that always drains its peer, as a
// socket's receive buffer would. A server that writes while the client is
// still writing then cannot deadlock, and no loopback port is used up.
type pumpConn struct {
	net.Conn
	mu   sync.Mutex
	cond *sync.Cond
	buf  bytes.Buffer
	err  error
}

func newPumpConn(conn net.Conn) *pumpConn {
	c := &pumpConn{Conn: conn}
	c.cond = sync.NewCond(&c.mu)
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := conn.Read(b)
			c.mu.Lock()
			c.buf.Write(b[:n])
			c.err = err
			c.cond.Broadcast()
			c.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return c
}

func (c *pumpConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.buf.Len() == 0 && c.err == nil {
		c.cond.Wait()
	}
	if c.buf.Len() > 0 {
		return c.buf.Read(p)
	}
	return 0, c.err
}

// Replies a hostile server may choose from. Before the content each entry is
// one reply: a server that sends extra replies to desynchronise the client
// can as easily refuse a message it keeps, which no client can detect.
var (
	fuzzGreetings = []string{"220 ok", "220-multi\r\n220 line", "421 busy", "554 no", "garbage", "", "220"}
	fuzzEHLO      = [][]string{nil, {"PIPELINING"}, {"PIPELINING", "ENHANCEDSTATUSCODES", "SIZE 10"}, {"STARTTLS"}, {"SIZE x", "\x00"}}
	fuzzMail      = []string{"250 ok", "250 2.1.0 ok", "250-a\r\n250 b", "451 later", "550 no", "421 bye", "354 what", "25", "999 x", "251 ok"}
	fuzzRcpt      = []string{"250 ok", "251 forwarded", "252 maybe", "450 later", "550 no", "552 full", "354 what", "2", "250-a\r\n550 b", "421 bye"}
	fuzzFinal     = []string{"250 ok", "250 2.0.0 ok", "252 maybe", "200", "451 later", "554 no", "421 bye", "354 again", "300 x", "", "25x no", "999 x", "250-a\r\n451 b", "250 ok\r\n550 extra", "4"}
)

// FuzzDeliverReplies runs whole deliveries against up to three MX hosts whose
// every reply the input chooses. Whatever the servers say, no recipient's
// message may reach two servers that can have kept it, and an outcome other
// than delivered or indeterminate promises that none did.
func FuzzDeliverReplies(f *testing.F) {
	f.Add(uint8(0), []byte{0, 1, 0, 0, 0, 0})
	f.Add(uint8(1), []byte{0, 1, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	f.Add(uint8(2), []byte{0, 1, 0, 0, 0, 3, 4, 0, 1, 0, 0, 0, 0, 0})
	f.Add(uint8(1), []byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, n uint8, script []byte) {
		next := func() int {
			if len(script) == 0 {
				return 0
			}
			b := script[0]
			script = script[1:]
			return int(b)
		}
		var rcpts []Recipient
		for i := range int(n%3) + 1 {
			rcpts = append(rcpts, Recipient{Address: fmt.Sprintf("r%d@example.com", i)})
		}

		var mu sync.Mutex
		mayHaveKept := map[string]int{}
		accepted := map[string]int{}
		fr := newFakeResolver(DNSSECInsecure)
		mx := MXLookup{State: LookupFound, Security: DNSSECInsecure}
		peers := map[netip.Addr]*fakePeer{}
		for i := range 3 {
			p := &fakePeer{greeting: fuzzGreetings[next()%len(fuzzGreetings)], ext: fuzzEHLO[next()%len(fuzzEHLO)]}
			mailReply := fuzzMail[next()%len(fuzzMail)]
			p.mail = func(string) string { return mailReply }
			final := next()
			drop := final >= 200
			p.dropAfterDot = drop
			p.dropOnDATA = final >= 180 && final < 200
			finalReply := fuzzFinal[final%len(fuzzFinal)]
			p.data = func(string) string { return finalReply }
			replies := map[string]string{}
			for _, r := range rcpts {
				replies[r.Address] = fuzzRcpt[next()%len(fuzzRcpt)]
			}
			p.rcpt = func(addr string) string { return replies[addr] }
			p.garbageAfterData = next()%2 == 1
			p.onContent = func(got []string, reply string) {
				mu.Lock()
				defer mu.Unlock()
				for _, r := range got {
					if drop || (!strings.HasPrefix(reply, "4") && !strings.HasPrefix(reply, "5")) {
						mayHaveKept[r]++
					}
					if !drop && strings.HasPrefix(reply, "2") {
						accepted[r]++
					}
				}
			}
			addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
			host := fmt.Sprintf("mx%d.example.com", i)
			mx.Records = append(mx.Records, MX{Host: host, Preference: uint16(i)})
			fr.setIP(host, found(addr.String()), nil)
			peers[addr] = p
		}
		fr.setMX("example.com", mx, nil)

		var servers sync.WaitGroup
		d, err := New(&Options{
			Resolver:               fr.resolver(),
			DisableLoopElimination: true,
			Identity:               "sender.test",
			Dial: func(_ context.Context, req *DialRequest) (net.Conn, error) {
				client, server := net.Pipe()
				servers.Add(1)
				go func() {
					defer servers.Done()
					defer server.Close()
					peers[req.Address.Addr()].serve(newPumpConn(server))
				}()
				return client, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := d.Deliver(ctx, &Request{
			EnvelopeFrom: "sender@sender.test",
			Message: MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(testBody)), nil
			}},
			Destinations: []Destination{{Domain: "example.com", Recipients: rcpts}},
		}, nil)
		if err != nil {
			t.Fatalf("Deliver = %v; server behaviour is an outcome, never a call error", err)
		}
		servers.Wait()

		dr := res.Destinations[0]
		if len(dr.Recipients) != len(rcpts) {
			t.Fatalf("%d outcomes for %d recipients", len(dr.Recipients), len(rcpts))
		}
		for i, out := range dr.Recipients {
			addr := rcpts[i].Address
			if out.Address != addr {
				t.Fatalf("outcome %d is for %q, want %q", i, out.Address, addr)
			}
			if mayHaveKept[addr] > 1 {
				t.Fatalf("%d servers may have kept the message for %s: %+v", mayHaveKept[addr], addr, dr)
			}
			switch out.Disposition {
			case DispositionDelivered:
				if accepted[addr] != 1 {
					t.Fatalf("%s delivered without a 2yz final reply: %+v", addr, dr)
				}
			case DispositionIndeterminate:
			case DispositionTemporary, DispositionPermanent:
				if mayHaveKept[addr] != 0 {
					t.Fatalf("%s is %s although a server may have kept the message: %+v", addr, out.Disposition, dr)
				}
			default:
				t.Fatalf("%s has disposition %q", addr, out.Disposition)
			}
		}
	})
}

// requestFields places one arbitrary string in one caller-supplied field of a
// request. A field added to the shared vocabulary belongs here too.
var requestFields = []func(req *Request, v string){
	func(req *Request, v string) { req.EnvelopeFrom = v },
	func(req *Request, v string) { req.Destinations[0].Recipients[0].Address = v },
	func(req *Request, v string) {
		req.MailOptions.Transport = &smtp.TransportOptions{SMTPUTF8: true}
		req.EnvelopeFrom = v
	},
	func(req *Request, v string) {
		req.MailOptions.Transport = &smtp.TransportOptions{SMTPUTF8: true}
		req.Destinations[0].Recipients[0].Address = v
	},
	func(req *Request, v string) { req.MailOptions.Auth = v },
	func(req *Request, v string) {
		req.MailOptions.Transport = &smtp.TransportOptions{Body: smtp.BodyType(v)}
	},
	func(req *Request, v string) {
		req.MailOptions.Delivery = &smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{Return: smtp.DSNReturn(v)}}
	},
	func(req *Request, v string) {
		req.MailOptions.Delivery = &smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{EnvelopeID: v}}
	},
	func(req *Request, v string) {
		req.MailOptions.Delivery = &smtp.DeliveryOptions{DeliverBy: &smtp.DeliverByOptions{Seconds: 1, Mode: v}}
	},
	func(req *Request, v string) {
		req.MailOptions.Delivery = &smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldUntil: v}}
	},
	func(req *Request, v string) {
		req.MailOptions.Delivery = &smtp.DeliveryOptions{MTPriority: smtp.MTPriority(v)}
	},
	func(req *Request, v string) { req.MailOptions.Legacy = &smtp.LegacyOptions{Solicit: v} },
	func(req *Request, v string) { req.MailOptions.Legacy = &smtp.LegacyOptions{Submitter: v} },
	func(req *Request, v string) {
		req.MailOptions.Delivery = &smtp.DeliveryOptions{DSN: &smtp.DSNMailOptions{EnvelopeID: "id@host.test"}}
		req.MailOptions.Legacy = &smtp.LegacyOptions{TransitID: v}
	},
	func(req *Request, v string) { req.MailOptions.Extra = []smtp.Param{{Keyword: "X-NEW", Value: v}} },
	func(req *Request, v string) {
		req.Destinations[0].Recipients[0].Options.Extra = []smtp.Param{{Keyword: "X-NEW", Value: v}}
	},
	func(req *Request, v string) {
		req.Destinations[0].Recipients[0].Options.Delivery = &smtp.RecipientDeliveryOptions{DSN: &smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{smtp.DSNNotify(v)}}}
	},
	func(req *Request, v string) {
		req.Destinations[0].Recipients[0].Options.Delivery = &smtp.RecipientDeliveryOptions{DSN: &smtp.DSNRcptOptions{OriginalType: v, Original: "a@example.com"}}
	},
	func(req *Request, v string) {
		req.Destinations[0].Recipients[0].Options.Delivery = &smtp.RecipientDeliveryOptions{DSN: &smtp.DSNRcptOptions{OriginalType: "rfc822", Original: v}}
	},
	func(req *Request, v string) {
		req.Destinations[0].Recipients[0].Options.Delivery = &smtp.RecipientDeliveryOptions{RRVS: &smtp.RRVSOptions{Timestamp: v}}
	},
	func(req *Request, v string) {
		req.Destinations[0].Recipients[0].Options.Delivery = &smtp.RecipientDeliveryOptions{RRVS: &smtp.RRVSOptions{Timestamp: "2026-01-01T00:00:00Z", Disposition: v}}
	},
	func(req *Request, v string) {
		n, _ := strconv.ParseInt(v, 10, 64)
		req.MailOptions.Delivery = &smtp.DeliveryOptions{FutureRelease: &smtp.FutureReleaseOptions{HoldForSeconds: n}}
	},
	func(req *Request, v string) {
		n, _ := strconv.ParseInt(v, 10, 64)
		req.MailOptions.Delivery = &smtp.DeliveryOptions{DeliverBy: &smtp.DeliverByOptions{Seconds: n, Mode: "N"}}
	},
}

// FuzzRequestRules compares request validation with smtpclient. A value that
// validation accepts and smtpclient refuses although the server advertises
// everything would fail at every MX host, looking like the servers' fault.
// Validation can only be loosened after the first release, so such a gap must
// be found before it. pad repeats the value to reach the length limits.
func FuzzRequestRules(f *testing.F) {
	for i, v := range []string{
		"a@example.com", `"a \" b"@example.com`, "ü@example.com", "ü@exämple.com", "<>", "8BITMIME", "FULL", "id=1+2", "R",
		"2027-01-01T00:00:00Z", "-9", "net.example:ADV,org.example:X", "a@[IPv6:2001:db8::1]", "YWJj:60", "value", "x=y", "NEVER",
		"rfc822", "o r", "2026-01-01T00:00:00Z", "C", "999999999", "-999999999",
	} {
		f.Add(uint8(i), v, uint16(0))
	}
	f.Add(uint8(12), "a", uint16(4082))
	f.Add(uint8(12), "a", uint16(4083))
	f.Add(uint8(18), "=", uint16(maxCommandText-32))
	f.Fuzz(func(t *testing.T, field uint8, v string, pad uint16) {
		if len(v) > 0 && pad > 0 {
			v = strings.Repeat(v[:1], int(pad)%(maxCommandText+64)) + v
			if int(field)%len(requestFields) == 12 && !strings.Contains(v, "@") {
				v += "@example.com"
			}
		}
		req := &Request{
			EnvelopeFrom: "sender@sender.test",
			MailOptions:  &smtp.MailOptions{},
			Message:      MessageSource{Open: func(context.Context, *OpenMessageOptions) (io.ReadCloser, error) { return nil, errors.New("not read") }},
			Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: &smtp.RcptOptions{}}}}},
		}
		requestFields[int(field)%len(requestFields)](req, v)
		d, err := New(&Options{DisableLoopElimination: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.validateRequest(req); err != nil {
			return
		}
		const latest = "9999-12-31T23:59:59Z"
		if dl := req.MailOptions.Delivery; dl != nil && dl.FutureRelease != nil && dl.FutureRelease.HoldUntil != "" {
			limit, _ := time.Parse(time.RFC3339, latest)
			if until, err := time.Parse(time.RFC3339, dl.FutureRelease.HoldUntil); err == nil && until.After(limit) {
				return // past what the peer offers: a server limit, not a rule
			}
		}

		peer := &fakePeer{greeting: "220 peer.test", ext: []string{
			"PIPELINING", "8BITMIME", "SMTPUTF8", "SIZE", "CHUNKING", "BINARYMIME", "DSN", "RRVS", "DELIVERBY",
			"FUTURERELEASE 999999999 " + latest, "MT-PRIORITY", "NO-SOLICITING", "MTRK", "SUBMITTER", "AUTH PLAIN", "X-NEW",
		}}
		client, server := net.Pipe()
		served := make(chan struct{})
		go func() {
			defer close(served)
			defer server.Close()
			peer.serve(newPumpConn(server))
		}()
		defer func() { <-served }()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := smtpclient.NewClient(ctx, client, &smtpclient.ClientOptions{Identity: "sender.test"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.Mail(ctx, req.EnvelopeFrom, req.MailOptions, nil); err != nil {
			t.Fatalf("field %d: validation accepts %q, MAIL fails: %v", int(field)%len(requestFields), v, err)
		}
		rcpt := req.Destinations[0].Recipients[0]
		if err := c.Rcpt(ctx, rcpt.Address, rcpt.Options, nil); err != nil {
			t.Fatalf("field %d: validation accepts %q, RCPT fails: %v", int(field)%len(requestFields), v, err)
		}
	})
}
