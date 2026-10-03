package smtpdeliver

// Fuzz targets for routing, TLSA matching and outcome assembly (T30). The
// invariants hold for arbitrary resolver answers: no panic, routes ordered
// by preference and within the address cap, and every recipient decided
// exactly once.

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	smtp "github.com/kiliant/go-smtp"
)

var fuzzStates = []LookupState{LookupFound, LookupNotFound, "garbage"}
var fuzzSecurity = []DNSSECStatus{DNSSECSecure, DNSSECInsecure, DNSSECBogus, DNSSECIndeterminate, DNSSECUnvalidated, "odd"}

// FuzzRoutePlan builds an MX answer and address answers from the input and
// checks the route invariants.
func FuzzRoutePlan(f *testing.F) {
	f.Add([]byte{0, 1, 10, 'a', 20, 'b'}, "mx.sender.test", uint8(0), false)
	f.Add([]byte{0, 0}, "", uint8(2), true)
	f.Add([]byte{0, 1, 0, '.'}, "", uint8(1), false)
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
