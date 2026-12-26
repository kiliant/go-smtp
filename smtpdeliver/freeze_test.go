package smtpdeliver

// Rules that can only be loosened once the package is released (T31).

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	smtp "github.com/kiliant/go-smtp"
)

func TestIdentityRule(t *testing.T) {
	for name, ok := range map[string]bool{
		"":                               true,
		"mail.example.com":               true,
		"localhost":                      true,
		"MAIL.example":                   true,
		"win_host_1.example.com":         true,
		"[192.0.2.1]":                    true,
		"[IPv6:2001:db8::1]":             true,
		"[x-tag:content]":                true,
		"mail.example.com.":              false,
		"192.0.2.1":                      false,
		"2001:db8::1":                    false,
		"[mail.example.com]":             false,
		"[192.0.2.1":                     false,
		"[]":                             false,
		"[":                              false,
		"bad name":                       false,
		"<mail.example>":                 false,
		"a\r\nRSET":                      false,
		"mail..example":                  false,
		"-mail.example":                  false,
		"mäil.example":                   false,
		strings.Repeat("a.", 126) + "a":  true,
		strings.Repeat("a.", 126) + "aa": false,
	} {
		_, err := New(&Options{Identity: name, DisableLoopElimination: true})
		if (err == nil) != ok {
			t.Errorf("New with Identity %q: %v, want accepted %t", name, err, ok)
		}
	}
}

// sentKeywords delivers once to a server that advertises every parameter and
// returns the parameter keywords of the command starting with verb.
func sentKeywords(t *testing.T, verb string, mail *smtp.MailOptions, rcpt *smtp.RcptOptions) []string {
	t.Helper()
	e, p1, _ := twoMX(t, nil, "8BITMIME", "SIZE", "SMTPUTF8", "DSN", "RRVS", "DELIVERBY", "AUTH PLAIN",
		"FUTURERELEASE 86400 2030-01-01T00:00:00Z", "MT-PRIORITY", "NO-SOLICITING", "MTRK", "SUBMITTER", "CONPERM", "CONNEG")
	res, err := e.d.Deliver(context.Background(), &Request{
		EnvelopeFrom: "sender@sender.test", MailOptions: mail, Message: e.source(testBody),
		Destinations: []Destination{{Domain: "example.com", Recipients: []Recipient{{Address: "a@example.com", Options: rcpt}}}},
	}, nil)
	if err != nil || dispositions(res.Destinations[0]) != "delivered" {
		t.Fatalf("Deliver = %+v, %v; want delivered", res, err)
	}
	p1.mu.Lock()
	defer p1.mu.Unlock()
	for _, line := range p1.lines {
		if strings.HasPrefix(line, verb) {
			var out []string
			for _, field := range strings.Fields(line)[2:] {
				keyword, _, _ := strings.Cut(field, "=")
				out = append(out, keyword)
			}
			return out
		}
	}
	t.Fatalf("no %s in %q", verb, p1.lines)
	return nil
}

// TestExtraDoesNotRepeatTypedParameters derives what each typed field sends
// from the wire, so a parameter missing from typedMailParams or
// typedRcptParams fails here.
func TestExtraDoesNotRepeatTypedParameters(t *testing.T) {
	mail := map[string]func(*smtp.MailOptions){
		"AUTH":    func(o *smtp.MailOptions) { o.Auth = "a@example.com" },
		"RET":     func(o *smtp.MailOptions) { o.Delivery.DSN = &smtp.DSNMailOptions{Return: "FULL"} },
		"ENVID":   func(o *smtp.MailOptions) { o.Delivery.DSN = &smtp.DSNMailOptions{EnvelopeID: "id"} },
		"BY":      func(o *smtp.MailOptions) { o.Delivery.DeliverBy = &smtp.DeliverByOptions{Seconds: 60, Mode: "N"} },
		"HOLDFOR": func(o *smtp.MailOptions) { o.Delivery.FutureRelease = &smtp.FutureReleaseOptions{HoldForSeconds: 60} },
		"HOLDUNTIL": func(o *smtp.MailOptions) {
			o.Delivery.FutureRelease = &smtp.FutureReleaseOptions{HoldUntil: "2029-01-01T00:00:00Z"}
		},
		"MT-PRIORITY": func(o *smtp.MailOptions) { o.Delivery.MTPriority = "3" },
		"SOLICIT":     func(o *smtp.MailOptions) { o.Legacy.Solicit = "net.example:ADV" },
		"MTRK ENVID": func(o *smtp.MailOptions) {
			o.Legacy.TransitID = "YWJj"
			o.Delivery.DSN = &smtp.DSNMailOptions{EnvelopeID: "x@host.example"}
		},
		"SUBMITTER": func(o *smtp.MailOptions) { o.Legacy.Submitter = "a@example.com" },
		"CONPERM":   func(o *smtp.MailOptions) { o.Legacy.ConPerm = true },
	}
	for want, set := range mail {
		t.Run("MAIL "+want, func(t *testing.T) {
			opts := func(extra ...smtp.Param) *smtp.MailOptions {
				o := &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{}, Legacy: &smtp.LegacyOptions{}, Extra: extra}
				set(o)
				return o
			}
			sent := sentKeywords(t, "MAIL", opts(), nil)
			expected := strings.Fields(want)
			slices.Sort(sent)
			slices.Sort(expected)
			if !slices.Equal(sent, expected) {
				t.Fatalf("the typed field sent %q, want %q", sent, expected)
			}
			for _, keyword := range sent {
				if err := validateMailOptions("s@example.com", opts(smtp.Param{Keyword: strings.ToLower(keyword), Value: "1"})); err == nil {
					t.Errorf("%s was accepted in Extra beside the typed field", keyword)
				}
			}
			if err := validateMailOptions("s@example.com", opts(smtp.Param{Keyword: "X-NEW"})); err != nil {
				t.Errorf("an unrelated parameter was refused: %v", err)
			}
		})
	}
	rcpt := map[string]func(*smtp.RcptOptions){
		"NOTIFY": func(o *smtp.RcptOptions) { o.Delivery.DSN = &smtp.DSNRcptOptions{Notify: []smtp.DSNNotify{"NEVER"}} },
		"ORCPT": func(o *smtp.RcptOptions) {
			o.Delivery.DSN = &smtp.DSNRcptOptions{OriginalType: "rfc822", Original: "a@example.com"}
		},
		"RRVS":   func(o *smtp.RcptOptions) { o.Delivery.RRVS = &smtp.RRVSOptions{Timestamp: "2026-01-01T00:00:00Z"} },
		"CONNEG": func(o *smtp.RcptOptions) { o.Legacy = &smtp.RecipientLegacyOptions{ConNeg: true} },
	}
	for want, set := range rcpt {
		t.Run("RCPT "+want, func(t *testing.T) {
			opts := func(extra ...smtp.Param) *smtp.RcptOptions {
				o := &smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{}, Extra: extra}
				set(o)
				return o
			}
			if sent := sentKeywords(t, "RCPT", nil, opts()); !slices.Equal(sent, []string{want}) {
				t.Fatalf("the typed field sent %q, want %q", sent, want)
			}
			if err := validateRcptOptions("r", "a@example.com", opts(smtp.Param{Keyword: strings.ToLower(want), Value: "1"})); err == nil {
				t.Errorf("%s was accepted in Extra beside the typed field", want)
			}
			if err := validateRcptOptions("r", "a@example.com", opts(smtp.Param{Keyword: "X-NEW"})); err != nil {
				t.Errorf("an unrelated parameter was refused: %v", err)
			}
		})
	}
}

// TestExtraRepeats covers a parameter given twice in Extra itself.
func TestExtraRepeats(t *testing.T) {
	twice := func(a, b string) []smtp.Param {
		return []smtp.Param{{Keyword: a, Value: "1"}, {Keyword: b, Value: "2"}}
	}
	for _, tc := range []struct {
		a, b string
		ok   bool
	}{
		{"RET", "ret", false},
		{"ENVID", "ENVID", false},
		{"NOTIFY", "Notify", false},
		{"ORCPT", "ORCPT", false},
		{"RET", "ENVID", true},
		{"X-NEW", "X-NEW", true}, // only its specification could forbid that
		{"RET", "RETX", true},
	} {
		mail := validateMailOptions("s@example.com", &smtp.MailOptions{Extra: twice(tc.a, tc.b)})
		rcpt := validateRcptOptions("r", "a@example.com", &smtp.RcptOptions{Extra: twice(tc.a, tc.b)})
		if (mail == nil) != tc.ok || (rcpt == nil) != tc.ok {
			t.Errorf("%s and %s: MAIL %v, RCPT %v; want accepted %t", tc.a, tc.b, mail, rcpt, tc.ok)
		}
	}
}

// TestRequestRulesStricterThanClient lists values smtpclient would send
// although every server must refuse them.
func TestRequestRulesStricterThanClient(t *testing.T) {
	for value, ok := range map[smtp.MTPriority]bool{
		"0": true, "9": true, "-9": true, "": true,
		"10": false, "999": false, "-10": false, "+3": false, "-0": false, "03": false, "-": false, "a": false, "--1": false,
	} {
		err := validateMailOptions("s@example.com", &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{MTPriority: value}})
		if (err == nil) != ok {
			t.Errorf("MTPriority %q: %v, want accepted %t", value, err, ok)
		}
	}
	// Extra stays open for a value a later specification may define.
	if err := validateMailOptions("s@example.com", &smtp.MailOptions{Extra: []smtp.Param{{Keyword: "MT-PRIORITY", Value: "12"}}}); err != nil {
		t.Errorf("Extra: %v", err)
	}
}

// TestRequireTLSNeedsAWayToAuthenticate: without MTA-STS and with the standard
// resolver no MX could ever qualify, so the mail must not bounce for it.
func TestRequireTLSNeedsAWayToAuthenticate(t *testing.T) {
	custom := newFakeResolver(DNSSECInsecure).resolver()
	for name, tc := range map[string]struct {
		opts       Options
		requireTLS bool
		ok         bool
	}{
		"standard resolver":                 {Options{}, true, false},
		"only the address lookup is custom": {Options{Resolver: Resolver{LookupIP: custom.LookupIP}}, true, false},
		"custom MX lookup":                  {Options{Resolver: Resolver{LookupMX: custom.LookupMX}}, true, true},
		"MTA-STS":                           {Options{MTASTS: &MTASTSOptions{Cache: NewMemoryPolicyCache(nil)}}, true, true},
		"not requested":                     {Options{}, false, true},
	} {
		tc.opts.DisableLoopElimination = true
		d, err := New(&tc.opts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = d.validateRequest(&Request{
			MailOptions:  &smtp.MailOptions{Delivery: &smtp.DeliveryOptions{RequireTLS: tc.requireTLS}},
			Message:      stringSource("x"),
			Destinations: oneDestination("example.com", "a@example.com"),
		})
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted %t", name, err, tc.ok)
		}
	}
}

// TestTooManyRecipientsWith552 covers RFC 5321 §4.5.3.1.10: 552 for a full
// transaction is temporary, 552 for a full mailbox is not.
func TestTooManyRecipientsWith552(t *testing.T) {
	const a, b = "a@example.com", "b@example.com"
	for _, tc := range []struct {
		name   string
		first  string // MX1's reply for b; it accepts a
		second string // MX2's reply for b
		want   string
	}{
		{"enhanced code says so", "552 5.5.3 too many recipients", "250 ok", "delivered,delivered"},
		{"no enhanced code beside an accepted recipient", "552 too many", "250 ok", "delivered,delivered"},
		{"every MX is full", "552 5.5.3 too many recipients", "552 5.5.3 too many recipients", "delivered,temporary-failure"},
		{"no enhanced code when alone", "552 too many", "552 too many", "delivered,permanent-failure"},
		{"full mailbox", "552 5.2.2 mailbox full", "250 ok", "delivered,permanent-failure"},
		{"other permanent code", "550 5.5.3 no", "250 ok", "delivered,permanent-failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, p1, p2 := twoMX(t, nil, "ENHANCEDSTATUSCODES")
			reply := func(forB string) func(string) string {
				return func(address string) string {
					if address == b {
						return forB
					}
					return "250 ok"
				}
			}
			p1.rcpt, p2.rcpt = reply(tc.first), reply(tc.second)
			res, err := e.deliver(t, context.Background(), a, b)
			if err != nil {
				t.Fatal(err)
			}
			if got := dispositions(res.Destinations[0]); got != tc.want {
				t.Errorf("dispositions = %s, want %s", got, tc.want)
			}
			out := res.Destinations[0].Recipients[1]
			if out.Disposition != DispositionDelivered && (out.Reply == nil || out.Reply.Code/100 != 5) {
				t.Errorf("the refusal is missing: %+v", out)
			}
			if n := countFor(append(p1.delivered(), p2.delivered()...), a); n != 1 {
				t.Errorf("%s received %d copies, want 1", a, n)
			}
		})
	}
}

// TestDANENeedsAValidatingResolverInEveryMode pins what DANEAudit and
// DNSSECUnvalidated document.
func TestDANENeedsAValidatingResolverInEveryMode(t *testing.T) {
	for _, mode := range []DANEMode{"none", DANEOpportunistic, DANEMandatory, DANEAudit} {
		for _, security := range []DNSSECStatus{DNSSECUnvalidated, "", "odd"} {
			t.Run(fmt.Sprintf("%s/%q", mode, security), func(t *testing.T) {
				e, _, _ := twoMX(t, func(o *Options) {
					if mode != "none" {
						o.DANE = &DANEOptions{Mode: mode}
					}
				})
				e.dns.setMX("example.com", MXLookup{State: LookupFound, Security: security, Records: []MX{{Preference: 10, Host: "mx1.example.com"}}}, nil)
				res, err := e.deliver(t, context.Background(), "a@example.com")
				want := "temporary-failure"
				if mode == "none" {
					want = "delivered"
				}
				if err != nil || dispositions(res.Destinations[0]) != want {
					t.Errorf("Deliver = %s, %v; want %s", dispositions(res.Destinations[0]), err, want)
				}
			})
		}
	}
}
