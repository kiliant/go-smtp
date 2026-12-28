package smtpdeliver_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"

	"github.com/kiliant/go-smtp/smtpdeliver"
)

// dnsAnswer is what a DNSSEC-validating client of your choice returns. This
// package does not depend on one.
type dnsAnswer struct {
	nxdomain  bool
	mx        []smtpdeliver.MX
	addresses []netip.Addr
	texts     []string
	tlsa      []smtpdeliver.TLSA
	canonical string // after following CNAMEs
	// status is the client's validation result for the whole alias chain.
	status string
}

// validatingQuery stands for that client. It must validate DNSSEC itself, or
// ask a validating resolver over a path nobody else can write to, normally on
// this host. The AD bit of a remote resolver proves nothing.
type validatingQuery func(ctx context.Context, name, rrtype string) (dnsAnswer, error)

func dnssecResolver(query validatingQuery) smtpdeliver.Resolver {
	state := func(a dnsAnswer) smtpdeliver.LookupState {
		if a.nxdomain {
			return smtpdeliver.LookupNotFound
		}
		return smtpdeliver.LookupFound // also for a name without such records
	}
	security := func(a dnsAnswer) smtpdeliver.DNSSECStatus {
		switch a.status {
		case "secure":
			return smtpdeliver.DNSSECSecure
		case "insecure": // proven to be in an unsigned zone
			return smtpdeliver.DNSSECInsecure
		case "bogus":
			return smtpdeliver.DNSSECBogus
		}
		return smtpdeliver.DNSSECIndeterminate
	}
	return smtpdeliver.Resolver{
		LookupMX: func(ctx context.Context, req *smtpdeliver.LookupMXRequest) (smtpdeliver.MXLookup, error) {
			a, err := query(ctx, req.Name, "MX")
			if err != nil {
				return smtpdeliver.MXLookup{}, err
			}
			return smtpdeliver.MXLookup{State: state(a), Records: a.mx, CanonicalName: a.canonical, Security: security(a)}, nil
		},
		LookupIP: func(ctx context.Context, req *smtpdeliver.LookupIPRequest) (smtpdeliver.IPLookup, error) {
			// Ask for A and AAAA. The answer is secure only if both are.
			a, err := query(ctx, req.Name, "A+AAAA")
			if err != nil {
				return smtpdeliver.IPLookup{}, err
			}
			return smtpdeliver.IPLookup{State: state(a), Addresses: a.addresses, CanonicalName: a.canonical, Security: security(a)}, nil
		},
		LookupTXT: func(ctx context.Context, req *smtpdeliver.LookupTXTRequest) (smtpdeliver.TXTLookup, error) {
			a, err := query(ctx, req.Name, "TXT")
			if err != nil {
				return smtpdeliver.TXTLookup{}, err
			}
			return smtpdeliver.TXTLookup{State: state(a), Records: a.texts, CanonicalName: a.canonical, Security: security(a)}, nil
		},
		LookupTLSA: func(ctx context.Context, req *smtpdeliver.LookupTLSARequest) (smtpdeliver.TLSALookup, error) {
			// Return an error for a timeout or SERVFAIL. It must not look like
			// "no TLSA records", which would switch DANE off.
			a, err := query(ctx, req.Name, "TLSA")
			if err != nil {
				return smtpdeliver.TLSALookup{}, err
			}
			return smtpdeliver.TLSALookup{State: state(a), Records: a.tlsa, CanonicalName: a.canonical, Security: security(a)}, nil
		},
	}
}

// DANE with a resolver built on a DNSSEC-validating client.
func ExampleResolver() {
	query := func(_ context.Context, name, rrtype string) (dnsAnswer, error) {
		if rrtype == "TLSA" && name == "_25._tcp.mx.rcpt.example" {
			return dnsAnswer{status: "secure", tlsa: []smtpdeliver.TLSA{{Usage: 3, Selector: 1, MatchingType: 1, Association: make([]byte, 32)}}}, nil
		}
		return dnsAnswer{}, errors.New("SERVFAIL")
	}
	resolver := dnssecResolver(query)
	_, err := smtpdeliver.New(&smtpdeliver.Options{
		LocalNames: []string{"mail.sender.example"},
		Resolver:   resolver,
		DANE:       &smtpdeliver.DANEOptions{},
	})
	if err != nil {
		log.Fatal(err)
	}

	answer, err := resolver.LookupTLSA(context.Background(), &smtpdeliver.LookupTLSARequest{Name: "_25._tcp.mx.rcpt.example"})
	fmt.Println(answer.State, answer.Security, len(answer.Records), err)
	// Output:
	// found secure 1 <nil>
}
