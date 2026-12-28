package smtpdeliver_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/kiliant/go-smtp/smtpdeliver"
)

// The examples run without a network: demoResolver answers instead of DNS and
// demoDial connects every address to a small SMTP server in this process. A
// real sender leaves Options.Dial unset, and Options.Resolver too unless it
// wants DANE.

func demoResolver() smtpdeliver.Resolver {
	return smtpdeliver.Resolver{
		LookupMX: func(_ context.Context, req *smtpdeliver.LookupMXRequest) (smtpdeliver.MXLookup, error) {
			if req.Name == "nomail.example" {
				return smtpdeliver.MXLookup{State: smtpdeliver.LookupFound, Records: []smtpdeliver.MX{{Host: ".", Preference: 0}}}, nil
			}
			return smtpdeliver.MXLookup{State: smtpdeliver.LookupFound, Records: []smtpdeliver.MX{{Host: "mx." + req.Name, Preference: 10}}}, nil
		},
		LookupIP: func(context.Context, *smtpdeliver.LookupIPRequest) (smtpdeliver.IPLookup, error) {
			return smtpdeliver.IPLookup{State: smtpdeliver.LookupFound, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}, nil
		},
		LookupTXT: func(context.Context, *smtpdeliver.LookupTXTRequest) (smtpdeliver.TXTLookup, error) {
			return smtpdeliver.TXTLookup{State: smtpdeliver.LookupNotFound}, nil
		},
	}
}

// demoDial returns a connection to a server that refuses "nobody@…", defers
// "full@…" and, once it has a message for "lost@…", hangs up without a reply.
func demoDial(ctx context.Context, _ *smtpdeliver.DialRequest) (net.Conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		demoServe(conn)
	}()
	var d net.Dialer
	return d.DialContext(ctx, "tcp", ln.Addr().String())
}

func demoServe(conn net.Conn) {
	in := bufio.NewScanner(conn)
	reply := func(line string) { fmt.Fprintf(conn, "%s\r\n", line) }
	reply("220 mx.demo ESMTP")
	lost, content := false, false
	for in.Scan() {
		line := in.Text()
		switch {
		case content:
			if line != "." {
				continue
			}
			if lost {
				return
			}
			content = false
			reply("250 2.0.0 queued as 4711")
		case strings.HasPrefix(line, "EHLO"):
			reply("250-mx.demo")
			reply("250 ENHANCEDSTATUSCODES")
		case strings.HasPrefix(line, "RCPT TO:<nobody@"):
			reply("550 5.1.1 no such user")
		case strings.HasPrefix(line, "RCPT TO:<full@"):
			reply("452 4.2.2 mailbox full")
		case line == "DATA":
			content = true
			reply("354 go ahead")
		case line == "QUIT":
			reply("221 2.0.0 bye")
			return
		default:
			lost = lost || strings.HasPrefix(line, "RCPT TO:<lost@")
			reply("250 2.0.0 ok")
		}
	}
}
