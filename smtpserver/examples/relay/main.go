// Command relay passes mail to one fixed upstream SMTP or LMTP server while the
// client is still connected. It keeps no queue: the client learns the upstream
// server's answer, and stays responsible for the message until it is positive.
//
// It is an example, not a supported program. It accepts mail from anyone who can
// connect and does not detect mail loops, so it listens on the loopback address
// unless told otherwise.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os/signal"
	"syscall"
	"time"

	"github.com/kiliant/go-smtp/smtpclient"
	"github.com/kiliant/go-smtp/smtpserver"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:2525", "listen address")
	lmtp := flag.Bool("lmtp", false, "speak LMTP to clients")
	upstream := flag.String("upstream", "127.0.0.1:25", "upstream server address")
	upstreamLMTP := flag.Bool("upstream-lmtp", false, "speak LMTP to the upstream server")
	startTLS := flag.Bool("upstream-starttls", false, "require STARTTLS on the upstream connection")
	flag.Parse()

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	mode := smtpserver.ModeSMTP
	if *lmtp {
		mode = smtpserver.ModeLMTP
	}
	server, err := smtpserver.NewServer(&smtpserver.ServerOptions{
		Listener: listener,
		Mode:     mode,
		Backend: newBackend(&smtpclient.ClientOptions{
			Address:   *upstream,
			LMTP:      *upstreamLMTP,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}, *startTLS),
		ErrorLog: func(event smtpserver.ErrorEvent) { log.Print(event.Err) },
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("listening on", listener.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- server.Serve(context.Background(), nil) }()
	select {
	case err := <-served:
		log.Fatal(err)
	case <-ctx.Done():
	}
	stop() // a second signal ends the program at once
	// Cancelling Serve's own context would end the program without waiting for
	// messages that are being relayed.
	stopping, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(stopping, nil); err != nil {
		log.Print(err)
	}
}
