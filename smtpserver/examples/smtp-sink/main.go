// Command smtp-sink runs a minimal non-durable RFC 5321 SMTP sink.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os/signal"
	"syscall"
	"time"

	"github.com/kiliant/go-smtp/smtpserver"
	"github.com/kiliant/go-smtp/smtpserver/memory"
)

func main() {
	address := flag.String("listen", "127.0.0.1:2525", "SMTP listen address")
	flag.Parse()

	listener, err := net.Listen("tcp", *address)
	if err != nil {
		panic(err)
	}
	sink := memory.New(nil)
	server, err := smtpserver.NewServer(&smtpserver.ServerOptions{
		Listener: listener,
		Backend:  sink.Backend(),
	})
	if err != nil {
		panic(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- server.Serve(context.Background(), nil) }()
	select {
	case err := <-served:
		panic(err)
	case <-ctx.Done():
	}
	stop() // a second signal ends the program at once
	// Serve returns as soon as Shutdown begins. Only Shutdown waits for messages
	// that are still being transferred.
	stopping, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(stopping, nil); err != nil {
		log.Print(err)
	}
}
