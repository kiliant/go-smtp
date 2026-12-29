// Command maildir accepts mail for a fixed list of mailboxes and stores it in
// Maildir folders. It is an example, not a supported program.
//
//	maildir -mailbox user@example.test=/var/mail/user -quota 100000000
//
// Messages keep the CRLF line ends of the protocol.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kiliant/go-smtp/smtpserver"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:2525", "listen address")
	lmtp := flag.Bool("lmtp", false, "speak LMTP instead of SMTP")
	quota := flag.Int64("quota", 0, "bytes one mailbox may hold; 0 means no limit")
	mailboxes := make(map[string]string)
	flag.Func("mailbox", "address=directory; may be repeated", func(value string) error {
		address, directory, ok := strings.Cut(value, "=")
		if !ok || address == "" || directory == "" {
			return errors.New("want address=directory")
		}
		mailboxes[address] = directory
		return nil
	})
	flag.Parse()

	store, err := newMaildir(mailboxes, *quota)
	if err != nil {
		log.Fatal(err)
	}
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
		Backend:  store.backend(),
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
	// messages that are being stored.
	stopping, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(stopping, nil); err != nil {
		log.Print(err)
	}
}
