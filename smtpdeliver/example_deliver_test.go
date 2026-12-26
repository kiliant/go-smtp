package smtpdeliver_test

import (
	"context"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/kiliant/go-smtp/smtpdeliver"
)

// One attempt for one message. Every recipient gets exactly one outcome.
func ExampleDeliverer_Deliver() {
	deliverer, err := smtpdeliver.New(&smtpdeliver.Options{
		Identity: "mail.sender.example",
		// This host's own names and addresses. Without them the sender could
		// not notice that a domain's MX points back at itself.
		LocalNames: []string{"mail.sender.example"},

		Resolver: demoResolver(), // for this example only
		Dial:     demoDial,       // for this example only
	})
	if err != nil {
		log.Fatal(err)
	}

	const message = "From: a@sender.example\r\nTo: b@rcpt.example\r\nSubject: hello\r\n\r\nHi.\r\n"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	result, err := deliverer.Deliver(ctx, &smtpdeliver.Request{
		EnvelopeFrom: "a@sender.example",
		Message: smtpdeliver.MessageSource{
			// Called once per attempt that reaches the content, so it must
			// return the whole message from the start each time.
			Open: func(context.Context, *smtpdeliver.OpenMessageOptions) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(message)), nil
			},
		},
		Destinations: []smtpdeliver.Destination{
			{Domain: "rcpt.example", Recipients: []smtpdeliver.Recipient{{Address: "b@rcpt.example"}, {Address: "nobody@rcpt.example"}}},
			{Domain: "nomail.example", Recipients: []smtpdeliver.Recipient{{Address: "c@nomail.example"}}},
		},
	}, nil)
	if err != nil {
		// The context ended or the message could not be read. A refusal by a
		// server is not an error. result still holds what was decided.
		log.Print(err)
	}
	for _, destination := range result.Destinations {
		for _, r := range destination.Recipients {
			fmt.Println(r.Address, r.Disposition, r.Status)
		}
	}
	// Output:
	// b@rcpt.example delivered 2.0.0
	// nobody@rcpt.example permanent-failure 5.1.1
	// c@nomail.example permanent-failure 5.1.10
}

// What a queue does with each outcome. The queue, its schedule and its bounce
// messages belong to the caller.
func ExampleDisposition() {
	deliverer, err := smtpdeliver.New(&smtpdeliver.Options{
		LocalNames: []string{"mail.sender.example"},
		Resolver:   demoResolver(), // for this example only
		Dial:       demoDial,       // for this example only
	})
	if err != nil {
		log.Fatal(err)
	}
	attempt := func(address string) (smtpdeliver.RecipientOutcome, error) {
		result, err := deliverer.Deliver(context.Background(), &smtpdeliver.Request{
			EnvelopeFrom: "a@sender.example",
			Message: smtpdeliver.MessageSource{Open: func(context.Context, *smtpdeliver.OpenMessageOptions) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader("Subject: hello\r\n\r\nHi.\r\n")), nil
			}},
			Destinations: []smtpdeliver.Destination{{Domain: "rcpt.example", Recipients: []smtpdeliver.Recipient{{Address: address}}}},
		}, nil)
		if len(result.Destinations) == 0 {
			return smtpdeliver.RecipientOutcome{}, err // the request is invalid
		}
		// An error beside a result means the call ended early. The outcome
		// still says what is known about the recipient.
		return result.Destinations[0].Recipients[0], nil
	}

	queue := []string{"b@rcpt.example", "full@rcpt.example", "nobody@rcpt.example", "lost@rcpt.example"}
	for _, address := range queue {
		out, err := attempt(address)
		if err != nil {
			fmt.Println(address, "- set aside: retrying the same request cannot help:", err)
			continue
		}
		switch out.Disposition {
		case smtpdeliver.DispositionDelivered:
			fmt.Println(address, "- remove from the queue")
		case smtpdeliver.DispositionTemporary, smtpdeliver.DispositionNotAttempted:
			fmt.Println(address, "- keep and try again later")
		case smtpdeliver.DispositionPermanent:
			fmt.Println(address, "- remove and report the failure to the sender")
		case smtpdeliver.DispositionIndeterminate:
			// The server had the whole message when the connection broke. It
			// may have accepted it, so trying again may deliver it twice.
			fmt.Println(address, "- hold for a decision: a retry may be a duplicate")
		default:
			// The set may grow. Treat an unknown value as indeterminate.
			fmt.Println(address, "- hold for a decision")
		}
	}
	// Output:
	// b@rcpt.example - remove from the queue
	// full@rcpt.example - keep and try again later
	// nobody@rcpt.example - remove and report the failure to the sender
	// lost@rcpt.example - hold for a decision: a retry may be a duplicate
}
