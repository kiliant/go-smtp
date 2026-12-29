package main

import (
	"context"
	"errors"
	"io"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
	"github.com/kiliant/go-smtp/smtpserver"
)

// newBackend returns a backend that passes every message to the server upstream
// describes. Each client connection gets its own upstream connection, opened
// before the greeting. A client is therefore turned away with 421, and tries
// again later, while the upstream server is down.
func newBackend(upstream *smtpclient.ClientOptions, startTLS bool) *smtpserver.Backend {
	return &smtpserver.Backend{NewSession: func(ctx context.Context, conn *smtpserver.ConnInfo, _ *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
		client, err := smtpclient.Dial(ctx, upstream)
		if err == nil && startTLS {
			if err = client.StartTLS(ctx, nil); err != nil {
				_ = client.Close()
			}
		}
		if err != nil {
			return nil, unavailable(err)
		}
		s := &session{upstream: client, oneRecipient: upstream.LMTP && conn.Mode != smtpserver.ModeLMTP, mode: conn.Mode}
		session := &smtpserver.Session{
			Mail:   s.mail,
			Rcpt:   s.rcpt,
			Data:   s.data,
			Reset:  s.reset,
			Close:  s.close,
			Verify: s.verify,
		}
		if s.supports(smtp.ExtDSN) {
			session.ParameterExtensions = []smtpserver.ParameterExtension{{Keyword: smtp.ExtDSN}}
		}
		return session, nil
	}}
}

// session relays the transactions of one client connection.
type session struct {
	upstream *smtpclient.Client
	mode     smtpserver.Mode
	// oneRecipient is set when an SMTP client is relayed to an LMTP server.
	// LMTP answers for each recipient and SMTP only once for all of them, so
	// different answers could not be passed on.
	oneRecipient bool

	recipients []string
	open       bool // the upstream server has a transaction
	lost       bool // the upstream connection can no longer be used
}

func (s *session) supports(extension smtp.Extension) bool {
	_, ok := s.upstream.Extension(extension)
	return ok
}

func (s *session) mail(ctx context.Context, from string, params *smtp.MailOptions, _ *smtpserver.MailOptions) (*smtpserver.MailResult, error) {
	options, err := s.mailOptions(params)
	if err != nil {
		return nil, err
	}
	if err := s.upstream.Mail(ctx, from, options, nil); err != nil {
		return nil, s.refusal(err)
	}
	s.open = true
	return nil, nil
}

// mailOptions keeps what the upstream server understands. The framework offers
// 8BITMIME, SMTPUTF8 and SIZE to every client, whether or not this session can
// honour them.
func (s *session) mailOptions(params *smtp.MailOptions) (*smtp.MailOptions, error) {
	if params == nil {
		return nil, nil
	}
	options := &smtp.MailOptions{}
	if t := params.Transport; t != nil {
		if t.SMTPUTF8 && !s.supports(smtp.ExtSMTPUTF8) {
			return nil, &smtp.Error{Code: 553, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 7}, Text: "next server does not support SMTPUTF8"}
		}
		if t.Body != "" && t.Body != smtp.BodyType7Bit && !s.supports(smtp.Ext8BitMIME) {
			return nil, &smtp.Error{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 3}, Text: "next server accepts 7-bit messages only"}
		}
		options.Transport = &smtp.TransportOptions{SMTPUTF8: t.SMTPUTF8}
		if s.supports(smtp.Ext8BitMIME) {
			options.Transport.Body = t.Body
		}
		if s.supports(smtp.ExtSize) {
			options.Transport.Size = t.Size
		}
	}
	if params.Delivery != nil {
		options.Delivery = &smtp.DeliveryOptions{DSN: params.Delivery.DSN}
	}
	return options, nil
}

func (s *session) rcpt(ctx context.Context, to string, params *smtp.RcptOptions, _ *smtpserver.RcptOptions) (*smtpserver.RcptResult, error) {
	if s.oneRecipient && len(s.recipients) > 0 {
		return nil, &smtp.Error{Code: 452, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 5, Detail: 3}, Text: "one recipient per message"}
	}
	var options *smtp.RcptOptions
	if params != nil && params.Delivery != nil {
		options = &smtp.RcptOptions{Delivery: &smtp.RecipientDeliveryOptions{DSN: params.Delivery.DSN}}
	}
	if err := s.upstream.Rcpt(ctx, to, options, nil); err != nil {
		return nil, s.refusal(err)
	}
	s.recipients = append(s.recipients, to)
	return nil, nil
}

// data streams the message to the upstream server as it arrives. If the client
// disappears halfway, the reader fails and the upstream server never sees the
// end of the message.
func (s *session) data(ctx context.Context, content io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
	results, err := s.upstream.Data(ctx, content, nil)
	var refused *smtp.Error
	switch {
	case err == nil:
		s.open = false
	case errors.Is(err, smtpclient.ErrFinalStatusUnknown):
		// The upstream server may have the message. If this relay said yes, the
		// message could be lost; if it says "try again", it could arrive twice.
		// RFC 5321 section 6.1 prefers the second. Any results are those of the
		// first recipients.
		s.lost = true
	case errors.As(err, &refused) && refused.Code/100 >= 4:
		// The upstream server refused the DATA command or, in SMTP, the message.
		for range s.recipients {
			results = append(results, smtp.RecipientResult{Code: refused.Code, Enhanced: refused.Enhanced, Text: refused.Text})
		}
	default:
		s.lost = true
		return nil, err
	}

	want := 1
	if s.mode == smtpserver.ModeLMTP {
		want = len(s.recipients)
	}
	answer := make(smtp.DataResult, want)
	for i := range answer {
		answer[i] = smtp.RecipientResult{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 4, Detail: 2}, Text: "next server did not confirm the message"}
		// 421 says that the upstream server is closing its connection, not that
		// this relay closes the client's.
		if i < len(results) && results[i].Code != 421 {
			answer[i] = smtp.RecipientResult{Code: results[i].Code, Enhanced: results[i].Enhanced, Text: results[i].Text}
		}
		if s.mode == smtpserver.ModeLMTP {
			answer[i].Recipient = s.recipients[i]
		}
	}
	return &smtpserver.DataResult{Recipients: answer}, nil
}

func (s *session) reset(ctx context.Context, _ smtpserver.ResetReason, _ *smtpserver.ResetOptions) {
	s.recipients = nil
	if s.open && !s.lost && s.upstream.Reset(ctx, nil) != nil {
		s.lost = true
	}
	s.open = false
}

func (s *session) close(context.Context, *smtpserver.CloseOptions) {
	_ = s.upstream.Close() // says QUIT first, if the connection still works
}

// verify leaves the default reply, 252: a relay does not know the mailboxes.
func (s *session) verify(context.Context, string, *smtpserver.VerifyOptions) (*smtpserver.VerifyResult, error) {
	return nil, nil
}

// refusal turns an upstream failure into the reply for the client. A 4yz or 5yz
// reply is passed on. Anything else means that the upstream connection is gone.
// This session cannot continue without it, so 421 ends it, and the client
// connects again.
func (s *session) refusal(err error) error {
	var reply *smtp.Error
	if errors.As(err, &reply) && reply.Code != 421 && (reply.Code/100 == 4 || reply.Code/100 == 5) {
		return &smtp.Error{Code: reply.Code, Enhanced: reply.Enhanced, Text: reply.Text}
	}
	s.lost = true
	return unavailable(err)
}

func unavailable(cause error) *smtp.Error {
	return &smtp.Error{Code: 421, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 4, Detail: 1}, Text: "next server is not available", Err: cause}
}
