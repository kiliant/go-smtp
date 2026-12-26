package smtpdeliver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpclient"
)

// quitTimeout bounds the courtesy QUIT after an attempt.
const quitTimeout = 10 * time.Second

var (
	errRequireTLSNotAdvertised = errors.New("smtpdeliver: server does not advertise REQUIRETLS after TLS (RFC 8689 §4.2.1)")
	errMessageSource           = errors.New("smtpdeliver: message source failed")
	errUnexpectedRcptReply     = errors.New("smtpdeliver: RCPT accepted with a reply other than 250 or 251; the transaction is abandoned before content")
	errResultMismatch          = errors.New("smtpdeliver: final replies cannot be matched to accepted recipients")
	errUnexpectedDataReply     = errors.New("smtpdeliver: unexpected reply before the content was complete; the message was not transferred")
	errOddFinalReply           = errors.New("smtpdeliver: the final reply neither accepts nor refuses the message; the server may have accepted it")
	errNoSMTPUTF8              = errors.New("smtpdeliver: server does not support SMTPUTF8, which the message requires (RFC 6531 §3.5)")
	errNo8BitMIME              = errors.New("smtpdeliver: server does not support the message's 8BITMIME or BINARYMIME body (RFC 6152 §3, RFC 3030)")
	errMessageTooBig           = errors.New("smtpdeliver: the declared message size exceeds the server's advertised maximum (RFC 1870)")
)

// Enhanced status codes for capability exhaustion: RFC 6531 §3.5, RFC 3463
// §3.7 (X.6.3, conversion required but not supported) and §3.4 (X.3.4,
// message too big for system).
var (
	statusTooBig     = smtp.ParseEnhancedCode("5.3.4")
	statusNoSMTPUTF8 = smtp.ParseEnhancedCode("5.6.7")
	statusNo8BitMIME = smtp.ParseEnhancedCode("5.6.3")
)

// attemptInput is one SMTP transaction attempt on one address step.
type attemptInput struct {
	domain  string
	request *Request
	step    routeStep
	tls     *tlsAttempt
	// recipients are the request's recipients for this destination; indices
	// select the pending ones this attempt may send to.
	recipients []Recipient
	indices    []int
}

// recipientDecision is an attempt's verdict for one recipient index.
type recipientDecision struct {
	index       int
	disposition Disposition // DispositionTemporary means "still pending"
	reply       *smtp.RecipientResult
	status      smtp.EnhancedCode
	cause       error
}

// failureKind classifies why an attempt failed, for the destination's
// exhaustion rules (DELIVERY-DESIGN.md, implementation decisions).
type failureKind int

const (
	failureNone failureKind = iota
	// failureOther: a refused connection, a 4yz, a network error; a later
	// attempt may succeed.
	failureOther
	// failureTLSRequirement: TLS could not be established as REQUIRETLS (RFC
	// 8689 §4.2.1) needs: STARTTLS not offered, a 5yz to STARTTLS, or a
	// certificate that failed authentication.
	failureTLSRequirement
	// failureRequireTLSNotAdvertised: TLS succeeded but REQUIRETLS was not
	// advertised.
	failureRequireTLSNotAdvertised
	// failureCapability: the server lacks an extension the message itself
	// needs (SMTPUTF8, 8BITMIME, BINARYMIME).
	failureCapability
)

// attemptOutcome is everything one attempt produced.
type attemptOutcome struct {
	record    AttemptResult
	decisions []recipientDecision
	kind      failureKind
	// capabilityStatus is the status for a failureCapability.
	capabilityStatus smtp.EnhancedCode
	// metRequireTLS: this candidate satisfied every REQUIRETLS requirement,
	// so the destination can never be "no MX meets the requirements". Every
	// later failure on such a candidate also counts as failureOther, which
	// has the same effect; this flag states the rule directly rather than
	// relying on that.
	metRequireTLS bool
	// callErr ends the whole Deliver call: the caller's context ended or the
	// message source failed.
	callErr error
}

// runAttempt performs one RFC 5321 transaction for the pending recipients on
// one address (DELIVERY-DESIGN.md §7). The connection is owned from dial to
// QUIT. Recipients are decided only from authoritative replies; a possibly
// accepted message (smtpclient.ErrFinalStatusUnknown) is indeterminate and is
// never offered to another candidate.
func (d *Deliverer) runAttempt(ctx context.Context, in attemptInput) attemptOutcome {
	out := attemptOutcome{record: AttemptResult{
		MX:         in.step.host.name,
		Preference: in.step.host.pref,
		Address:    dialRequest(in.domain, in.step).Address,
		Stage:      StageConnect,
	}}
	defer func() {
		out.record.Policies = in.tls.report.policies()
		d.emit(Event{Kind: EventAttempt, Domain: in.domain, MX: out.record.MX, Address: out.record.Address, Cause: out.record.Cause})
	}()

	// fail ends the attempt with every pending recipient still pending. A
	// received reply is kept as each recipient's Reply and is not the
	// attempt's Cause: the attempt ended on a server reply.
	fail := func(stage AttemptStage, err error, kind failureKind) attemptOutcome {
		out.record.Stage = stage
		out.kind = kind
		received := receivedReply(err)
		if received == nil {
			out.record.Cause = err
			out.callErr = contextEnded(ctx)
		}
		for _, i := range in.indices {
			dec := recipientDecision{index: i, disposition: DispositionTemporary, cause: err}
			if received != nil {
				dec.reply = replyFromError(received, received.Command)
				dec.reply.Recipient = in.recipients[i].Address
				dec.cause = nil
			}
			out.decisions = append(out.decisions, dec)
		}
		return out
	}

	conn, err := d.connect(ctx, dialRequest(in.domain, in.step))
	if err != nil {
		return fail(StageConnect, err, failureOther)
	}
	out.record.Stage = StageGreeting
	client, err := smtpclient.NewClient(ctx, conn, &smtpclient.ClientOptions{
		Identity:      d.identity,
		TLSServerName: in.tls.serverName,
		TLSConfig:     in.tls.config,
	})
	if err != nil {
		stage := StageGreeting
		if failedHello(err) {
			stage = StageHello
		}
		return fail(stage, err, failureOther)
	}
	defer client.Close()
	defer func() {
		// QUIT is best effort and must not hold the call: a short bound of
		// its own, detached from a context that may already have ended.
		quitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quitTimeout)
		defer cancel()
		_ = client.Quit(quitCtx, nil)
	}()
	out.record.Stage = StageHello

	if hasExtension(client, smtp.ExtStartTLS) {
		out.record.Stage = StageTLS
		err := client.StartTLS(ctx, &smtpclient.StartTLSOptions{TLSConfig: in.tls.config, ServerName: in.tls.serverName})
		d.emit(Event{Kind: EventTLS, Domain: in.domain, MX: in.step.host.name, Address: out.record.Address, Cause: err})
		if err != nil {
			// A failed advertised STARTTLS is never followed by cleartext on
			// the same address (DELIVERY-DESIGN.md §6). StartTLS also covers
			// the EHLO repeated over TLS (RFC 3207 §4.2).
			stage := StageTLS
			if failedHello(err) {
				stage = StageHello
			}
			return fail(stage, err, classifyTLSFailure(err))
		}
	} else if err := in.tls.noSTARTTLS(); err != nil {
		return fail(StageTLS, err, failureTLSRequirement)
	}

	if wantsRequireTLS(in.request.MailOptions) {
		if !hasExtension(client, smtp.ExtRequireTLS) {
			return fail(StageHello, errRequireTLSNotAdvertised, failureRequireTLSNotAdvertised)
		}
		out.metRequireTLS = true
	}
	if status, err := missingCapability(in, client); err != nil {
		out.capabilityStatus = status
		return fail(StageHello, err, failureCapability)
	}

	out.record.Stage = StageMail
	if err := client.Mail(ctx, in.request.EnvelopeFrom, mailOptionsFor(in.request, client), nil); err != nil {
		var smtpErr *smtp.Error
		if errors.As(err, &smtpErr) && smtpErr.IsPermanent() {
			// A permanent MAIL reply is final for every pending recipient.
			for _, i := range in.indices {
				reply := replyFromError(smtpErr, "MAIL")
				reply.Recipient = in.recipients[i].Address
				out.decisions = append(out.decisions, recipientDecision{index: i, disposition: DispositionPermanent, reply: reply})
			}
			return out
		}
		return fail(StageMail, err, failureOther)
	}

	out.record.Stage = StageRcpt
	dsn := hasExtension(client, smtp.ExtDSN)
	batch := make([]smtpclient.Recipient, len(in.indices))
	for k, i := range in.indices {
		batch[k] = smtpclient.Recipient{Address: in.recipients[i].Address, Options: rcptOptionsFor(in.recipients[i].Options, dsn)}
	}
	replies, unsendable, err := sendRecipients(ctx, client, batch)
	if err != nil {
		return fail(StageRcpt, err, failureOther)
	}
	var accepted []int // positions in in.indices, in RCPT order
	odd := false
	for k, r := range replies {
		switch {
		case r.Code == 250 || r.Code == 251:
			accepted = append(accepted, k)
		case r.Code >= 200 && r.Code < 300:
			odd = true
		}
	}
	for k, r := range replies {
		dec := recipientDecision{index: in.indices[k], disposition: DispositionTemporary}
		reply := r
		switch {
		case unsendable[k] != nil:
			dec.cause = unsendable[k]
		case tooManyRecipients(r, len(accepted) != 0):
			dec.reply = &reply
		case r.Code >= 500:
			dec.disposition, dec.reply = DispositionPermanent, &reply
		case r.Code == 250 || r.Code == 251:
			if !odd {
				continue // decided by the final reply to the content
			}
			dec.cause = errUnexpectedRcptReply
		case r.Code >= 200 && r.Code < 300:
			dec.reply, dec.cause = &reply, errUnexpectedRcptReply
		default:
			dec.reply = &reply
		}
		out.decisions = append(out.decisions, dec)
	}
	if odd {
		// smtpclient keeps only 250 and 251 in the transaction, so another
		// 2yz leaves the two sides disagreeing about who is a recipient.
		// Sending content now could deliver to someone this side cannot
		// account for; abandon before DATA and let QUIT discard it.
		out.kind = failureOther
		out.record.Cause = errUnexpectedRcptReply
		return out
	}
	if len(accepted) == 0 {
		if len(unsendable) == len(replies) {
			// No RCPT was sent at all: this is not an ending on a reply.
			out.record.Cause = unsendable[0]
		}
		return out // the transaction ended at RCPT; no content was sent
	}

	out.record.Stage = StageContent
	src, err := in.request.Message.Open(ctx, &OpenMessageOptions{})
	if err != nil || src == nil {
		if err == nil {
			err = errors.New("smtpdeliver: MessageSource.Open returned a nil reader")
		}
		return d.notAttempted(ctx, out, in, accepted, fmt.Errorf("%w: %w", errMessageSource, err))
	}
	reader := &sourceReader{r: src}
	result, err := client.Data(ctx, reader, dataOptionsFor(in.request))
	_ = src.Close()
	if srcErr := reader.failure(); srcErr != nil {
		// The content never completed, so no recipient received it.
		return d.notAttempted(ctx, out, in, accepted, fmt.Errorf("%w: %w", errMessageSource, srcErr))
	}
	if received := receivedReply(err); received != nil && !reader.complete() {
		return endedBeforeContent(out, in, accepted, received)
	}
	return d.applyContentResult(ctx, out, in, accepted, result, err)
}

// tooManyRecipients reports whether a RCPT was refused with 552 because the
// transaction is full. RFC 5321 §4.5.3.1.10 asks clients to treat that as
// temporary, although the code is permanent: RFC 821 had listed the wrong one.
// The same code also stands for a full mailbox. Without an enhanced code the
// two look alike, so an accepted recipient in the same transaction decides; a
// later attempt for the rest alone then gets the final answer.
func tooManyRecipients(r smtp.RecipientResult, anyAccepted bool) bool {
	if r.Code != 552 {
		return false
	}
	if r.Enhanced.String() == "" {
		return anyAccepted
	}
	return r.Enhanced.Subject == 5 && r.Enhanced.Detail == 3
}

// sendRecipients sends one RCPT per batch entry and returns one reply per
// entry. An entry smtpclient refuses to send, such as one with a parameter
// the server did not advertise, has a zero reply and its error in unsendable.
// smtpclient refuses such a batch as a whole before writing anything, so the
// entries are then sent one by one: one recipient's parameters must not cost
// the others this candidate.
func sendRecipients(ctx context.Context, client *smtpclient.Client, batch []smtpclient.Recipient) (replies smtp.RcptResult, unsendable map[int]error, err error) {
	replies, err = client.RcptBatch(ctx, batch, nil)
	if err == nil || !refusedLocally(ctx, err) {
		return replies, nil, err
	}
	replies = make(smtp.RcptResult, len(batch))
	unsendable = map[int]error{}
	for k := range batch {
		one, err := client.RcptBatch(ctx, batch[k:k+1], nil)
		switch {
		case err == nil:
			replies[k] = one[0]
		case refusedLocally(ctx, err):
			unsendable[k] = err
		default:
			return nil, nil, err
		}
	}
	return replies, unsendable, nil
}

// refusedLocally reports whether smtpclient rejected a command before
// writing it. Every failure involving the peer is an *smtp.Error.
func refusedLocally(ctx context.Context, err error) bool {
	var smtpErr *smtp.Error
	return contextEnded(ctx) == nil && !errors.As(err, &smtpErr)
}

// receivedReply returns the error in err's chain that carries a reply the
// server sent, or nil if no reply ended the operation. smtpclient wraps a 421
// that closes the session in an outer *smtp.Error without a code. A failure
// with unknown final status is never a reply, even if one is attached.
func receivedReply(err error) *smtp.Error {
	if errors.Is(err, smtpclient.ErrFinalStatusUnknown) {
		return nil
	}
	for err != nil {
		var e *smtp.Error
		if !errors.As(err, &e) {
			return nil
		}
		if e.Code != 0 {
			return e
		}
		err = e.Err
	}
	return nil
}

// failedHello reports whether err is the failure of EHLO, or of the HELO
// smtpclient falls back to (RFC 5321 §3.2).
func failedHello(err error) bool {
	var e *smtp.Error
	return errors.As(err, &e) && (e.Command == "EHLO" || e.Command == "HELO")
}

// classifyTLSFailure sorts a STARTTLS failure for the REQUIRETLS rule: an
// authentication failure or a 5yz to STARTTLS is a requirement failure; a
// 4yz, a network error, or a refusal of the EHLO that follows a successful
// handshake says nothing about the server's ability to meet them.
func classifyTLSFailure(err error) failureKind {
	if received := receivedReply(err); received != nil {
		if received.Command == "STARTTLS" && received.IsPermanent() {
			return failureTLSRequirement
		}
		return failureOther
	}
	for _, auth := range []error{errDANEVerify, errMTASTSCertificate, errRequireTLSAuth} {
		if errors.Is(err, auth) {
			return failureTLSRequirement
		}
	}
	return failureOther
}

// missingCapability reports something the message needs that the server says
// it cannot do. Sending anyway would violate RFC 6531 §3.5 or RFC 6152 §3, or
// be refused under RFC 1870.
func missingCapability(in attemptInput, client *smtpclient.Client) (smtp.EnhancedCode, error) {
	var transport smtp.TransportOptions
	if in.request.MailOptions != nil && in.request.MailOptions.Transport != nil {
		transport = *in.request.MailOptions.Transport
	}
	// A server offering SMTPUTF8 must offer 8BITMIME too (RFC 6531 §3.1);
	// without it the extension is unusable.
	if transport.SMTPUTF8 && (!hasExtension(client, smtp.ExtSMTPUTF8) || !hasExtension(client, smtp.Ext8BitMIME)) {
		return statusNoSMTPUTF8, errNoSMTPUTF8
	}
	if size := declaredSize(in.request); size != nil {
		// A SIZE parameter of zero states no maximum; a malformed one is left
		// for smtpclient to report.
		params, _ := client.Extension(smtp.ExtSize)
		if limit, err := strconv.ParseInt(strings.TrimSpace(params), 10, 64); err == nil && limit > 0 && *size > limit {
			return statusTooBig, errMessageTooBig
		}
	}
	switch smtp.BodyType(strings.ToUpper(string(transport.Body))) {
	case smtp.BodyType8BitMIME:
		if !hasExtension(client, smtp.Ext8BitMIME) {
			return statusNo8BitMIME, errNo8BitMIME
		}
	case smtp.BodyTypeBinaryMIME:
		if !hasExtension(client, smtp.ExtBinaryMIME) || !hasExtension(client, smtp.ExtChunking) {
			return statusNo8BitMIME, errNo8BitMIME
		}
	}
	return smtp.EnhancedCode{}, nil
}

// dataOptionsFor selects BDAT for a BINARYMIME body, which DATA cannot carry
// (RFC 3030 §3). missingCapability has already required CHUNKING.
func dataOptionsFor(req *Request) *smtpclient.DataOptions {
	if mo := req.MailOptions; mo != nil && mo.Transport != nil && strings.EqualFold(string(mo.Transport.Body), string(smtp.BodyTypeBinaryMIME)) {
		return &smtpclient.DataOptions{UseChunking: true}
	}
	return nil
}

// declaredSize is the RFC 1870 size the request declares, or nil.
func declaredSize(req *Request) *int64 {
	if mo := req.MailOptions; mo != nil && mo.Transport != nil && mo.Transport.Size != nil {
		return mo.Transport.Size
	}
	return req.Message.Size
}

func hasExtension(client *smtpclient.Client, ext smtp.Extension) bool {
	_, ok := client.Extension(ext)
	return ok
}

// endedBeforeContent ends an attempt whose DATA command or non-final BDAT
// chunk was answered with something other than "continue". The content was
// never completed, so no recipient received it. A 4yz or 5yz refuses the
// message; anything else, a 2yz above all, is not an acceptance of a message
// the server does not have.
func endedBeforeContent(out attemptOutcome, in attemptInput, accepted []int, received *smtp.Error) attemptOutcome {
	out.record.Stage = StageContent
	var cause error
	if received.Code < 400 {
		cause = fmt.Errorf("%w: %w", errUnexpectedDataReply, received)
		out.record.Cause = cause
		out.kind = failureOther
	}
	for _, k := range accepted {
		idx := in.indices[k]
		if cause != nil {
			out.decisions = append(out.decisions, recipientDecision{index: idx, disposition: DispositionTemporary, cause: cause})
			continue
		}
		reply := replyFromError(received, received.Command)
		reply.Recipient = in.recipients[idx].Address
		out.decisions = append(out.decisions, contentDecision(idx, reply))
	}
	return out
}

// applyContentResult maps a Data result onto the accepted recipients once
// the content was completed or its transfer failed without a reply. A
// result that cannot be matched to them one to one is treated as unknown:
// the server may have accepted the message for anyone involved.
func (d *Deliverer) applyContentResult(ctx context.Context, out attemptOutcome, in attemptInput, accepted []int, result smtp.DataResult, err error) attemptOutcome {
	unknown := errors.Is(err, smtpclient.ErrFinalStatusUnknown)
	received := receivedReply(err)
	if err == nil && !resultMatches(result, accepted, in) {
		unknown, err = true, errResultMismatch
		result = nil
	}

	for pos, k := range accepted {
		idx := in.indices[k]
		authoritative := (err == nil || unknown) && pos < len(result) && result[pos].Recipient == in.recipients[idx].Address
		switch {
		case authoritative:
			// An authoritative per-recipient reply: complete on success, or
			// the received prefix when the rest is unknown (RFC 2033 §4.2).
			reply := result[pos]
			out.decisions = append(out.decisions, contentDecision(idx, &reply))
		case unknown:
			// The server may have accepted the message (RFC 5321 §4.2.5).
			out.decisions = append(out.decisions, recipientDecision{index: idx, disposition: DispositionIndeterminate, cause: err})
		case received != nil:
			reply := replyFromError(received, received.Command)
			reply.Recipient = in.recipients[idx].Address
			out.decisions = append(out.decisions, contentDecision(idx, reply))
		default:
			// A failure before completion could start: nothing was accepted.
			out.decisions = append(out.decisions, recipientDecision{index: idx, disposition: DispositionTemporary, cause: err})
		}
	}

	// The attempt ended on server replies when final replies arrived;
	// otherwise it ended on a failure, which is its Cause.
	if err == nil || received != nil {
		out.record.Stage = StageComplete
	} else {
		out.record.Cause = err
		if !unknown {
			out.kind = failureOther
		}
	}
	// A received reply decides its recipients even when the deadline passes
	// right after it. If others are still pending, the caller's loop ends the
	// call before the next candidate.
	if err != nil && received == nil {
		out.callErr = contextEnded(ctx)
	}
	return out
}

// resultMatches reports whether a complete Data result lines up one to one
// with the accepted recipients.
func resultMatches(result smtp.DataResult, accepted []int, in attemptInput) bool {
	if len(result) != len(accepted) {
		return false
	}
	for pos, k := range accepted {
		if result[pos].Recipient != in.recipients[in.indices[k]].Address {
			return false
		}
	}
	return true
}

// contentDecision maps a reply to the content. Only a 4yz or 5yz says the
// server refused the message. Any other reply that is not 2yz, such as a
// second 354, answers nothing: the server holds the complete content and may
// accept it, so offering it to another MX could deliver it twice.
func contentDecision(idx int, reply *smtp.RecipientResult) recipientDecision {
	switch {
	case reply.Code >= 200 && reply.Code < 300:
		return recipientDecision{index: idx, disposition: DispositionDelivered, reply: reply}
	case reply.Code >= 500:
		return recipientDecision{index: idx, disposition: DispositionPermanent, reply: reply}
	case reply.Code >= 400:
		return recipientDecision{index: idx, disposition: DispositionTemporary, reply: reply}
	default:
		return recipientDecision{index: idx, disposition: DispositionIndeterminate, reply: reply, cause: errOddFinalReply}
	}
}

// notAttempted ends the call after a message-source failure: recipients
// accepted at RCPT received nothing; every other pending recipient was not
// reached either.
func (d *Deliverer) notAttempted(ctx context.Context, out attemptOutcome, in attemptInput, accepted []int, cause error) attemptOutcome {
	out.record.Stage = StageContent
	out.record.Cause = cause
	out.callErr = cause
	if ctxErr := contextEnded(ctx); ctxErr != nil {
		out.callErr = ctxErr
	}
	for _, k := range accepted {
		out.decisions = append(out.decisions, recipientDecision{index: in.indices[k], disposition: DispositionNotAttempted, cause: cause})
	}
	return out
}

// sourceReader remembers the message source's own read failure, so it can be
// told apart from a network failure while sending the same bytes, and whether
// smtpclient saw the end of the content. smtpclient completes a message, with
// the DATA terminator or a BDAT LAST chunk, only after reading io.EOF, so a
// reply received before that cannot be a final one.
type sourceReader struct {
	r   io.Reader
	mu  sync.Mutex
	err error
	// drained: the source ended together with its last bytes. EOF is then
	// reported by the next Read alone, because io.ReadFull hides one that
	// arrives with a full buffer.
	drained bool
	eof     bool
}

func (s *sourceReader) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drained {
		s.eof = true
		return 0, io.EOF
	}
	n, err := s.r.Read(p)
	switch {
	case err == io.EOF && n > 0:
		s.drained = true
		return n, nil
	case err == io.EOF:
		s.eof = true
	case err != nil:
		s.err = err
		// Never the bare error: io.ReadFull reports a short last chunk as
		// io.ErrUnexpectedEOF. Code that fills chunks with it would take that
		// error from the source, a truncated spool file say, for the end of
		// the content and complete half a message.
		return n, fmt.Errorf("%w: %w", errMessageSource, err)
	}
	return n, err
}

func (s *sourceReader) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// complete reports whether smtpclient read the content to its end.
func (s *sourceReader) complete() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eof
}

// mailOptionsFor clones the request's MAIL options for one session. SIZE
// (RFC 1870) is declared only when the server advertised it, and the DSN
// parameters (RFC 3461) are left out when it does not support DSN: the
// message is then relayed without them, as RFC 3461 §4 intends for a non-DSN
// next hop.
func mailOptionsFor(req *Request, client *smtpclient.Client) *smtp.MailOptions {
	var opts smtp.MailOptions
	if req.MailOptions != nil {
		opts = *req.MailOptions
	}
	var transport smtp.TransportOptions
	if opts.Transport != nil {
		transport = *opts.Transport
	}
	if transport.Size == nil {
		transport.Size = req.Message.Size
	}
	if !hasExtension(client, smtp.ExtSize) {
		transport.Size = nil
	}
	opts.Transport = &transport
	if opts.Delivery != nil && opts.Delivery.DSN != nil && !hasExtension(client, smtp.ExtDSN) {
		delivery := *opts.Delivery
		delivery.DSN = nil
		opts.Delivery = &delivery
	}
	return &opts
}

// rcptOptionsFor clones one recipient's options, leaving out the DSN
// parameters for a server without DSN (RFC 3461 §4).
func rcptOptionsFor(opts *smtp.RcptOptions, dsn bool) *smtp.RcptOptions {
	if opts == nil || dsn || opts.Delivery == nil || opts.Delivery.DSN == nil {
		return opts
	}
	clone := *opts
	delivery := *opts.Delivery
	delivery.DSN = nil
	clone.Delivery = &delivery
	return &clone
}

func wantsRequireTLS(opts *smtp.MailOptions) bool {
	return opts != nil && opts.Delivery != nil && opts.Delivery.RequireTLS
}

// replyFromError records a received reply carried by an *smtp.Error.
func replyFromError(e *smtp.Error, command string) *smtp.RecipientResult {
	return &smtp.RecipientResult{Command: command, Code: e.Code, Enhanced: e.Enhanced, Text: e.Text}
}
