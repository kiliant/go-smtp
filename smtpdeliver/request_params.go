package smtpdeliver

import (
	"errors"
	"fmt"
	"strings"
	"time"

	smtp "github.com/kiliant/go-smtp"
)

// maxCommandText bounds the caller-supplied text of one MAIL or RCPT command:
// the path and every parameter keyword and value. It is far above the 512
// octets of RFC 5321 §4.5.3.1.4 plus every registered extension's allowance,
// and, even when xtext encoding triples it, below the size at which smtpclient
// refuses a command only after sending the ones queued before it.
const maxCommandText = 8 << 10

// reservedMailParams are the parameters the Deliverer acts on itself: which
// MX qualifies, how content is transferred, and when a failure is permanent.
// Passed through Extra they would reach the wire with none of that applied.
var reservedMailParams = map[string]string{
	"SIZE":       "Message.Size",
	"BODY":       "MailOptions.Transport.Body",
	"SMTPUTF8":   "MailOptions.Transport.SMTPUTF8",
	"REQUIRETLS": "MailOptions.Delivery.RequireTLS",
}

// validateMailOptions rejects MAIL parameters no server could be sent, so
// that a malformed request is a call error and not a temporary failure at
// every MX host. The rules are those smtpclient applies before writing; the
// two are held together by TestRequestRulesMatchClient.
func validateMailOptions(from string, opts *smtp.MailOptions) error {
	if opts == nil {
		return validateCommandText("EnvelopeFrom", from, nil)
	}
	texts := []string{opts.Auth}
	if t := opts.Transport; t != nil {
		if t.Size != nil && *t.Size < 0 {
			return fmt.Errorf("smtpdeliver: negative MailOptions.Transport.Size %d", *t.Size)
		}
		texts = append(texts, string(t.Body))
	}
	if d := opts.Delivery; d != nil {
		if d.DSN != nil {
			texts = append(texts, string(d.DSN.Return), d.DSN.EnvelopeID)
		}
		if err := validateDeliverBy(d.DeliverBy); err != nil {
			return fmt.Errorf("smtpdeliver: MailOptions.Delivery.DeliverBy: %w", err)
		}
		if err := validateFutureRelease(from, d.FutureRelease); err != nil {
			return fmt.Errorf("smtpdeliver: MailOptions.Delivery.FutureRelease: %w", err)
		}
		if err := validateMTPriority(d.MTPriority); err != nil {
			return fmt.Errorf("smtpdeliver: MailOptions.Delivery.MTPriority: %w", err)
		}
		texts = append(texts, string(d.MTPriority))
	}
	if l := opts.Legacy; l != nil {
		if err := validateLegacy(opts); err != nil {
			return fmt.Errorf("smtpdeliver: MailOptions.Legacy: %w", err)
		}
		texts = append(texts, l.Solicit, l.TransitID, l.Submitter)
	}
	if err := validateParams("MailOptions.Extra", opts.Extra); err != nil {
		return err
	}
	for i, p := range opts.Extra {
		if field, reserved := reservedMailParams[strings.ToUpper(p.Keyword)]; reserved {
			return fmt.Errorf("smtpdeliver: MailOptions.Extra[%d] sets %s, which decides how the message may be delivered; set %s instead", i, p.Keyword, field)
		}
	}
	return validateCommandText("EnvelopeFrom and MailOptions", from, opts.Extra, texts...)
}

// validateRcptOptions is validateMailOptions for one recipient's RCPT
// parameters. where names the recipient in errors.
func validateRcptOptions(where, address string, opts *smtp.RcptOptions) error {
	if opts == nil {
		return validateCommandText(where, address, nil)
	}
	var texts []string
	if d := opts.Delivery; d != nil {
		if d.DSN != nil {
			if err := validateNotify(d.DSN.Notify); err != nil {
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.DSN.Notify: %w", where, err)
			}
			if (d.DSN.OriginalType == "") != (d.DSN.Original == "") {
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.DSN: ORCPT needs both OriginalType and Original (RFC 3461 §4.2)", where)
			}
			if d.DSN.OriginalType != "" && !isAtom(d.DSN.OriginalType) {
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.DSN.OriginalType %q is not an atom (RFC 3461 §4.2)", where, d.DSN.OriginalType)
			}
			for _, n := range d.DSN.Notify {
				texts = append(texts, string(n))
			}
			texts = append(texts, d.DSN.OriginalType, d.DSN.Original)
		}
		if r := d.RRVS; r != nil {
			if _, err := time.Parse(time.RFC3339, r.Timestamp); err != nil {
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.RRVS.Timestamp %q is not an RFC 3339 date-time (RFC 7293)", where, r.Timestamp)
			}
			switch strings.ToUpper(r.Disposition) {
			case "", "C", "R":
			default:
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.RRVS.Disposition %q is not C or R (RFC 7293)", where, r.Disposition)
			}
		}
	}
	if err := validateParams(where+".Options.Extra", opts.Extra); err != nil {
		return err
	}
	return validateCommandText(where, address, opts.Extra, texts...)
}

func validateCommandText(where, path string, extra []smtp.Param, texts ...string) error {
	n := len(path)
	for _, t := range texts {
		n += len(t)
	}
	for _, p := range extra {
		n += len(p.Keyword) + len(p.Value) + 2
	}
	if n > maxCommandText {
		return fmt.Errorf("smtpdeliver: %s needs a command of %d octets or more; the limit is %d", where, n, maxCommandText)
	}
	return nil
}

// validateNotify applies RFC 3461 §4.1: NEVER stands alone and no value
// repeats. The vocabulary itself stays open.
func validateNotify(notify []smtp.DSNNotify) error {
	seen := map[string]bool{}
	for _, part := range notify {
		for _, v := range strings.Split(strings.ToUpper(string(part)), ",") {
			if !isAtom(v) {
				return fmt.Errorf("invalid value %q", v)
			}
			if seen[v] {
				return fmt.Errorf("duplicate value %q", v)
			}
			seen[v] = true
		}
	}
	if seen["NEVER"] && len(seen) != 1 {
		return errors.New("NEVER must be used alone (RFC 3461 §4.1)")
	}
	return nil
}

// validateDeliverBy applies the RFC 2852 §4 by-value grammar.
func validateDeliverBy(d *smtp.DeliverByOptions) error {
	if d == nil {
		return nil
	}
	lowest := int64(-999999999)
	switch strings.ToUpper(d.Mode) {
	case "N":
	case "R":
		lowest = 1
	default:
		return fmt.Errorf("mode %q is not N or R (RFC 2852 §4)", d.Mode)
	}
	if d.Seconds < lowest || d.Seconds > 999999999 {
		return fmt.Errorf("%d seconds is outside %d..999999999 for mode %s (RFC 2852 §4)", d.Seconds, lowest, d.Mode)
	}
	return nil
}

func validateFutureRelease(from string, f *smtp.FutureReleaseOptions) error {
	if f == nil {
		return nil
	}
	if from == "" {
		return errors.New("must not be requested with a null reverse-path")
	}
	if (f.HoldForSeconds == 0) == (f.HoldUntil == "") {
		return errors.New("exactly one of HoldForSeconds and HoldUntil is required (RFC 4865)")
	}
	if f.HoldForSeconds < 0 {
		return fmt.Errorf("negative HoldForSeconds %d", f.HoldForSeconds)
	}
	if f.HoldUntil != "" {
		if _, err := time.Parse(time.RFC3339, f.HoldUntil); err != nil {
			return fmt.Errorf("value %q of HoldUntil is not an RFC 3339 date-time", f.HoldUntil)
		}
	}
	return nil
}

func validateMTPriority(p smtp.MTPriority) error {
	if p == "" {
		return nil
	}
	digits := strings.TrimPrefix(string(p), "-")
	if digits == string(p) {
		digits = strings.TrimPrefix(digits, "+")
	}
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return fmt.Errorf("%q is not a number (RFC 6710)", p)
	}
	return nil
}

// validateLegacy checks the RFC 3865 SOLICIT, RFC 3885 MTRK and RFC 4405
// SUBMITTER values.
func validateLegacy(opts *smtp.MailOptions) error {
	l := opts.Legacy
	if l.Solicit != "" {
		for _, keyword := range strings.Split(l.Solicit, ",") {
			if keyword == "" || strings.ContainsFunc(keyword, func(r rune) bool {
				return r >= 0x80 || !isAlnum(byte(r)) && !strings.ContainsRune("!#$%&'*+-.^_`{|}~:", r)
			}) {
				return fmt.Errorf("value %q of Solicit is not a list of solicitation keywords (RFC 3865)", l.Solicit)
			}
		}
	}
	if l.TransitID != "" {
		certifier, timeout, hasTimeout := strings.Cut(l.TransitID, ":")
		badTimeout := hasTimeout && (timeout == "" || len(timeout) > 9 || strings.Trim(timeout, "0123456789") != "")
		if certifier == "" || badTimeout || strings.ContainsFunc(certifier, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/')
		}) {
			return fmt.Errorf("value %q of TransitID is not an MTRK value (RFC 3885)", l.TransitID)
		}
		var envid string
		if opts.Delivery != nil && opts.Delivery.DSN != nil {
			envid = opts.Delivery.DSN.EnvelopeID
		}
		if local, host, ok := strings.Cut(envid, "@"); !ok || local == "" || host == "" || strings.Contains(host, "@") {
			return errors.New("a TransitID needs Delivery.DSN.EnvelopeID in local-envid@fqhn form (RFC 3885)")
		}
	}
	if l.Submitter != "" {
		if err := validatePath("MailOptions.Legacy.Submitter", l.Submitter, false, false); err != nil {
			return err
		}
		if at := strings.LastIndexByte(l.Submitter, '@'); at <= 0 || at == len(l.Submitter)-1 {
			return fmt.Errorf("value %q of Submitter is not a mailbox (RFC 4405)", l.Submitter)
		}
	}
	return nil
}

// isAtom reports whether s is an RFC 5321 §4.1.2 Atom.
func isAtom(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && !strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", rune(c)) {
			return false
		}
	}
	return s != ""
}
