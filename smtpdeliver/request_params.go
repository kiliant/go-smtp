package smtpdeliver

import (
	"errors"
	"fmt"
	"net/netip"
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

// singleParams are the parameters that Extra may carry only once: those with a
// typed field, whose specifications give them one value (RFC 3461 §4.5 and RFC
// 4865 §4.2 require a server to refuse a second). A parameter that gets a typed
// field after the first release must not be added: a caller may already repeat
// it in Extra.
var singleParams = map[string]bool{
	"AUTH": true, "RET": true, "ENVID": true, "BY": true, "HOLDFOR": true, "MT-PRIORITY": true,
	"SOLICIT": true, "MTRK": true, "SUBMITTER": true, "CONPERM": true,
	"NOTIFY": true, "ORCPT": true, "RRVS": true, "CONNEG": true,
}

// validateMailOptions rejects MAIL parameters no server could be sent, so
// that a malformed request is a call error and not a temporary failure at
// every MX host. The rules are those smtpclient applies before writing; the
// two are held together by TestRequestRulesMatchClient. Where smtpclient would
// send a value that every server must refuse, these rules are stricter: a 501
// to MAIL is final for every recipient (TestRequestRulesStricterThanClient).
func validateMailOptions(from string, opts *smtp.MailOptions) error {
	if opts == nil {
		return validateCommandText("EnvelopeFrom", from, nil)
	}
	texts := []string{opts.Auth}
	if t := opts.Transport; t != nil {
		if t.Size != nil && *t.Size < 0 {
			return fmt.Errorf("smtpdeliver: negative MailOptions.Transport.Size %d", *t.Size)
		}
		if !isParamValue(string(t.Body)) {
			return fmt.Errorf("smtpdeliver: MailOptions.Transport.Body %q is not a parameter value (RFC 5321 §4.1.2)", t.Body)
		}
		texts = append(texts, string(t.Body))
	}
	if d := opts.Delivery; d != nil {
		if d.DSN != nil {
			if !isParamValue(string(d.DSN.Return)) {
				return fmt.Errorf("smtpdeliver: MailOptions.Delivery.DSN.Return %q is not a parameter value (RFC 5321 §4.1.2)", d.DSN.Return)
			}
			if !isPrintable(d.DSN.EnvelopeID) {
				return fmt.Errorf("smtpdeliver: MailOptions.Delivery.DSN.EnvelopeID %q is not printable US-ASCII (RFC 3461 §4.4)", d.DSN.EnvelopeID)
			}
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
	if err := validateRepeats("MailOptions.Extra", typedMailParams(opts), opts.Extra); err != nil {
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
			if d.DSN.OriginalType != "" && !isAtomValue(d.DSN.OriginalType) {
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.DSN.OriginalType %q is not an atom a parameter can carry (RFC 3461 §4.2)", where, d.DSN.OriginalType)
			}
			if !isPrintable(d.DSN.Original) {
				return fmt.Errorf("smtpdeliver: %s.Options.Delivery.DSN.Original %q is not printable US-ASCII (RFC 3461 §4.2)", where, d.DSN.Original)
			}
			for _, n := range d.DSN.Notify {
				texts = append(texts, string(n))
			}
			texts = append(texts, d.DSN.OriginalType, d.DSN.Original)
		}
		if r := d.RRVS; r != nil {
			if !isDateTime(r.Timestamp) {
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
	if err := validateRepeats(where+".Options.Extra", typedRcptParams(opts), opts.Extra); err != nil {
		return err
	}
	return validateCommandText(where, address, opts.Extra, texts...)
}

// typedMailParams lists the MAIL parameters that opts' typed fields put on the
// wire, except the reserved ones, which Extra may never name.
func typedMailParams(opts *smtp.MailOptions) []string {
	var out []string
	add := func(set bool, keywords ...string) {
		if set {
			out = append(out, keywords...)
		}
	}
	add(opts.Auth != "", "AUTH")
	if d := opts.Delivery; d != nil {
		add(d.DSN != nil && d.DSN.Return != "", "RET")
		add(d.DSN != nil && d.DSN.EnvelopeID != "", "ENVID")
		add(d.DeliverBy != nil, "BY")
		add(d.FutureRelease != nil, "HOLDFOR") // or HOLDUNTIL; see validateRepeats
		add(d.MTPriority != "", "MT-PRIORITY")
	}
	if l := opts.Legacy; l != nil {
		add(l.Solicit != "", "SOLICIT")
		add(l.TransitID != "", "MTRK")
		add(l.Submitter != "", "SUBMITTER")
		add(l.ConPerm, "CONPERM")
	}
	return out
}

// typedRcptParams is typedMailParams for RCPT.
func typedRcptParams(opts *smtp.RcptOptions) []string {
	var out []string
	if d := opts.Delivery; d != nil {
		if d.DSN != nil && len(d.DSN.Notify) != 0 {
			out = append(out, "NOTIFY")
		}
		if d.DSN != nil && d.DSN.OriginalType != "" {
			out = append(out, "ORCPT")
		}
		if d.RRVS != nil {
			out = append(out, "RRVS")
		}
	}
	if opts.Legacy != nil && opts.Legacy.ConNeg {
		out = append(out, "CONNEG")
	}
	return out
}

// validateRepeats rejects an Extra parameter that would appear a second time
// where that is known to be wrong. A keyword this module does not know may
// repeat: only its specification can say whether that is allowed.
func validateRepeats(where string, typed []string, extra []smtp.Param) error {
	set := map[string]bool{}
	for _, keyword := range typed {
		set[keyword] = true
	}
	for i, p := range extra {
		keyword := strings.ToUpper(p.Keyword)
		if keyword == "HOLDUNTIL" {
			keyword = "HOLDFOR" // two names for one hold-param (RFC 4865 §3)
		}
		if set[keyword] {
			return fmt.Errorf("smtpdeliver: %s[%d] sets %s a second time", where, i, p.Keyword)
		}
		set[keyword] = singleParams[keyword]
	}
	return nil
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
			if !isAtomValue(v) {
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
	if f.HoldForSeconds < 0 || f.HoldForSeconds > 999999999 {
		return fmt.Errorf("%d HoldForSeconds is outside 1..999999999 (RFC 4865 §3)", f.HoldForSeconds)
	}
	if f.HoldUntil != "" {
		if !isDateTime(f.HoldUntil) {
			return fmt.Errorf("value %q of HoldUntil is not an RFC 3339 date-time", f.HoldUntil)
		}
	}
	return nil
}

// isDateTime reports whether s is an RFC 3339 §5.6 date-time that is still one
// after conversion to UTC, the form smtpclient sends. time.Parse alone also
// takes a one-digit hour, a comma before the fraction and offsets such as
// +24:00.
func isDateTime(s string) bool {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || len(s) < len("2006-01-02T15:04:05Z") || s[13] != ':' || strings.Contains(s, ",") {
		return false
	}
	if !strings.HasSuffix(s, "Z") {
		if offset := s[len(s)-len("07:00"):]; offset[:2] > "23" || offset[3:] > "59" {
			return false
		}
	}
	year := t.UTC().Year()
	return year >= 0 && year <= 9999
}

// validateMTPriority checks the syntax only. smtp.MTPriority documents that a
// value outside today's range of -9 to 9 still goes to the wire.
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
		if len(l.Solicit) > 1000 {
			return fmt.Errorf("a Solicit value of %d characters is longer than 1000 (RFC 3865)", len(l.Solicit))
		}
		for _, keyword := range strings.Split(l.Solicit, ",") {
			if !isSolicitationKeyword(keyword) {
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
	if l.Submitter != "" && !isMailbox(l.Submitter) {
		return fmt.Errorf("value %q of Submitter is not a mailbox (RFC 4405)", l.Submitter)
	}
	return nil
}

// isSolicitationKeyword reports whether s is an RFC 3865 word: a letter, then
// letters, digits and the characters ".", "-", "_" and ":".
func isSolicitationKeyword(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && !strings.ContainsRune(".-_:", rune(c)) {
			return false
		}
	}
	return s != "" && isAlnum(s[0]) && s[0] > '9'
}

// isPrintable reports whether s is US-ASCII graphic characters and white space,
// the only text RFC 3461 lets ENVID and ORCPT carry before xtext encoding.
func isPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 || c > 0x7e) && c != '\t' {
			return false
		}
	}
	return true
}

// maxMailbox is the longest mailbox smtpclient parses, 4096 octets with the
// angle brackets. RFC 5321 §4.5.3.1.3 requires servers to accept 256.
const maxMailbox = 4094

// isMailbox reports whether s is an ASCII RFC 5321 §4.1.2 Mailbox.
func isMailbox(s string) bool {
	at := strings.LastIndexByte(s, '@')
	if at < 0 || len(s) > maxMailbox {
		return false
	}
	local, domain := s[:at], s[at+1:]
	if strings.HasPrefix(local, `"`) {
		if !isQuotedString(local) {
			return false
		}
	} else {
		for _, atom := range strings.Split(local, ".") {
			if !isAtom(atom) {
				return false
			}
		}
	}
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		return isAddressLiteral(domain[1 : len(domain)-1])
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || !isAlnum(label[0]) || !isAlnum(label[len(label)-1]) {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !isAlnum(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return len(domain) <= 255
}

// isAddressLiteral reports whether s is the inside of an RFC 5321 §4.1.3
// address-literal: IPv4, "IPv6:" and an address, or another tag and content.
// A quotation mark is legal there, but smtpclient reads it as the start of a
// quoted string and refuses the mailbox.
func isAddressLiteral(s string) bool {
	tag, content, tagged := strings.Cut(s, ":")
	if !tagged || strings.EqualFold(tag, "IPv6") {
		if !tagged {
			content = s
		}
		addr, err := netip.ParseAddr(content)
		return err == nil && addr.Zone() == "" && addr.Is4() != tagged
	}
	for i := 0; i < len(tag); i++ {
		if !isAlnum(tag[i]) && tag[i] != '-' {
			return false
		}
	}
	for i := 0; i < len(content); i++ {
		if c := content[i]; c < 0x21 || c > 0x7e || strings.IndexByte(`"[]\<>`, c) >= 0 {
			return false
		}
	}
	return tag != "" && content != "" && tag[len(tag)-1] != '-'
}

// isQuotedString reports whether s is one RFC 5321 §4.1.2 Quoted-string that
// a path can carry: "<" and ">" are left out, as in validatePath.
func isQuotedString(s string) bool {
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			return i == len(s)-1
		case c == '\\' && i+1 < len(s):
			i++
			if s[i] < 0x20 || s[i] > 0x7e || s[i] == '<' || s[i] == '>' {
				return false
			}
		case c < 0x20 || c > 0x7e || c == '\\' || c == '<' || c == '>':
			return false
		}
	}
	return false
}

// isParamValue reports whether s can follow "=" in an esmtp-param (RFC 5321
// §4.1.2). Empty means the parameter is absent or has no value.
func isParamValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '=' {
			return false
		}
	}
	return true
}

// isAtomValue reports whether s is an Atom that is also a parameter value.
func isAtomValue(s string) bool { return isAtom(s) && isParamValue(s) }

// isAtom reports whether s is an RFC 5321 §4.1.2 Atom.
func isAtom(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && !strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", rune(c)) {
			return false
		}
	}
	return s != ""
}
