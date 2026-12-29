package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	smtp "github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpserver"
)

// staleAfter is the age at which a file in tmp is the remains of a crash.
const staleAfter = 36 * time.Hour

// maildir delivers to Maildir folders. A message is written to tmp, synced, and
// then moved to new, so that a reader never sees half of one, and the client is
// told yes only when the message would survive a power failure.
type maildir struct {
	mailboxes map[string]string // lower-case address to directory
	quota     int64             // bytes in one mailbox; zero means no limit
	host      string
	counter   atomic.Uint64

	// commit serializes the last step of all deliveries. Without it, two
	// messages that fit one at a time could exceed a quota together.
	commit sync.Mutex

	afterMove func() // called between the delivery and the reply; for tests
}

// newMaildir creates missing folders and removes what a crash left in tmp.
func newMaildir(mailboxes map[string]string, quota int64) (*maildir, error) {
	host, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	m := &maildir{
		mailboxes: make(map[string]string, len(mailboxes)),
		quota:     quota,
		host:      strings.NewReplacer("/", "_", ":", "_").Replace(host),
		afterMove: func() {},
	}
	for address, directory := range mailboxes {
		for _, folder := range []string{"tmp", "new", "cur"} {
			if err := os.MkdirAll(filepath.Join(directory, folder), 0o700); err != nil {
				return nil, err
			}
		}
		old, err := os.ReadDir(filepath.Join(directory, "tmp"))
		if err != nil {
			return nil, err
		}
		for _, entry := range old {
			if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > staleAfter {
				_ = os.Remove(filepath.Join(directory, "tmp", entry.Name()))
			}
		}
		m.mailboxes[strings.ToLower(address)] = directory
	}
	return m, nil
}

func (m *maildir) backend() *smtpserver.Backend {
	return &smtpserver.Backend{NewSession: func(_ context.Context, conn *smtpserver.ConnInfo, _ *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
		s := &session{maildir: m, mode: conn.Mode}
		return &smtpserver.Session{
			Mail:  s.mail,
			Rcpt:  s.rcpt,
			Data:  s.data,
			Reset: func(context.Context, smtpserver.ResetReason, *smtpserver.ResetOptions) { s.reset() },
			Close: func(context.Context, *smtpserver.CloseOptions) { s.reset() },
		}, nil
	}}
}

// used returns the size of all messages in a mailbox.
func (m *maildir) used(directory string) (int64, error) {
	var total int64
	for _, folder := range []string{"new", "cur"} {
		entries, err := os.ReadDir(filepath.Join(directory, folder))
		if err != nil {
			return 0, err
		}
		for _, entry := range entries {
			// A message may be read and moved meanwhile.
			if info, err := entry.Info(); err == nil {
				total += info.Size()
			}
		}
	}
	return total, nil
}

type recipient struct {
	address   string
	directory string
}

// session holds one transaction. partial names the files in tmp that no reader
// will ever see; every way out of a transaction removes them.
type session struct {
	maildir    *maildir
	mode       smtpserver.Mode
	from       string
	size       int64 // declared by the client, or zero
	recipients []recipient
	partial    []string
}

func (s *session) reset() {
	for _, name := range s.partial {
		_ = os.Remove(name)
	}
	s.from, s.size, s.recipients, s.partial = "", 0, nil, nil
}

func (s *session) mail(_ context.Context, from string, params *smtp.MailOptions, _ *smtpserver.MailOptions) (*smtpserver.MailResult, error) {
	s.from = from
	if params != nil && params.Transport != nil && params.Transport.Size != nil {
		s.size = *params.Transport.Size
	}
	return nil, nil
}

func (s *session) rcpt(_ context.Context, to string, _ *smtp.RcptOptions, _ *smtpserver.RcptOptions) (*smtpserver.RcptResult, error) {
	// Only configured names reach the file system, never one from the network.
	directory, ok := s.maildir.mailboxes[strings.ToLower(to)]
	if !ok {
		return nil, &smtp.Error{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Text: "no such mailbox"}
	}
	if s.maildir.quota > 0 {
		used, err := s.maildir.used(directory)
		if err != nil {
			return nil, err // answered 451; the cause goes to ErrorLog
		}
		// The owner may make room, so the client should try again.
		if used >= s.maildir.quota || used+s.size > s.maildir.quota {
			return nil, &smtp.Error{Code: 452, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 2, Detail: 2}, Text: "mailbox full"}
		}
	}
	s.recipients = append(s.recipients, recipient{address: to, directory: directory})
	return nil, nil
}

func (s *session) data(_ context.Context, content io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
	names, size, err := s.write(content)
	if err != nil {
		return nil, err
	}
	outcome := s.deliver(names, size)
	s.maildir.afterMove()

	answers := make(smtp.DataResult, len(s.recipients))
	for i, to := range s.recipients {
		answers[i] = outcome[to.directory]
		answers[i].Recipient = to.address
	}
	if s.mode == smtpserver.ModeLMTP {
		return &smtpserver.DataResult{Recipients: answers}, nil
	}
	// deliver gave all recipients the same answer.
	answers[0].Recipient = ""
	return &smtpserver.DataResult{Recipients: answers[:1]}, nil
}

// write stores the message in the tmp folder of every mailbox and makes the
// files durable. It returns the file for each directory. A mailbox named twice
// gets one copy.
func (s *session) write(content io.Reader) (names map[string]string, size int64, err error) {
	names = make(map[string]string)
	var files []*os.File
	defer func() {
		for _, file := range files {
			err = errors.Join(err, file.Close())
		}
	}()
	var all []io.Writer
	for _, to := range s.recipients {
		if names[to.directory] != "" {
			continue
		}
		now := time.Now()
		name := fmt.Sprintf("%d.M%dP%dQ%d.%s", now.Unix(), now.Nanosecond()/1000, os.Getpid(), s.maildir.counter.Add(1), s.maildir.host)
		file, err := os.OpenFile(filepath.Join(to.directory, "tmp", name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, 0, err
		}
		s.partial = append(s.partial, file.Name())
		names[to.directory] = name
		files = append(files, file)
		all = append(all, file)
	}
	// The server that makes the final delivery records the envelope sender
	// (RFC 5321 section 4.4). The framework has already put Received in front.
	size, err = io.Copy(io.MultiWriter(all...), io.MultiReader(strings.NewReader("Return-Path: <"+s.from+">\r\n"), content))
	if err != nil {
		return nil, 0, err
	}
	for _, file := range files {
		if err := file.Sync(); err != nil {
			return nil, 0, err
		}
	}
	return names, size, nil
}

// deliver moves the files to new and returns the answer for each directory. In
// LMTP every mailbox gets its own answer. SMTP has one for all, so there either
// every mailbox gets the message or none does.
func (s *session) deliver(names map[string]string, size int64) map[string]smtp.RecipientResult {
	m := s.maildir
	m.commit.Lock()
	defer m.commit.Unlock()
	outcome := make(map[string]smtp.RecipientResult)
	refused := smtp.RecipientResult{}
	for directory := range names {
		outcome[directory] = m.fits(directory, size)
		if !outcome[directory].Accepted() {
			refused = outcome[directory]
		}
	}
	together := s.mode != smtpserver.ModeLMTP
	if together && refused.Code != 0 {
		for directory := range names {
			outcome[directory] = refused
		}
		return outcome
	}
	var moved []string
	for _, directory := range slices.Sorted(maps.Keys(names)) {
		if !outcome[directory].Accepted() {
			continue
		}
		name := names[directory]
		target := filepath.Join(directory, "new", name)
		err := os.Rename(filepath.Join(directory, "tmp", name), target)
		if err == nil {
			moved = append(moved, target)
			err = syncDirectory(filepath.Join(directory, "new"))
		}
		if err == nil {
			continue
		}
		failure := storageFailure(err)
		if together {
			// The client will send the message again to everybody.
			for _, name := range moved {
				_ = os.Remove(name)
			}
			for directory := range names {
				outcome[directory] = failure
			}
			break
		}
		_ = os.Remove(target)
		outcome[directory] = failure
	}
	return outcome
}

// fits answers for one mailbox before the message is moved there.
func (m *maildir) fits(directory string, size int64) smtp.RecipientResult {
	if m.quota > 0 {
		used, err := m.used(directory)
		if err != nil {
			return storageFailure(err)
		}
		if used+size > m.quota {
			return smtp.RecipientResult{Code: 552, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 2, Detail: 2}, Text: "message exceeds the mailbox quota"}
		}
	}
	return smtp.RecipientResult{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 0, Detail: 0}, Text: "delivered"}
}

// storageFailure logs the cause itself: a recipient result has no place for it.
func storageFailure(cause error) smtp.RecipientResult {
	log.Print(cause)
	return smtp.RecipientResult{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 0}, Text: "cannot store the message now"}
}

// syncDirectory makes a rename in the directory durable.
func syncDirectory(name string) error {
	directory, err := os.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
