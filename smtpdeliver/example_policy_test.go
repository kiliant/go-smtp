package smtpdeliver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kiliant/go-smtp/smtpdeliver"
)

// filePolicyCache keeps every policy in one JSON file. It is an example of the
// contract, not a store for a large sender, which would use its database.
func filePolicyCache(path string) (smtpdeliver.PolicyCache, error) {
	var mu sync.Mutex
	entries := map[string]smtpdeliver.PolicyCacheEntry{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist): // first start
	case err != nil:
		return smtpdeliver.PolicyCache{}, err
	default:
		if err := json.Unmarshal(data, &entries); err != nil {
			return smtpdeliver.PolicyCache{}, err
		}
	}
	return smtpdeliver.PolicyCache{
		// An error from Load means "unknown" and defers delivery. Report a
		// missing entry with false and a nil error instead.
		Load: func(_ context.Context, req *smtpdeliver.PolicyCacheLoadRequest) (smtpdeliver.PolicyCacheEntry, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			entry, ok := entries[req.Domain]
			return entry, ok, nil
		},
		Store: func(_ context.Context, req *smtpdeliver.PolicyCacheStoreRequest) error {
			mu.Lock()
			defer mu.Unlock()
			entries[req.Entry.Domain] = req.Entry
			data, err := json.Marshal(entries)
			if err != nil {
				return err
			}
			return replaceFile(path, data)
		},
	}, nil
}

// replaceFile writes, syncs and renames, so that a crash or a power loss leaves
// the old content or the new one, never a part.
func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after a successful rename
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// A durable MTA-STS policy cache. A domain's "enforce" policy protects mail
// only as long as the sender remembers it: an attacker who blocks the policy
// lookup after a restart would otherwise get mail over plain text. For the same
// reason NewMemoryPolicyCache suits tests and short-lived tools only.
func ExamplePolicyCache() {
	dir, err := os.MkdirTemp("", "policies")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "mta-sts.json")
	ctx := context.Background()

	cache, err := filePolicyCache(path)
	if err != nil {
		log.Fatal(err)
	}
	// A Deliverer calls Store after it fetched a policy.
	err = cache.Store(ctx, &smtpdeliver.PolicyCacheStoreRequest{Entry: smtpdeliver.PolicyCacheEntry{
		Domain:    "rcpt.example",
		ID:        "20261226",
		Body:      []byte("version: STSv1\nmode: enforce\nmx: mx.rcpt.example\nmax_age: 604800\n"),
		FetchedAt: time.Now(),
	}})
	if err != nil {
		log.Fatal(err)
	}

	// After a restart the policy is still there.
	cache, err = filePolicyCache(path)
	if err != nil {
		log.Fatal(err)
	}
	_, err = smtpdeliver.New(&smtpdeliver.Options{
		LocalNames: []string{"mail.sender.example"},
		MTASTS:     &smtpdeliver.MTASTSOptions{Cache: cache},
	})
	if err != nil {
		log.Fatal(err)
	}
	entry, ok, err := cache.Load(ctx, &smtpdeliver.PolicyCacheLoadRequest{Domain: "rcpt.example"})
	fmt.Println(entry.ID, ok, err)
	// Output:
	// 20261226 true <nil>
}
