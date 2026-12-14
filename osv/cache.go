package osv

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Cache enables persistent local reuse of successful OSV responses.
// A nil Client.Cache always queries the server.
type Cache struct {
	Dir    string
	MaxAge time.Duration
	// Refresh bypasses reads but replaces entries after successful requests.
	Refresh bool
}

type cacheEntry struct {
	WrittenAt time.Time       `json:"written_at"`
	Value     json.RawMessage `json:"value"`
}

func (c *Cache) validate() error {
	if c != nil && (c.Dir == "" || c.MaxAge <= 0) {
		return errors.New("osv: cache requires a directory and positive max age")
	}
	return nil
}

func (c *Client) cacheKey(kind string, input any) string {
	encoded, _ := json.Marshal([]any{"osv-cache-v1", c.api().BaseHostURL, kind, input})
	return fmt.Sprintf("%x.json", sha256.Sum256(encoded))
}

func (c *Client) cacheQueryIDs(pkgs []Package, idsByPackage map[Package][]string) error {
	for _, pkg := range pkgs {
		ids := idsByPackage[pkg]
		if ids == nil {
			ids = []string{}
		}
		raw, err := json.Marshal(ids)
		if err != nil {
			return fmt.Errorf("osv: encoding cached query: %w", err)
		}
		if err := c.Cache.write(c.cacheKey("query", pkg), raw); err != nil {
			return err
		}
	}
	return nil
}

func (c *Cache) read(key string) ([]byte, error) {
	if c == nil || c.Refresh {
		return nil, nil
	}
	path := filepath.Join(c.Dir, key)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("osv: reading cache %q: %w", path, err)
	}
	var entry cacheEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, fmt.Errorf("osv: decoding cache %q: %w", path, err)
	}
	if entry.WrittenAt.IsZero() || len(entry.Value) == 0 || string(entry.Value) == "null" {
		return nil, fmt.Errorf("osv: invalid cache entry %q", path)
	}
	age := time.Since(entry.WrittenAt)
	if age < 0 || age >= c.MaxAge {
		return nil, nil
	}
	return entry.Value, nil
}

func (c *Cache) write(key string, value []byte) error {
	if c == nil {
		return nil
	}
	if err := c.store(key, value); err != nil {
		return fmt.Errorf("osv: writing cache in %q: %w", c.Dir, err)
	}
	return nil
}

func (c *Cache) remove(key string) error {
	if c == nil {
		return nil
	}
	path := filepath.Join(c.Dir, key)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("osv: removing cache %q: %w", path, err)
	}
	return nil
}

func (c *Cache) store(key string, value []byte) error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(cacheEntry{WrittenAt: time.Now(), Value: value})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(c.Dir, ".osv-cache-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(c.Dir, key))
}
