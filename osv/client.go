// Package osv looks up Go modules and Rust crates in the OSV.dev
// vulnerability database (https://google.github.io/osv.dev/api/), using
// OSV.dev's own Go client for the HTTP calls, and turns the answers into
// findings.
package osv

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/encoding/protojson"
	"osv.dev/bindings/go/api"
	"osv.dev/bindings/go/osvdev"
)

// DefaultBaseURL is OSV.dev's production API.
const DefaultBaseURL = osvdev.DefaultBaseURL

const (
	defaultFetchConcurrency = 10  // parallel GET /v1/vulns/{id} requests
	maxPagesPerQuery        = 100 // stops a server that never stops paginating
)

// Package is one package version to look up, e.g. ecosystem "Go", name
// "golang.org/x/net", version "v0.38.0".
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

// Client talks to the OSV.dev API. The zero value uses the defaults; the
// fields exist for tests and private mirrors.
type Client struct {
	BaseURL              string
	VulnFetchConcurrency int
	// Cache is optional; nil preserves fresh network queries.
	Cache *Cache
	// config replaces osvdev.DefaultConfig() when set; tests use it to skip retry waits.
	config *osvdev.ClientConfig
}

// Query returns the records of the vulnerabilities affecting each package,
// sorted by ID. Packages without vulnerabilities are not in the result.
func (c *Client) Query(ctx context.Context, pkgs []Package) (map[Package][]*osvschema.Vulnerability, error) {
	if err := c.Cache.validate(); err != nil {
		return nil, err
	}
	pkgs = unique(pkgs)
	slog.Info("querying OSV.dev", "packages", len(pkgs))
	idsByPackage, cacheMisses, err := c.queryIDs(ctx, pkgs)
	if err != nil {
		return nil, err
	}

	var allIDs []string
	for _, ids := range idsByPackage {
		allIDs = append(allIDs, ids...)
	}
	allIDs = unique(allIDs)
	slog.Info("fetching OSV records", "affected_packages", len(idsByPackage), "records", len(allIDs))
	records, err := c.fetchVulnerabilities(ctx, allIDs, false)
	if err != nil {
		var missing *missingAdvisoryError
		if errors.As(err, &missing) {
			for pkg, ids := range idsByPackage {
				if slices.Contains(ids, missing.id) {
					if removeErr := c.Cache.remove(c.cacheKey("query", pkg)); removeErr != nil {
						return nil, errors.Join(err, removeErr)
					}
				}
			}
		}
		return nil, err
	}

	result := map[Package][]*osvschema.Vulnerability{}
	for pkg, ids := range idsByPackage {
		for _, id := range ids {
			record, ok := records[id]
			if !ok {
				return nil, fmt.Errorf("osv: vulnerability %q returned by querybatch was not fetched", id)
			}
			result[pkg] = append(result[pkg], record)
		}
		// Sort by the records' own IDs: a record fetched by an alias
		// carries a different ID than the one querybatch returned.
		slices.SortFunc(result[pkg], func(a, b *osvschema.Vulnerability) int { return strings.Compare(a.GetId(), b.GetId()) })
	}
	if err := c.cacheQueryIDs(cacheMisses, idsByPackage); err != nil {
		return nil, err
	}
	return result, nil
}

// Get fetches the records with the given IDs, keyed by the requested ID.
// IDs OSV.dev has no record for are left out instead of failing.
func (c *Client) Get(ctx context.Context, ids []string) (map[string]*osvschema.Vulnerability, error) {
	if err := c.Cache.validate(); err != nil {
		return nil, err
	}
	return c.fetchVulnerabilities(ctx, unique(ids), true)
}

func (c *Client) api() *osvdev.OSVClient {
	client := osvdev.DefaultClient()
	// osvdev appends the endpoint path to the base URL as plain text.
	client.BaseHostURL = strings.TrimSuffix(cmp.Or(c.BaseURL, DefaultBaseURL), "/")
	if c.config != nil {
		client.Config = *c.config
	}
	return client
}

// queryIDs returns cache misses separately so Query persists them only
// after their advisory records have been fetched and validated.
func (c *Client) queryIDs(ctx context.Context, pkgs []Package) (map[Package][]string, []Package, error) {
	if c.Cache == nil {
		results, err := c.queryIDsRemote(ctx, pkgs)
		return results, nil, err
	}
	results := map[Package][]string{}
	var missing []Package
	for _, pkg := range pkgs {
		key := c.cacheKey("query", pkg)
		raw, err := c.Cache.read(key)
		if err != nil {
			return nil, nil, err
		}
		if raw == nil {
			missing = append(missing, pkg)
			continue
		}
		var resultsForPackage []string
		if err := json.Unmarshal(raw, &resultsForPackage); err != nil {
			return nil, nil, fmt.Errorf("osv: decoding cached query for %+v in %q: %w", pkg, filepath.Join(c.Cache.Dir, key), err)
		}
		if len(resultsForPackage) > 0 {
			results[pkg] = resultsForPackage
		}
	}
	fetched, err := c.queryIDsRemote(ctx, missing)
	if err != nil {
		return nil, nil, err
	}
	for _, pkg := range missing {
		ids := fetched[pkg]
		if len(ids) > 0 {
			results[pkg] = ids
		}
	}
	return results, missing, nil
}

// osvdev splits queries into batches but does not follow page tokens.
// Only packages with more pages are re-sent, in query order.
func (c *Client) queryIDsRemote(ctx context.Context, pkgs []Package) (map[Package][]string, error) {
	var pending []*api.Query
	for _, pkg := range pkgs {
		pending = append(pending, &api.Query{
			Package: &osvschema.Package{Ecosystem: pkg.Ecosystem, Name: pkg.Name},
			Param:   &api.Query_Version{Version: pkg.Version},
		})
	}

	idsByPackage := map[Package][]string{}
	for page := 1; len(pending) > 0; page++ {
		if page > maxPagesPerQuery {
			return nil, fmt.Errorf("osv: querybatch still paginating after %d pages", maxPagesPerQuery)
		}
		resp, err := c.api().QueryBatch(ctx, pending)
		if err != nil {
			return nil, fmt.Errorf("osv: querybatch for %d package(s): %w", len(pending), err)
		}
		if len(resp.GetResults()) != len(pending) {
			return nil, fmt.Errorf("osv: querybatch returned %d result(s) for %d package(s)", len(resp.GetResults()), len(pending))
		}

		var nextPage []*api.Query
		for i, result := range resp.GetResults() {
			query := pending[i]
			pkg := Package{Ecosystem: query.GetPackage().GetEcosystem(), Name: query.GetPackage().GetName(), Version: query.GetVersion()}
			for _, vuln := range result.GetVulns() {
				if vuln.GetId() == "" {
					return nil, fmt.Errorf("osv: querybatch returned an empty vulnerability ID for %+v", pkg)
				}
				idsByPackage[pkg] = append(idsByPackage[pkg], vuln.GetId())
			}
			if token := result.GetNextPageToken(); token != "" {
				query.PageToken = token
				nextPage = append(nextPage, query)
			}
		}
		pending = nextPage
	}
	return idsByPackage, nil
}

// fetchVulnerabilities fetches the record of every ID, a few at a time,
// since OSV.dev has no batch endpoint for this. The first error stops
// further requests. With skipMissing, unknown IDs are left out.
func (c *Client) fetchVulnerabilities(parent context.Context, ids []string, skipMissing bool) (map[string]*osvschema.Vulnerability, error) {
	var mu sync.Mutex
	records := map[string]*osvschema.Vulnerability{}

	group, groupCtx := errgroup.WithContext(parent)
	group.SetLimit(positiveOr(c.VulnFetchConcurrency, defaultFetchConcurrency))
	for _, id := range ids {
		if groupCtx.Err() != nil {
			break
		}
		group.Go(func() error {
			// Requests in flight get the parent context: osvdev would keep
			// retrying a canceled request, sleeping between attempts.
			record, err := c.fetchVulnerability(parent, id)
			if skipMissing && isNotFound(err) {
				return nil
			}
			if err != nil {
				if isNotFound(err) {
					return &missingAdvisoryError{id: id, err: err}
				}
				return err
			}
			mu.Lock()
			records[id] = record
			mu.Unlock()
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	// A canceled parent stops the loop above without any request failing.
	if err := parent.Err(); err != nil {
		return nil, fmt.Errorf("osv: fetching vulnerabilities: %w", err)
	}
	return records, nil
}

func (c *Client) fetchVulnerability(ctx context.Context, id string) (*osvschema.Vulnerability, error) {
	key := c.cacheKey("advisory", id)
	raw, err := c.Cache.read(key)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		record := &osvschema.Vulnerability{}
		if err := protojson.Unmarshal(raw, record); err != nil {
			return nil, fmt.Errorf("osv: decoding cached vulnerability %q in %q: %w", id, filepath.Join(c.Cache.Dir, key), err)
		}
		if err := validateRecord(id, record); err != nil {
			return nil, fmt.Errorf("osv: validating cached vulnerability in %q: %w", filepath.Join(c.Cache.Dir, key), err)
		}
		return record, nil
	}
	// The ID comes from the server; escaping it keeps it from changing the URL path.
	record, err := c.api().GetVulnByID(ctx, url.PathEscape(id))
	if err != nil {
		err = fmt.Errorf("osv: fetching vulnerability %q: %w", id, err)
		if isNotFound(err) {
			if removeErr := c.Cache.remove(key); removeErr != nil {
				return nil, errors.Join(err, removeErr)
			}
		}
		return nil, err
	}
	if err := validateRecord(id, record); err != nil {
		return nil, err
	}
	if c.Cache != nil {
		raw, err := protojson.Marshal(record)
		if err != nil {
			return nil, fmt.Errorf("osv: encoding cached vulnerability %q: %w", id, err)
		}
		if err := c.Cache.write(key, raw); err != nil {
			return nil, err
		}
	}
	return record, nil
}

type missingAdvisoryError struct {
	id  string
	err error
}

func (e *missingAdvisoryError) Error() string { return e.err.Error() }
func (e *missingAdvisoryError) Unwrap() error { return e.err }

func validateRecord(id string, record *osvschema.Vulnerability) error {
	if record.GetId() == "" || (record.GetId() != id && !slices.Contains(record.GetAliases(), id)) {
		return fmt.Errorf("osv: fetching vulnerability %q: response is for %q", id, record.GetId())
	}
	return nil
}

// isNotFound reports a 404 answer, which osvdev only reports as error
// text that starts with the status and ends with the response body.
func isNotFound(err error) bool {
	libraryErr := errors.Unwrap(err)
	return libraryErr != nil && strings.HasPrefix(libraryErr.Error(), `client error: status="404 `)
}

// positiveOr returns value if it is above zero, and fallback otherwise.
func positiveOr(value, fallback int) int {
	if value > 0 {
		return value
	}
	return fallback
}

// unique returns items without duplicates or zero values, in their original order.
func unique[T comparable](items []T) []T {
	var zero T
	seen := map[T]bool{}
	var out []T
	for _, item := range items {
		if item != zero && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}
