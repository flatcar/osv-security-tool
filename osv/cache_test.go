package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCacheReusesPackageQueriesAndAdvisories(t *testing.T) {
	var queries, gets atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			queries.Add(1)
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-1"}]},{"vulns":[]}]}`))
			return
		}
		gets.Add(1)
		if r.URL.Path != "/v1/vulns/GHSA-1" {
			t.Errorf("unexpected advisory request: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"id":"GO-1","summary":"full record","aliases":["GHSA-1","CVE-1"],"affected":[{"package":{"ecosystem":"Go","name":"example.com/mod"},"versions":["v1.0.0"]}]}`))
	})
	dir := t.TempDir()
	client.Cache = &Cache{Dir: dir, MaxAge: time.Hour}
	safe := goPackage("example.com/safe", "v2.0.0")
	for range 2 {
		got, err := client.Query(context.Background(), []Package{testPackage, safe})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[testPackage][0].GetSummary() != "full record" {
			t.Fatalf("unexpected findings: %v", got)
		}
		if record := got[testPackage][0]; record.GetId() != "GO-1" || !slices.Contains(record.GetAliases(), "GHSA-1") {
			t.Fatalf("alias-resolved record not preserved: %v", record)
		}
		// A new client must reuse the disk entries, not process-local state.
		client = &Client{BaseURL: client.BaseURL, Cache: &Cache{Dir: dir, MaxAge: time.Hour}}
	}
	got, err := client.Get(context.Background(), []string{"GHSA-1"})
	if err != nil || len(got) != 1 {
		t.Fatalf("cached Get: %v, %v", got, err)
	}
	if queries.Load() != 1 || gets.Load() != 1 {
		t.Fatalf("upstream calls: query=%d get=%d", queries.Load(), gets.Load())
	}
}

func TestCacheExpiryAndRefresh(t *testing.T) {
	var queries, gets atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			queries.Add(1)
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-1"}]}]}`))
			return
		}
		gets.Add(1)
		_, _ = w.Write([]byte(`{"id":"GO-1"}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	query := func() {
		t.Helper()
		if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
			t.Fatal(err)
		}
	}
	query()
	expireCache(t, client.Cache.Dir)
	query()
	client.Cache.Refresh = true
	query()
	client.Cache.Refresh = false
	query()
	client.Cache = nil
	query()
	if queries.Load() != 4 || gets.Load() != 4 {
		t.Fatalf("upstream calls: query=%d get=%d, want 4 each", queries.Load(), gets.Load())
	}
}

func expireCache(t *testing.T, dir string) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var entry cacheEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			t.Fatal(err)
		}
		entry.WrittenAt = time.Now().Add(-2 * time.Hour)
		raw, err = json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCacheMixedQueriesPreserveResultsAndOriginalExpiry(t *testing.T) {
	freshPackage := goPackage("example.com/new", "v2.0.0")
	var queries atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var request queryBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			wantPackage, id := testPackage, "GO-cached"
			if queries.Add(1) == 2 {
				wantPackage, id = freshPackage, "GO-new"
			}
			if len(request.Queries) != 1 || request.Queries[0].Package.Name != wantPackage.Name {
				t.Errorf("querybatch = %+v, want only %s", request.Queries, wantPackage.Name)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(queryBatchResponse{Results: []queryResult{{Vulns: []queryVuln{{ID: id}}}}})
			return
		}
		_ = json.NewEncoder(w).Encode(vulnResponse{ID: strings.TrimPrefix(r.URL.Path, "/v1/vulns/")})
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: 3 * time.Hour}
	if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
		t.Fatal(err)
	}
	expireCache(t, client.Cache.Dir)
	for _, maxAge := range []time.Duration{3 * time.Hour, time.Hour, time.Hour} {
		client.Cache.MaxAge = maxAge
		got, err := client.Query(context.Background(), []Package{testPackage, freshPackage})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 {
			t.Fatalf("mixed query returned %d packages, want 2", len(got))
		}
		for pkg, id := range map[Package]string{testPackage: "GO-cached", freshPackage: "GO-new"} {
			if records := got[pkg]; len(records) != 1 || records[0].GetId() != id {
				t.Fatalf("query for %+v returned %v, want %s", pkg, records, id)
			}
		}
	}
	if queries.Load() != 3 {
		t.Fatalf("querybatch calls = %d, want initial, new package, then expired package", queries.Load())
	}
}

func TestCacheSeparatesQueryInputsAndServers(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"results":[{}]}`))
		} else {
			_, _ = w.Write([]byte(`{"id":"GO-1"}`))
		}
	}
	first, second := newTestClient(t, handler), newTestClient(t, handler)
	for _, client := range []*Client{first, second} {
		client.Cache = &Cache{Dir: dir, MaxAge: time.Hour}
		for _, pkg := range []Package{
			testPackage, testPackage,
			goPackage(testPackage.Name, "v2.0.0"),
			goPackage("other", testPackage.Version),
			{Ecosystem: "crates.io", Name: testPackage.Name, Version: testPackage.Version},
		} {
			got, err := client.Query(context.Background(), []Package{pkg})
			if err != nil || len(got) != 0 {
				t.Fatalf("empty query: %v, %v", got, err)
			}
		}
		if _, err := client.Get(context.Background(), []string{"GO-1"}); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 10 {
		t.Fatalf("upstream calls=%d, want 10", calls.Load())
	}
}

func TestCacheDoesNotHideOrCacheFailures(t *testing.T) {
	for _, operation := range []string{"query", "get"} {
		t.Run(operation, func(t *testing.T) {
			var fail atomic.Bool
			var calls atomic.Int32
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				if fail.Load() {
					http.Error(w, "unavailable", http.StatusBadRequest)
					return
				}
				if operation == "query" {
					_, _ = w.Write([]byte(`{"results":[{}]}`))
				} else {
					_, _ = w.Write([]byte(`{"id":"GO-1"}`))
				}
			})
			client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
			run := func() error {
				if operation == "query" {
					_, err := client.Query(context.Background(), []Package{testPackage})
					return err
				}
				_, err := client.Get(context.Background(), []string{"GO-1"})
				return err
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			expireCache(t, client.Cache.Dir)
			fail.Store(true)
			for range 2 {
				if err := run(); err == nil {
					t.Fatal("expected upstream error, not stale cache")
				}
			}
			fail.Store(false)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 4 {
				t.Fatalf("calls=%d, want 4", calls.Load())
			}
		})
	}
}

func TestCacheRefreshFailureDoesNotReturnStaleAdvisory(t *testing.T) {
	var fail atomic.Bool
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			http.Error(w, "unavailable", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"id":"GO-1"}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	if _, err := client.Get(context.Background(), []string{"GO-1"}); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	client.Cache.Refresh = true
	if _, err := client.Get(context.Background(), []string{"GO-1"}); err == nil {
		t.Fatal("refresh must report upstream failure, not return cached data")
	}
}

func TestCacheDoesNotCacheMissingAdvisories(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"id":"GO-1"}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	for i := range 2 {
		got, err := client.Get(context.Background(), []string{"GO-1"})
		if err != nil || len(got) != i {
			t.Fatalf("Get %d: %v, %v", i, got, err)
		}
	}
}
func TestCacheRefreshMissingAdvisoryEvictsPreviousRecord(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) > 1 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"id":"GO-1"}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	got, err := client.Get(context.Background(), []string{"GO-1"})
	if err != nil || len(got) != 1 {
		t.Fatalf("initial Get: %v, %v", got, err)
	}
	for _, refresh := range []bool{true, false} {
		client.Cache.Refresh = refresh
		got, err := client.Get(context.Background(), []string{"GO-1"})
		if err != nil || len(got) != 0 {
			t.Fatalf("Get with refresh=%t: %v, %v", refresh, got, err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("upstream calls = %d, want 3", calls.Load())
	}
}

func TestCacheMissingAdvisoryReportsEvictionFailure(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour, Refresh: true}
	path := filepath.Join(client.Cache.Dir, client.cacheKey("advisory", "GO-1"))
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "block-removal"), []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := client.Get(context.Background(), []string{"GO-1"})
	if err == nil || !strings.Contains(err.Error(), "removing cache") || !strings.Contains(err.Error(), strconv.Quote(path)) {
		t.Fatalf("expected cache removal error naming %q, got %v", path, err)
	}
	if !strings.Contains(err.Error(), `fetching vulnerability "GO-1"`) || !strings.Contains(err.Error(), "404 Not Found") {
		t.Fatalf("cache eviction error lost the requested ID or upstream failure: %v", err)
	}
}

func TestCacheMissingAdvisoryInvalidatesReferencingQueries(t *testing.T) {
	var corrected atomic.Bool
	var queries atomic.Int32
	other := goPackage("example.com/other", "v1.0.0")
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			queries.Add(1)
			var request queryBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if corrected.Load() && (len(request.Queries) != 1 || request.Queries[0].Package.Name != testPackage.Name) {
				t.Errorf("recovery must query only the affected package: %+v", request.Queries)
			}
			response := queryBatchResponse{}
			for _, query := range request.Queries {
				result := queryResult{}
				if query.Package.Name == other.Name {
					result.Vulns = []queryVuln{{ID: "GO-other"}}
				} else if !corrected.Load() {
					result.Vulns = []queryVuln{{ID: "GO-gone"}}
				}
				response.Results = append(response.Results, result)
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		if id == "GO-gone" && corrected.Load() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(vulnResponse{ID: id})
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: 3 * time.Hour}
	if _, err := client.Get(context.Background(), []string{"GO-gone"}); err != nil {
		t.Fatal(err)
	}
	expireCache(t, client.Cache.Dir)
	packages := []Package{testPackage, other}
	if _, err := client.Query(context.Background(), packages); err != nil {
		t.Fatal(err)
	}
	client.Cache.MaxAge = time.Hour
	corrected.Store(true)
	if _, err := client.Query(context.Background(), packages); err == nil {
		t.Fatal("expected an explicit error for the missing referenced advisory")
	}
	for range 2 {
		got, err := client.Query(context.Background(), packages)
		if err != nil || len(got) != 1 || len(got[other]) != 1 || got[other][0].GetId() != "GO-other" {
			t.Fatalf("recovery query: %v, %v", got, err)
		}
	}
	if queries.Load() != 2 {
		t.Fatalf("querybatch calls = %d, want initial and recovery", queries.Load())
	}
}

func TestCacheDoesNotCacheEmptyVulnerabilityID(t *testing.T) {
	var queries atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if queries.Add(1) == 1 {
				_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":""}]}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-1"}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"GO-1"}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	if _, err := client.Query(context.Background(), []Package{testPackage}); err == nil {
		t.Fatal("expected an error for an empty vulnerability ID")
	}
	for range 2 {
		got, err := client.Query(context.Background(), []Package{testPackage})
		if err != nil {
			t.Fatalf("query after upstream correction: %v", err)
		}
		if records := got[testPackage]; len(records) != 1 || records[0].GetId() != "GO-1" {
			t.Fatalf("corrected query returned %v, want GO-1", records)
		}
	}
	if queries.Load() != 2 {
		t.Fatalf("querybatch calls = %d, want 2", queries.Load())
	}
}

func TestCacheDoesNotPersistQueriesWithInvalidAdvisories(t *testing.T) {
	for _, response := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "missing", status: http.StatusNotFound},
		{name: "mismatched", status: http.StatusOK, body: `{"id":"GO-other"}`},
	} {
		t.Run(response.name, func(t *testing.T) {
			var queries atomic.Int32
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/querybatch":
					if queries.Add(1) == 1 {
						_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-bad"}]}]}`))
						return
					}
					_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-1"}]}]}`))
				case "/v1/vulns/GO-bad":
					w.WriteHeader(response.status)
					_, _ = w.Write([]byte(response.body))
				case "/v1/vulns/GO-1":
					_, _ = w.Write([]byte(`{"id":"GO-1"}`))
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
			if _, err := client.Query(context.Background(), []Package{testPackage}); err == nil {
				t.Fatal("expected invalid advisory error")
			}
			for range 2 {
				got, err := client.Query(context.Background(), []Package{testPackage})
				if err != nil {
					t.Fatalf("query after upstream correction: %v", err)
				}
				if records := got[testPackage]; len(records) != 1 || records[0].GetId() != "GO-1" {
					t.Fatalf("corrected query returned %v, want GO-1", records)
				}
			}
			if queries.Load() != 2 {
				t.Fatalf("querybatch calls = %d, want 2", queries.Load())
			}
		})
	}
}

func TestCacheAdvisoryValidationErrorIdentifiesEntry(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"id":"GO-1"}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	if _, err := client.Get(context.Background(), []string{"GO-1"}); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(client.Cache.Dir, "*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("cache entries: %v, %v", paths, err)
	}
	raw, err := json.Marshal(cacheEntry{
		WrittenAt: time.Now(),
		Value:     json.RawMessage(`{"id":"GO-2"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[0], raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = client.Get(context.Background(), []string{"GO-1"})
	if err == nil || !strings.Contains(err.Error(), "cached vulnerability") || !strings.Contains(err.Error(), strconv.Quote(paths[0])) {
		t.Fatalf("expected cache-origin error naming %q, got %v", paths[0], err)
	}
	if calls.Load() != 1 {
		t.Fatalf("validation failure contacted upstream: %d calls", calls.Load())
	}
	client.Cache.Refresh = true
	got, err := client.Get(context.Background(), []string{"GO-1"})
	if err != nil || got["GO-1"].GetId() != "GO-1" || calls.Load() != 2 {
		t.Fatalf("refresh recovery: records=%v, err=%v, calls=%d", got, err, calls.Load())
	}
}

func TestCacheDecodeErrorsIdentifyEntry(t *testing.T) {
	for _, kind := range []string{"query", "advisory"} {
		t.Run(kind, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				t.Error("invalid cached payload must not contact upstream")
				w.WriteHeader(http.StatusBadRequest)
			})
			client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
			key, value := client.cacheKey("query", testPackage), []byte(`{}`)
			if kind == "advisory" {
				key, value = client.cacheKey("advisory", "GO-1"), []byte(`{"id":42}`)
			}
			if err := client.Cache.write(key, value); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "query" {
				_, err = client.Query(context.Background(), []Package{testPackage})
			} else {
				_, err = client.Get(context.Background(), []string{"GO-1"})
			}
			path := filepath.Join(client.Cache.Dir, key)
			if err == nil || !strings.Contains(err.Error(), "decoding cached") || !strings.Contains(err.Error(), strconv.Quote(path)) {
				t.Fatalf("expected cache decode error naming %q, got %v", path, err)
			}
		})
	}
}

func TestCacheErrorsAreExplicit(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	})
	client.Cache = &Cache{Dir: t.TempDir(), MaxAge: time.Hour}
	if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(client.Cache.Dir, "*.json"))
	if len(paths) != 1 {
		t.Fatalf("cache files: %v", paths)
	}
	if err := os.WriteFile(paths[0], []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Query(context.Background(), []Package{testPackage}); err == nil || !strings.Contains(err.Error(), "cache") {
		t.Fatalf("expected corrupt cache error, got %v", err)
	}
	client.Cache.Refresh = true
	if _, err := client.Query(context.Background(), []Package{testPackage}); err != nil {
		t.Fatalf("refresh should repair corrupt entry: %v", err)
	}
	client.Cache.Dir = paths[0]
	if _, err := client.Query(context.Background(), []Package{testPackage}); err == nil || !strings.Contains(err.Error(), "writing cache") {
		t.Fatalf("expected cache write error, got %v", err)
	}
	for _, cache := range []*Cache{{Dir: t.TempDir()}, {MaxAge: time.Hour}} {
		client.Cache = cache
		if _, err := client.Query(context.Background(), nil); err == nil {
			t.Fatal("expected invalid cache configuration error")
		}
		if _, err := client.Get(context.Background(), nil); err == nil {
			t.Fatal("expected invalid cache configuration error")
		}
	}
}
