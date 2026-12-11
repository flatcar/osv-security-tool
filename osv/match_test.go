package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/flatcar/osv-security-tool/findings"
	"github.com/flatcar/osv-security-tool/sbom"
)

// newOSVTestClient starts an httptest.Server that answers querybatch
// requests from a map of "pkg:<type>/<name>@<version>" to vulnerability
// IDs, and vulns requests from a map of ID to record JSON (default: a
// record with just that ID).
func newOSVTestClient(t *testing.T, vulnsByPurl map[string][]string, records map[string]string) *Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req queryBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decoding querybatch request: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var resp queryBatchResponse
		for _, q := range req.Queries {
			typ := map[string]string{"Go": "golang", "crates.io": "cargo"}[q.Package.Ecosystem]
			var vulns []queryVuln
			for _, id := range vulnsByPurl["pkg:"+typ+"/"+q.Package.Name+"@"+q.Version] {
				vulns = append(vulns, queryVuln{ID: id})
			}
			resp.Results = append(resp.Results, queryResult{Vulns: vulns})
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		record, ok := records[id]
		if !ok {
			record = `{"id": "` + id + `"}`
		}
		_, _ = w.Write([]byte(record))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, config: noRetryWait()}
}

func matchStrings(found findings.Findings) []string {
	var got []string
	for _, m := range found.Matches {
		got = append(got, m.Package.SPDXID+" "+m.InstalledVersion+" "+m.AdvisoryID)
	}
	return got
}

func TestMatchBuildsOneEvaluatedMatchPerModuleAndRecord(t *testing.T) {
	inventory := sbom.Inventory{
		Modules: []sbom.Module{
			{Ecosystem: sbom.Golang, Name: "stdlib", Version: "go1.25.3", QueryVersion: "1.25.3", PURL: "pkg:golang/stdlib@1.25.3", SPDXID: "SPDXRef-a"},
			{Ecosystem: sbom.Golang, Name: "stdlib", Version: "go1.25.3", QueryVersion: "1.25.3", PURL: "pkg:golang/stdlib@1.25.3", SPDXID: "SPDXRef-b"},
			{Ecosystem: sbom.Cargo, Name: "smallvec", Version: "1.6.0", QueryVersion: "1.6.0", PURL: "pkg:cargo/smallvec@1.6.0", SPDXID: "SPDXRef-c"},
			{Ecosystem: sbom.Golang, Name: "example.com/safe", Version: "v1.0.0", QueryVersion: "v1.0.0", SPDXID: "SPDXRef-d"},
		},
		Skipped: []sbom.SkippedPackage{{Name: "runc", Version: "(devel)", Reason: "version is not queryable"}},
	}
	client := newOSVTestClient(t,
		map[string][]string{
			"pkg:golang/stdlib@1.25.3": {"GO-2", "GO-1"},
			"pkg:cargo/smallvec@1.6.0": {"RUSTSEC-1"},
		},
		map[string]string{"GO-1": `{"id": "GO-1", "aliases": ["CVE-2026-1"], "database_specific": {"url": "https://pkg.go.dev/vuln/GO-1"}}`},
	)

	found, err := Match(context.Background(), client, inventory)
	if err != nil {
		t.Fatalf("Match returned error: %v", err)
	}

	want := []string{"SPDXRef-a go1.25.3 GO-1", "SPDXRef-a go1.25.3 GO-2", "SPDXRef-b go1.25.3 GO-1", "SPDXRef-b go1.25.3 GO-2", "SPDXRef-c 1.6.0 RUSTSEC-1"}
	if got := matchStrings(found); !slices.Equal(got, want) {
		t.Errorf("matches = %q, want %q", got, want)
	}
	for _, m := range found.Matches {
		if m.MatchType != findings.Evaluated || m.Status != findings.Affected {
			t.Errorf("match %+v is %s/%s, want evaluated/affected", m, m.MatchType, m.Status)
		}
	}
	if got := found.Matches[0].Package; got != (findings.Package{Name: "stdlib", PURL: "pkg:golang/stdlib@1.25.3", SPDXID: "SPDXRef-a"}) {
		t.Errorf("package = %+v, want the SBOM's identity", got)
	}

	if len(found.Advisories) != 3 {
		t.Errorf("advisories = %v, want GO-1, GO-2 and RUSTSEC-1", found.Advisories)
	}
	var record map[string]any
	if err := json.Unmarshal(found.Advisories["GO-1"], &record); err != nil {
		t.Fatalf("GO-1 advisory is not JSON: %v", err)
	}
	if _, ok := record["database_specific"]; !ok {
		t.Errorf("GO-1 advisory = %s, want the full record in OSV field names", found.Advisories["GO-1"])
	}

	if found.Source.Name != SourceName || !slices.Equal(found.Source.SkippedPackages, inventory.Skipped) {
		t.Errorf("source = %+v, want %q with the skipped packages", found.Source, SourceName)
	}
}

// OSV.dev lowercases purl queries, so the module path must be sent by name
// to keep its case: github.com/Azure/... used to match nothing.
func TestMatchQueriesModulePathByName(t *testing.T) {
	inventory := sbom.Inventory{Modules: []sbom.Module{{
		Ecosystem: sbom.Golang, Name: "github.com/Azure/azure-sdk-for-go/sdk/azidentity", Version: "v1.5.0", QueryVersion: "v1.5.0",
	}}}
	client := newOSVTestClient(t, map[string][]string{"pkg:golang/github.com/Azure/azure-sdk-for-go/sdk/azidentity@v1.5.0": {"GO-3"}}, nil)

	found, err := Match(context.Background(), client, inventory)
	if err != nil {
		t.Fatalf("Match returned error: %v", err)
	}
	if len(found.Matches) != 1 {
		t.Errorf("matches = %+v, want GO-3", found.Matches)
	}
}

// querybatch can return one vulnerability under two IDs that fetch the same
// record; the module must match it once.
func TestMatchDeduplicatesRecordsFetchedByAlias(t *testing.T) {
	inventory := sbom.Inventory{Modules: []sbom.Module{{Ecosystem: sbom.Golang, Name: "example.com/mod", Version: "v1.0.0", QueryVersion: "v1.0.0", SPDXID: "SPDXRef-a"}}}
	client := newOSVTestClient(t,
		map[string][]string{"pkg:golang/example.com/mod@v1.0.0": {"GHSA-1", "GO-1"}},
		map[string]string{"GHSA-1": `{"id": "GO-1", "aliases": ["GHSA-1"]}`, "GO-1": `{"id": "GO-1", "aliases": ["GHSA-1"]}`},
	)

	found, err := Match(context.Background(), client, inventory)
	if err != nil {
		t.Fatalf("Match returned error: %v", err)
	}
	if got, want := matchStrings(found), []string{"SPDXRef-a v1.0.0 GO-1"}; !slices.Equal(got, want) {
		t.Errorf("matches = %q, want %q", got, want)
	}
}

func TestMatchPropagatesQueryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	inventory := sbom.Inventory{Modules: []sbom.Module{{Ecosystem: sbom.Golang, Name: "example.com/mod", Version: "v1.0.0", QueryVersion: "v1.0.0"}}}

	if _, err := Match(context.Background(), &Client{BaseURL: srv.URL}, inventory); err == nil {
		t.Fatal("expected an error, got nil")
	}
}
