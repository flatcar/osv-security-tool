package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flatcar/osv-security-tool/findings"
)

const testSBOM = `{"spdxVersion": "SPDX-2.3", "name": "stable-4593.2.4", "packages": [
	{"SPDXID": "SPDXRef-mod", "name": "mod", "versionInfo": "v1.0.0",
	 "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/mod@v1.0.0"}]}
]}`

func execute(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := NewRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func fakeOSV(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_, _ = w.Write([]byte(`{"results": [{"vulns": [{"id": "GO-1"}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id": "GO-1", "aliases": ["CVE-2026-1"]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func writeSBOM(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(path, []byte(testSBOM), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMatchWritesFindings(t *testing.T) {
	output := filepath.Join(t.TempDir(), "findings.json")
	stdout, stderr, err := execute(t, "match", "--sbom", writeSBOM(t), "--osv-base-url", fakeOSV(t), "-o", output)
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing when writing to a file", stdout)
	}
	if !strings.Contains(stderr, "1 advisories matched in stable-4593.2.4") {
		t.Errorf("summary = %q", stderr)
	}

	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var document findings.Document
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("findings are not JSON: %v", err)
	}
	if len(document.Matches) != 1 || document.Matches[0].Release != "stable-4593.2.4" || document.Matches[0].AdvisoryID != "GO-1" {
		t.Errorf("matches = %+v, want GO-1 in the SBOM's release", document.Matches)
	}
	if !strings.HasPrefix(document.Source.Tool, "osv-security-tool ") {
		t.Errorf("source.tool = %q, want the tool and its version", document.Source.Tool)
	}
}

func TestMatchWritesToStdoutWithRelease(t *testing.T) {
	stdout, _, err := execute(t, "match", "--sbom", writeSBOM(t), "--osv-base-url", fakeOSV(t), "--release", "4593.2.4")
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	if !strings.Contains(stdout, `"release": "4593.2.4"`) {
		t.Errorf("stdout = %s, want the findings for release 4593.2.4", stdout)
	}
}

func TestMatchRejectsBadOptions(t *testing.T) {
	sbomPath := writeSBOM(t)
	for name, args := range map[string][]string{
		"no sbom":               {"match"},
		"zero timeout":          {"match", "--sbom", sbomPath, "--osv-timeout", "0s"},
		"empty url":             {"match", "--sbom", sbomPath, "--osv-base-url", ""},
		"zero cache ttl":        {"match", "--sbom", sbomPath, "--cache-ttl", "0s"},
		"refresh without cache": {"match", "--sbom", sbomPath, "--refresh"},
		"positional":            {"match", "--sbom", sbomPath, "extra"},
		"missing sbom":          {"match", "--sbom", filepath.Join(t.TempDir(), "missing.json")},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := execute(t, args...); err == nil {
				t.Error("expected an error, got nil")
			}
		})
	}
}

func TestMatchCachePreservesOutputAndRefreshes(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-1"}]}]}`))
		} else {
			_, _ = w.Write([]byte(`{"id":"GO-1","summary":"an advisory"}`))
		}
	}))
	defer srv.Close()
	args := []string{"match", "--sbom", writeSBOM(t), "--osv-base-url", srv.URL, "--cache-dir", t.TempDir(), "--cache-ttl", "1h"}
	first, _, err := execute(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := execute(t, args...)
	if err != nil || first != second || calls.Load() != 2 {
		t.Fatalf("cached match changed output or called upstream: err=%v, calls=%d", err, calls.Load())
	}
	fresh, _, err := execute(t, append(args, "--refresh")...)
	if err != nil || fresh != first || calls.Load() != 4 {
		t.Fatalf("refresh: err=%v, calls=%d", err, calls.Load())
	}
}

func TestMatchRuntimeErrorOmitsUsage(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	stdout, stderr, err := execute(t, "match", "--sbom", missing)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if strings.Contains(stdout+stderr, "Usage:") {
		t.Errorf("runtime error printed usage:\n%s%s", stdout, stderr)
	}
}

func TestMatchUsageErrorPrintsUsage(t *testing.T) {
	stdout, stderr, err := execute(t, "match")
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(stdout+stderr, "Usage:") {
		t.Errorf("usage error did not print usage:\n%s%s", stdout, stderr)
	}
}
