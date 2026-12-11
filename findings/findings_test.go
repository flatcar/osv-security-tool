package findings

import (
	"encoding/json"
	"testing"
)

func match(name, version, spdxID, advisory string) Match {
	return Match{Package: Package{Name: name, SPDXID: spdxID}, InstalledVersion: version, AdvisoryID: advisory, MatchType: Evaluated, Status: Affected}
}

func TestDocumentHoldsOnlyMatchedAdvisoriesAndSortsMatches(t *testing.T) {
	found := Findings{
		Source: Source{Name: "osv", Tool: "osv-security-tool 1.0.0"},
		Advisories: map[string]json.RawMessage{
			"GO-2":   json.RawMessage(`{"id":"GO-2"}`),
			"GO-1":   json.RawMessage(`{"id":"GO-1"}`),
			"UNUSED": json.RawMessage(`{"id":"UNUSED"}`),
		},
		Matches: []Match{
			match("b", "v1", "SPDXRef-b", "GO-1"),
			match("a", "v2", "SPDXRef-a", "GO-2"),
			match("a", "v1", "SPDXRef-c", "GO-2"),
			match("a", "v1", "SPDXRef-c", "GO-1"),
		},
	}

	document, err := found.Document("4593.2.4")
	if err != nil {
		t.Fatalf("Document returned error: %v", err)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema_version":"0.1.0","source":{"name":"osv","tool":"osv-security-tool 1.0.0"},` +
		`"advisories":[{"id":"GO-1"},{"id":"GO-2"}],"matches":[` +
		`{"release":"4593.2.4","package":{"name":"a","purl":"","spdx_id":"SPDXRef-c"},"installed_version":"v1","advisory_id":"GO-1","match_type":"evaluated","status":"affected"},` +
		`{"release":"4593.2.4","package":{"name":"a","purl":"","spdx_id":"SPDXRef-c"},"installed_version":"v1","advisory_id":"GO-2","match_type":"evaluated","status":"affected"},` +
		`{"release":"4593.2.4","package":{"name":"a","purl":"","spdx_id":"SPDXRef-a"},"installed_version":"v2","advisory_id":"GO-2","match_type":"evaluated","status":"affected"},` +
		`{"release":"4593.2.4","package":{"name":"b","purl":"","spdx_id":"SPDXRef-b"},"installed_version":"v1","advisory_id":"GO-1","match_type":"evaluated","status":"affected"}]}`
	if string(encoded) != want {
		t.Errorf("document =\n%s\nwant\n%s", encoded, want)
	}
	if found.Matches[0].Release != "" {
		t.Error("Document modified the findings' matches")
	}
}

func TestDocumentWithoutMatchesHasEmptyLists(t *testing.T) {
	document, err := Findings{Source: Source{Name: "osv"}}.Document("4593.2.4")
	if err != nil {
		t.Fatalf("Document returned error: %v", err)
	}
	encoded, _ := json.Marshal(document)
	if want := `{"schema_version":"0.1.0","source":{"name":"osv","tool":""},"advisories":[],"matches":[]}`; string(encoded) != want {
		t.Errorf("document = %s, want %s", encoded, want)
	}
}

func TestDocumentRejectsEmptyReleaseAndUnknownAdvisories(t *testing.T) {
	if _, err := (Findings{}).Document(""); err == nil {
		t.Error("empty release: expected an error, got nil")
	}
	unknown := Findings{Matches: []Match{match("a", "v1", "SPDXRef-a", "GO-1")}}
	if _, err := unknown.Document("4593.2.4"); err == nil {
		t.Error("unknown advisory: expected an error, got nil")
	}
}

func TestSourceKeepsOtherSourcesKeys(t *testing.T) {
	glsaSource := `{"advisories_loaded":3,"glsa_commit":"abc","name":"glsa","skipped_advisories":[{"id":"202401-01"}],"tool":"gentoo-security-tool 0.1.0"}`
	var source Source
	if err := json.Unmarshal([]byte(glsaSource), &source); err != nil {
		t.Fatal(err)
	}
	if source.Name != "glsa" || source.Tool != "gentoo-security-tool 0.1.0" || len(source.Extra) != 3 {
		t.Fatalf("decoded %+v", source)
	}
	encoded, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != glsaSource {
		t.Errorf("round trip changed the source:\n got %s\nwant %s", encoded, glsaSource)
	}
}

func TestSourceWithoutExtraKeepsFieldOrder(t *testing.T) {
	encoded, err := json.Marshal(Source{Name: "osv", Tool: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"osv","tool":"t"}`; string(encoded) != want {
		t.Errorf("got %s, want %s", encoded, want)
	}
}
