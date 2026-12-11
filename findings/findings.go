// Package findings holds what a vulnerability source found for one SBOM:
// the matched advisories in OSV schema, plus a match envelope per installed
// package and advisory. It is the same document gentoo-security-tool writes
// for GLSAs and Bugzilla.
//
// The format is provisional until the shared findings schema exists in
// flatcar/security-schemas.
package findings

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/flatcar/osv-security-tool/sbom"
)

// SchemaVersion is the version of the findings document format.
const SchemaVersion = "0.1.0"

// Status is the VEX status of a match.
type Status string

// The statuses a source can report.
const (
	Affected           Status = "affected"
	Fixed              Status = "fixed"
	NotAffected        Status = "not_affected"
	UnderInvestigation Status = "under_investigation"
)

// MatchType says how much a source knows about a match.
type MatchType string

const (
	// Evaluated matches compared the installed version with the advisory.
	Evaluated MatchType = "evaluated"
	// Candidate matches only name the package, not the affected versions.
	Candidate MatchType = "candidate"
)

// Package references the SBOM package a match is for.
type Package struct {
	// Name is the package's identity in its ecosystem, e.g. a Go module path.
	Name   string `json:"name"`
	PURL   string `json:"purl"`
	SPDXID string `json:"spdx_id"`
}

// Match says how one advisory applies to one installed package.
type Match struct {
	Release          string    `json:"release"`
	Package          Package   `json:"package"`
	InstalledVersion string    `json:"installed_version"`
	AdvisoryID       string    `json:"advisory_id"`
	MatchType        MatchType `json:"match_type"`
	Status           Status    `json:"status"`
	Note             string    `json:"note,omitempty"`
}

// Source describes the tool and data a document comes from.
type Source struct {
	Name string `json:"name"`
	Tool string `json:"tool"`
	// SkippedPackages are the packages the source could not check.
	SkippedPackages []sbom.SkippedPackage `json:"skipped_packages,omitempty"`
}

// Document is the findings document.
type Document struct {
	SchemaVersion string `json:"schema_version"`
	Source        Source `json:"source"`
	// Advisories are OSV records, kept as JSON so any OSV schema version
	// passes through unchanged.
	Advisories []json.RawMessage `json:"advisories"`
	Matches    []Match           `json:"matches"`
}

// Findings is what a source found, before it is tied to a release.
type Findings struct {
	Source Source
	// Advisories maps advisory IDs to their OSV records.
	Advisories map[string]json.RawMessage
	// Matches have no Release yet; Document sets it.
	Matches []Match
}

// Document builds the findings document for release. It holds only the
// advisories that matched, so every match's advisory must be known.
func (f Findings) Document(release string) (Document, error) {
	if release == "" {
		return Document{}, errors.New("findings: release must not be empty")
	}
	matches := make([]Match, len(f.Matches))
	var matchedIDs []string
	for i, match := range f.Matches {
		if _, ok := f.Advisories[match.AdvisoryID]; !ok {
			return Document{}, fmt.Errorf("findings: match for %s references unknown advisory %q", match.Package.Name, match.AdvisoryID)
		}
		match.Release = release
		matches[i] = match
		matchedIDs = append(matchedIDs, match.AdvisoryID)
	}
	slices.SortFunc(matches, compareMatches)
	slices.Sort(matchedIDs)

	advisories := []json.RawMessage{}
	for _, id := range slices.Compact(matchedIDs) {
		advisories = append(advisories, f.Advisories[id])
	}
	return Document{SchemaVersion: SchemaVersion, Source: f.Source, Advisories: advisories, Matches: matches}, nil
}

func compareMatches(a, b Match) int {
	return cmp.Or(
		cmp.Compare(a.Package.Name, b.Package.Name),
		cmp.Compare(a.InstalledVersion, b.InstalledVersion),
		cmp.Compare(a.Package.SPDXID, b.Package.SPDXID),
		cmp.Compare(a.AdvisoryID, b.AdvisoryID),
	)
}
