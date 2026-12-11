package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/flatcar/osv-security-tool/findings"
	"github.com/flatcar/osv-security-tool/sbom"
)

// SourceName names OSV.dev in findings documents.
const SourceName = "osv"

// osvEcosystems maps SBOM ecosystems to OSV.dev's names for them.
var osvEcosystems = map[sbom.Ecosystem]string{
	sbom.Golang: "Go",
	sbom.Cargo:  "crates.io",
}

// Match asks OSV.dev about every module of the inventory and returns one
// match per module and OSV.dev record, with the full records as advisories.
//
// OSV.dev only returns vulnerabilities that affect the exact version asked
// about, so every match is evaluated and affected; a fixed vulnerability
// gives no match at all. OSV.dev often holds several records for one
// vulnerability (a GHSA, a GO record, ...); each is matched on its own and
// their aliases say which belong together.
//
// The returned source has no Tool; the caller names itself there.
func Match(ctx context.Context, client *Client, inventory sbom.Inventory) (findings.Findings, error) {
	queries := make([]Package, len(inventory.Modules))
	for i, module := range inventory.Modules {
		queries[i] = Package{Ecosystem: osvEcosystems[module.Ecosystem], Name: module.Name, Version: module.QueryVersion}
	}
	results, err := client.Query(ctx, queries)
	if err != nil {
		return findings.Findings{}, err
	}

	advisories := map[string]json.RawMessage{}
	var matches []findings.Match
	for i, module := range inventory.Modules {
		// queries[i] is the module as OSV.dev names it, the key of its results.
		records := slices.CompactFunc(slices.Clone(results[queries[i]]), sameID)
		for _, record := range records {
			if _, done := advisories[record.GetId()]; !done {
				advisory, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(record)
				if err != nil {
					return findings.Findings{}, fmt.Errorf("osv: encoding vulnerability %q: %w", record.GetId(), err)
				}
				advisories[record.GetId()] = advisory
			}
			matches = append(matches, findings.Match{
				Package:          findings.Package{Name: module.Name, PURL: module.PURL, SPDXID: module.SPDXID},
				InstalledVersion: module.Version,
				AdvisoryID:       record.GetId(),
				MatchType:        findings.Evaluated,
				Status:           findings.Affected,
			})
		}
	}
	return findings.Findings{
		Source:     findings.Source{Name: SourceName, SkippedPackages: inventory.Skipped},
		Advisories: advisories,
		Matches:    matches,
	}, nil
}

// sameID reports records with the same ID. querybatch can return one
// vulnerability under several of its IDs, which fetch the same record.
func sameID(a, b *osvschema.Vulnerability) bool {
	return a.GetId() == b.GetId()
}
