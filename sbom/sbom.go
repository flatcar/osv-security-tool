// Package sbom reads the Go modules and Rust crates that a Flatcar SPDX
// JSON SBOM lists, in the form OSV.dev can be queried about.
package sbom

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
)

// Ecosystem is the purl type of a package.
type Ecosystem string

const (
	// Golang is a Go module compiled into a binary.
	Golang Ecosystem = "golang"
	// Cargo is a Rust crate compiled into a binary.
	Cargo Ecosystem = "cargo"
	// ebuild packages are checked by the Gentoo sources, not OSV.dev.
	ebuild Ecosystem = "ebuild"
)

// The Go standard library and toolchain appear in SBOMs as golang packages
// with these names instead of a module path.
const (
	GoStdlib    = "stdlib"
	GoToolchain = "toolchain"
)

// Module is a Go module or Rust crate from an SBOM.
type Module struct {
	Ecosystem Ecosystem
	// Name is the module or crate path, e.g. "github.com/golang-jwt/jwt/v4".
	Name string
	// Version is the installed version as the SBOM writes it, e.g. "go1.25.3".
	Version string
	// QueryVersion is Version as OSV.dev knows it, e.g. "1.25.3".
	QueryVersion string
	PURL         string
	SPDXID       string
}

// SkippedPackage is a golang or cargo package that OSV.dev can't be
// queried about, listed so the gap is visible.
type SkippedPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	SPDXID  string `json:"spdx_id"`
	Reason  string `json:"reason"`
}

// Inventory is what Load returns.
type Inventory struct {
	// Name is the SPDX document name. Flatcar's embeds the channel and
	// version, e.g. ".../amd64-usr/stable-4593.2.4-a1/rootfs".
	Name    string
	Modules []Module
	Skipped []SkippedPackage
}

// The parts of the SPDX JSON format that we need.
type spdxDocument struct {
	SPDXVersion string        `json:"spdxVersion"`
	Name        string        `json:"name"`
	Packages    []spdxPackage `json:"packages"`
}

type spdxPackage struct {
	SPDXID       string `json:"SPDXID"`
	Name         string `json:"name"`
	VersionInfo  string `json:"versionInfo"`
	ExternalRefs []struct {
		ReferenceType    string `json:"referenceType"`
		ReferenceLocator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// Load reads the SPDX JSON SBOM at path. It fails if the SBOM has no module
// OSV.dev can be queried about, since empty findings would look like a
// clean bill of health.
func Load(path string) (Inventory, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path is a CLI flag.
	if err != nil {
		return Inventory{}, fmt.Errorf("reading SBOM file %q: %w", path, err)
	}
	var spdx spdxDocument
	if err := json.Unmarshal(raw, &spdx); err != nil {
		return Inventory{}, fmt.Errorf("parsing SBOM file %q as SPDX JSON: %w", path, err)
	}
	if !strings.HasPrefix(spdx.SPDXVersion, "SPDX-") {
		return Inventory{}, fmt.Errorf("SBOM file %q is not an SPDX document (spdxVersion is %q)", path, spdx.SPDXVersion)
	}

	inventory := Inventory{Name: spdx.Name}
	for _, pkg := range spdx.Packages {
		inventory.add(pkg)
	}
	if len(inventory.Modules) == 0 {
		return Inventory{}, fmt.Errorf("SBOM file %q contains no golang or cargo module that OSV.dev can be queried about", path)
	}
	return inventory, nil
}

func (inv *Inventory) add(pkg spdxPackage) {
	purl := choosePurl(pkg)
	ecosystem := purlType(purl)
	if ecosystem != Golang && ecosystem != Cargo {
		return
	}
	module, ok := parseModulePurl(purl, ecosystem)
	switch {
	case !ok:
		inv.skip(pkg, purl, "purl does not name a module that OSV.dev can be queried about")
	case !isQueryableVersion(pkg.VersionInfo):
		inv.skip(pkg, purl, "version is not queryable")
	default:
		inv.Modules = append(inv.Modules, Module{
			Ecosystem:    ecosystem,
			Name:         module,
			Version:      pkg.VersionInfo,
			QueryVersion: queryVersion(ecosystem, module, pkg.VersionInfo),
			PURL:         purl,
			SPDXID:       pkg.SPDXID,
		})
	}
}

func (inv *Inventory) skip(pkg spdxPackage, purl, reason string) {
	inv.Skipped = append(inv.Skipped, SkippedPackage{
		Name: pkg.Name, Version: pkg.VersionInfo, PURL: purl, SPDXID: pkg.SPDXID, Reason: reason,
	})
}

// choosePurl picks the purl that decides which source checks a package: its
// first ebuild purl, else its first golang/cargo purl, else its first purl.
// A package with an ebuild purl belongs to the Gentoo sources.
func choosePurl(pkg spdxPackage) string {
	var purls []string
	for _, ref := range pkg.ExternalRefs {
		if ref.ReferenceType == "purl" {
			purls = append(purls, ref.ReferenceLocator)
		}
	}
	if len(purls) == 0 {
		return ""
	}
	return slices.MinFunc(purls, func(a, b string) int { return purlPreference(a) - purlPreference(b) })
}

func purlPreference(purl string) int {
	switch purlType(purl) {
	case ebuild:
		return 0
	case Golang, Cargo:
		return 1
	default:
		return 2
	}
}

// purlType returns the type of a purl: Golang for "pkg:golang/...".
func purlType(purl string) Ecosystem {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	typ, _, hasSlash := strings.Cut(rest, "/")
	if !ok || !hasSlash {
		return ""
	}
	return Ecosystem(typ)
}

// parseModulePurl reads the module or crate path from
// "pkg:<type>/<name>@<version>[?qualifiers][#subpath]".
//
// For golang, Syft puts the part of a module path below the repository in
// the subpath: "pkg:golang/github.com/golang-jwt/jwt@v4.5.1#v4" is module
// "github.com/golang-jwt/jwt/v4". Without it, OSV.dev would be asked about
// the parent module.
//
// Relative names such as "pkg:golang/../api@(devel)" are packages built
// from inside their own module, not real modules, and are rejected.
func parseModulePurl(purl string, ecosystem Ecosystem) (string, bool) {
	rest := strings.TrimPrefix(purl, "pkg:"+string(ecosystem)+"/")
	rest, subpath, _ := strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	name, _, _ := strings.Cut(rest, "@")
	name, err := url.PathUnescape(name)
	if err != nil || name == "" || strings.HasPrefix(name, ".") {
		return "", false
	}
	if ecosystem != Golang {
		return name, true
	}
	subpath, err = url.PathUnescape(strings.Trim(subpath, "/"))
	if err != nil {
		return "", false
	}
	if subpath != "" {
		name += "/" + subpath
	}
	return name, true
}

// isQueryableVersion rejects empty versions and Go placeholders like "(devel)".
func isQueryableVersion(version string) bool {
	version = strings.TrimSpace(version)
	return version != "" && !strings.HasPrefix(version, "(")
}

// queryVersion converts a Go stdlib/toolchain version to the form OSV.dev
// uses. Syft writes "go1.25.3", OSV.dev "1.25.3". Syft also keeps a
// GOEXPERIMENT suffix ("go1.26.10-X:nodwarf5"), which OSV.dev would read
// as a pre-release of 1.26.10, still vulnerable to what 1.26.10 fixed.
func queryVersion(ecosystem Ecosystem, module, version string) string {
	if ecosystem != Golang || (module != GoStdlib && module != GoToolchain) {
		return version
	}
	version = strings.TrimPrefix(version, "go")
	if i := strings.Index(version, "X:"); i > 0 && (version[i-1] == '-' || version[i-1] == ' ') {
		version = version[:i-1]
	}
	return version
}
