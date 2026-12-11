package sbom

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const sampleSBOM = `{
  "spdxVersion": "SPDX-2.3",
  "name": "/home/sdk/trunk/src/build/images/amd64-usr/stable-4593.2.4-a1/rootfs-with-sysext-pkgs",
  "packages": [
    {"SPDXID": "SPDXRef-fuse", "name": "fuse", "versionInfo": "3.17.0",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:ebuild/sys-fs/fuse@3.17.0"}]},
    {"SPDXID": "SPDXRef-ebuild-and-golang", "name": "docker", "versionInfo": "28.0.1",
     "externalRefs": [
       {"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/docker/docker@v28.0.1"},
       {"referenceType": "purl", "referenceLocator": "pkg:ebuild/app-containers/docker@28.0.1"}
     ]},
    {"SPDXID": "SPDXRef-mod", "name": "some-go-module", "versionInfo": "v1.2.3",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/some-go-module@v1.2.3"}]},
    {"SPDXID": "SPDXRef-crate", "name": "some-crate", "versionInfo": "2.0.0",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:cargo/some-crate@2.0.0"}]},
    {"SPDXID": "SPDXRef-devel", "name": "devel-internal-pkg", "versionInfo": "(devel)",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/../internal-pkg@(devel)"}]},
    {"SPDXID": "SPDXRef-encoded", "name": "encoded-relative-pkg", "versionInfo": "v1.0.0",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/%2E%2E/api@v1.0.0"}]},
    {"SPDXID": "SPDXRef-noversion", "name": "no-version-golang", "versionInfo": "",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/no-version"}]},
    {"SPDXID": "SPDXRef-versionless", "name": "versionless-purl", "versionInfo": "v1.4.0",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/versionless"}]},
    {"SPDXID": "SPDXRef-cpe", "name": "other-ref-type", "versionInfo": "1.0",
     "externalRefs": [{"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:example:example:1.0"}]},
    {"SPDXID": "SPDXRef-jwt", "name": "jwt", "versionInfo": "v4.5.1",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/golang-jwt/jwt@v4.5.1#v4"}]},
    {"SPDXID": "SPDXRef-s3", "name": "s3", "versionInfo": "v1.88.4",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/aws/aws-sdk-go-v2@v1.88.4?type=module#service/s3/"}]},
    {"SPDXID": "SPDXRef-stdlib", "name": "stdlib", "versionInfo": "go1.25.3",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/stdlib@1.25.3"}]},
    {"SPDXID": "SPDXRef-kernel", "name": "linux-kernel", "versionInfo": "6.12.1",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/linux-kernel@6.12.1"}]},
    {"name": "no-refs"}
  ]
}`

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing temp file: %v", err)
	}
	return path
}

func TestLoad(t *testing.T) {
	inventory, err := Load(writeTemp(t, sampleSBOM))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if want := "/home/sdk/trunk/src/build/images/amd64-usr/stable-4593.2.4-a1/rootfs-with-sysext-pkgs"; inventory.Name != want {
		t.Errorf("Name = %q, want %q", inventory.Name, want)
	}

	want := []Module{
		{Golang, "example.com/some-go-module", "v1.2.3", "v1.2.3", "pkg:golang/example.com/some-go-module@v1.2.3", "SPDXRef-mod"},
		{Cargo, "some-crate", "2.0.0", "2.0.0", "pkg:cargo/some-crate@2.0.0", "SPDXRef-crate"},
		// The version is read from versionInfo, not the purl.
		{Golang, "example.com/versionless", "v1.4.0", "v1.4.0", "pkg:golang/example.com/versionless", "SPDXRef-versionless"},
		// The golang subpath is part of the module path.
		{Golang, "github.com/golang-jwt/jwt/v4", "v4.5.1", "v4.5.1", "pkg:golang/github.com/golang-jwt/jwt@v4.5.1#v4", "SPDXRef-jwt"},
		{Golang, "github.com/aws/aws-sdk-go-v2/service/s3", "v1.88.4", "v1.88.4", "pkg:golang/github.com/aws/aws-sdk-go-v2@v1.88.4?type=module#service/s3/", "SPDXRef-s3"},
		// OSV.dev knows stdlib versions without the "go" prefix.
		{Golang, "stdlib", "go1.25.3", "1.25.3", "pkg:golang/stdlib@1.25.3", "SPDXRef-stdlib"},
	}
	if !slices.Equal(inventory.Modules, want) {
		t.Errorf("Modules =\n%+v\nwant\n%+v", inventory.Modules, want)
	}

	var skipped []string
	for _, pkg := range inventory.Skipped {
		skipped = append(skipped, pkg.SPDXID+": "+pkg.Reason)
	}
	wantSkipped := []string{
		"SPDXRef-devel: purl does not name a module that OSV.dev can be queried about",
		// The relative name is only visible once decoded.
		"SPDXRef-encoded: purl does not name a module that OSV.dev can be queried about",
		"SPDXRef-noversion: version is not queryable",
	}
	if !slices.Equal(skipped, wantSkipped) {
		t.Errorf("Skipped = %q, want %q", skipped, wantSkipped)
	}
}

func TestLoadRejectsUnusableSBOMs(t *testing.T) {
	tests := map[string]string{
		"invalid JSON": `{not json`,
		"empty object": `{}`,
		"null":         `null`,
		"not SPDX":     `{"bomFormat": "CycloneDX"}`,
		"no packages":  `{"spdxVersion": "SPDX-2.3", "packages": []}`,
		"only ebuilds": `{"spdxVersion": "SPDX-2.3", "packages": [{"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:ebuild/a/b@1"}]}]}`,
		"only skipped": `{"spdxVersion": "SPDX-2.3", "packages": [{"versionInfo": "(devel)", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/example.com/a@(devel)"}]}]}`,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeTemp(t, content)); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Error("expected error for missing file, got nil")
	}
}

func TestQueryVersion(t *testing.T) {
	cases := []struct {
		ecosystem      Ecosystem
		name, in, want string
	}{
		{Golang, "stdlib", "go1.25.3", "1.25.3"},
		// Syft appends the GOEXPERIMENT suffix of runtime.Version(), which
		// OSV.dev reads as a pre-release of 1.26.10 and so reports
		// vulnerabilities fixed in 1.26.10.
		{Golang, "stdlib", "go1.26.10-X:nodwarf5", "1.26.10"},
		{Golang, "toolchain", "go1.26.10 X:nodwarf5,jsonv2", "1.26.10"},
		{Golang, "example.com/mod", "v1.2.3-X:keep", "v1.2.3-X:keep"},
		{Cargo, "stdlib", "go1.0", "go1.0"},
	}
	for _, c := range cases {
		if got := queryVersion(c.ecosystem, c.name, c.in); got != c.want {
			t.Errorf("queryVersion(%q, %q, %q) = %q, want %q", c.ecosystem, c.name, c.in, got, c.want)
		}
	}
}
