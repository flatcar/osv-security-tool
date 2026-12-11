# OSV Security Tool

Match Flatcar SBOM Go modules and Rust crates against OSV.dev

## 📦 Installation

Download a binary, `.deb`, `.rpm` or Arch package from the
[releases page](https://github.com/flatcar/osv-security-tool/releases), or:

```bash
go install github.com/flatcar/osv-security-tool/cmd/osv-security-tool@latest
```

## 🛠️ Development

Requires Go 1.26.4 or later. Lint, test and release
tools are pinned in `go.mod` as tool dependencies, so nothing else needs
installing. When raising the `go` directive, bump them with it, since
golangci-lint cannot type-check a newer standard library than it was built
for:

```bash
go get -tool github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest \
  github.com/goreleaser/goreleaser/v2@latest gotest.tools/gotestsum@latest
```

```bash
make help     # See commands
make check    # format-check, lint, vet, test (same as CI)
make fix      # Auto-fix formatting and lint issues
make build    # Build bin/osv-security-tool
```

## 🚀 Releases

Merging to `main` runs semantic-release: the Conventional Commit messages
since the last tag decide the version, it updates `CHANGELOG.md`, tags and
creates the GitHub Release, and goreleaser attaches binaries and packages.
PR titles are linted, so squash-merge PRs.

## 📄 License

Apache-2.0 License - see [LICENSE](LICENSE)
