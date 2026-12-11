# Instructions for AI coding agents

osv-security-tool matches the Go modules and Rust crates of a Flatcar SBOM
against OSV.dev. Read README.md and CONTRIBUTING.md first; this file only adds
what they don't say.

## Rules

- Library first. Behaviour lives in the public packages `sbom`, `osv` and
  `findings`, which other Go tools import. `internal/cli` only parses flags,
  calls the library and writes results. Keep exported APIs small and
  documented.
- HTTP goes through OSV's Go client (`osv.dev/bindings/go/osvdev`). Don't add
  a hand-written HTTP layer.
- The findings document is a contract shared with
  [gentoo-security-tool](https://github.com/flatcar/gentoo-security-tool).
  Change both together. Output must be deterministic: the same inputs give
  byte-identical output, so sort everything and never write the run time.
- Advisories are the OSV records as OSV.dev returns them. Alias and CVE
  grouping belongs to consumers.
- The version comes from the git tag via ldflags; never hardcode it. A
  breaking change from `v1` on also bumps the module path to `/vN` (see
  CONTRIBUTING.md, Major versions).

## Checks

Run `make check` (format, golangci-lint, vet, race tests) before every commit;
`make fix` applies formatting and lint fixes. Tools are pinned as `go tool`
dependencies in `go.mod`. Tests never touch the network: use `httptest`
servers and `noRetryWait()` in `osv`.

## Style

- Comments say why, not what. Docs are short paragraphs, no em-dashes.
- Commit messages and PR titles follow Conventional Commits; PRs are
  squash-merged and released by semantic-release.
