// Package cli implements the osv-security-tool commands on top of the
// sbom, osv and findings packages.
package cli

import (
	"log/slog"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

// Version is set at build time via -ldflags.
var Version = "dev"

// NewRootCmd builds the osv-security-tool command and its subcommands.
func NewRootCmd() *cobra.Command {
	var verbose bool

	cmd := &cobra.Command{
		Use:   "osv-security-tool",
		Short: "Match Flatcar SBOM Go modules and Rust crates against OSV.dev",
		Long: `osv-security-tool matches the Go modules and Rust crates compiled into a
Flatcar release, as listed in its SPDX JSON SBOM, against OSV.dev, and writes
the vulnerabilities found as a findings document.`,
		Version: version(),
		Args:    cobra.NoArgs,
		// main.go prints the error itself.
		SilenceErrors: true,
		PersistentPreRun: func(*cobra.Command, []string) {
			if verbose {
				slog.SetLogLoggerLevel(slog.LevelInfo)
			} else {
				slog.SetLogLoggerLevel(slog.LevelWarn)
			}
		},
	}

	cmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "also log informational messages (default: warnings and errors only)")
	cmd.AddCommand(newMatchCmd())
	return cmd
}

// version is the -ldflags version, or else the module version "go install"
// records, so installed binaries name their release in findings too. Both
// are given without the tag's "v", as goreleaser does.
func version() string {
	if Version != "dev" {
		return strings.TrimPrefix(Version, "v")
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return Version
}
