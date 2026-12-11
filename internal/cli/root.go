// Package cli implements the osv-security-tool commands.
package cli

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/flatcar/osv-security-tool/internal/greeting"
)

// Version is set at build time via -ldflags.
var Version = "dev"

// NewRootCmd builds the osv-security-tool command.
func NewRootCmd() *cobra.Command {
	var name string
	var verbose bool

	cmd := &cobra.Command{
		Use:     "osv-security-tool",
		Short:   "Match Flatcar SBOM Go modules and Rust crates against OSV.dev",
		Version: Version,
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
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), greeting.For(name))
			return err
		},
	}

	cmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "also log informational messages (default: warnings and errors only)")
	cmd.Flags().StringVar(&name, "name", "World", "who to greet")
	return cmd
}
