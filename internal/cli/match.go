package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/flatcar/osv-security-tool/findings"
	"github.com/flatcar/osv-security-tool/osv"
	"github.com/flatcar/osv-security-tool/sbom"
)

// defaultOSVTimeout makes a network problem fail the run instead of
// hanging it.
const defaultOSVTimeout = 5 * time.Minute

type matchOptions struct {
	sbomPath   string
	release    string
	output     string
	osvBaseURL string
	osvTimeout time.Duration
	cacheDir   string
	cacheTTL   time.Duration
	refresh    bool
}

func newMatchCmd() *cobra.Command {
	var opts matchOptions
	cmd := &cobra.Command{
		Use:   "match",
		Short: "Match an SBOM's Go modules and Rust crates against OSV.dev",
		Long: `match queries OSV.dev for every golang and cargo package in an SPDX JSON
SBOM and writes the findings document to --output, and a summary to stderr.
Packages OSV.dev can't be queried about, such as Go modules built as
"(devel)", are listed under source.skipped_packages.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMatch(cmd, opts)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.sbomPath, "sbom", "", "release SPDX JSON SBOM (required)")
	flags.StringVar(&opts.release, "release", "", "release name in the findings (default: the SBOM name)")
	flags.StringVarP(&opts.output, "output", "o", "-", `findings file, "-" for stdout`)
	flags.StringVar(&opts.osvBaseURL, "osv-base-url", osv.DefaultBaseURL, "OSV.dev API base URL (override for testing or a private mirror)")
	flags.DurationVar(&opts.osvTimeout, "osv-timeout", defaultOSVTimeout, "maximum time to allow OSV.dev queries to run")
	flags.StringVar(&opts.cacheDir, "cache-dir", "", "persistent OSV cache directory (default: disabled, always query upstream)")
	flags.DurationVar(&opts.cacheTTL, "cache-ttl", 24*time.Hour, "maximum age of cached OSV responses")
	flags.BoolVar(&opts.refresh, "refresh", false, "bypass cache reads and replace entries with fresh OSV responses (requires --cache-dir)")
	_ = cmd.MarkFlagRequired("sbom")
	return cmd
}

func runMatch(cmd *cobra.Command, opts matchOptions) error {
	if opts.osvTimeout <= 0 {
		return errors.New("--osv-timeout must be positive")
	}
	if opts.osvBaseURL == "" {
		return errors.New("--osv-base-url must not be empty")
	}
	if opts.cacheTTL <= 0 {
		return errors.New("--cache-ttl must be positive")
	}
	if opts.refresh && opts.cacheDir == "" {
		return errors.New("--refresh requires --cache-dir")
	}
	// From here on errors come from the SBOM, OSV.dev or the output, not
	// from how the command was invoked, so the usage text would only bury them.
	cmd.SilenceUsage = true

	inventory, err := sbom.Load(opts.sbomPath)
	if err != nil {
		return err
	}
	release := opts.release
	if release == "" {
		release = inventory.Name
	}
	if release == "" {
		return errors.New("the SBOM has no name; pass --release")
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), opts.osvTimeout)
	defer cancel()
	client := &osv.Client{BaseURL: opts.osvBaseURL}
	if opts.cacheDir != "" {
		client.Cache = &osv.Cache{Dir: opts.cacheDir, MaxAge: opts.cacheTTL, Refresh: opts.refresh}
	}
	found, err := osv.Match(ctx, client, inventory)
	if err != nil {
		return fmt.Errorf("matching against OSV.dev: %w", err)
	}
	found.Source.Tool = "osv-security-tool " + version()

	document, err := found.Document(release)
	if err != nil {
		return err
	}
	if err := writeDocument(cmd, document, opts.output); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.ErrOrStderr(), "%s: %d advisories matched in %s (%d matches, %d modules checked, %d skipped)\n",
		document.Source.Name, len(document.Advisories), release, len(document.Matches), len(inventory.Modules), len(inventory.Skipped))
	return err
}

func writeDocument(cmd *cobra.Command, document findings.Document, output string) error {
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding findings: %w", err)
	}
	encoded = append(encoded, '\n')
	if output == "-" {
		_, err = cmd.OutOrStdout().Write(encoded)
		return err
	}
	if err := os.WriteFile(output, encoded, 0o644); err != nil { //nolint:gosec // findings are public data.
		return fmt.Errorf("writing findings: %w", err)
	}
	return nil
}
