// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/raihankhan/kubelium/internal/config"
)

// Version is the sensor version. It is overridden at build time with -ldflags.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Global flags shared by every subcommand.
var (
	cfgPath string
	cfg     config.Config
)

// rootCmd is the entry point for every subcommand.
var rootCmd = &cobra.Command{
	Use:   "kubelium",
	Short: "KUBELIUM node sensor",
	Long: `KUBELIUM observes process-attributed network activity directly from
kernel eBPF programs and emits normalized JSON locally.

The sensor is observation-only: it never drops packets, modifies sockets, or
enforces policy.`,
	SilenceUsage: true,
	// Configuration is loaded once, before any subcommand runs, so an invalid
	// configuration fails before anything is attached.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		loaded, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		cfg = loaded
		return nil
	},
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgPath, "config", "",
		"path to configuration file (default: built-in defaults)")

	rootCmd.AddCommand(runCmd)
	rootCmd.AddCommand(flowsCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(capabilitiesCmd)
	rootCmd.AddCommand(debugCmd)
	rootCmd.AddCommand(versionCmd)
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}

// versionCmd prints build information.
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		if jsonOutput {
			fmt.Fprintf(out, "{\"version\":%q,\"commit\":%q,\"buildDate\":%q,\"go\":%q,\"platform\":%q}\n",
				Version, Commit, BuildDate, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
			return nil
		}

		fmt.Fprintf(out, "kubelium %s\n", Version)
		fmt.Fprintf(out, "  commit:    %s\n", Commit)
		fmt.Fprintf(out, "  built:     %s\n", BuildDate)
		fmt.Fprintf(out, "  go:        %s\n", runtime.Version())
		fmt.Fprintf(out, "  platform:  %s/%s\n", runtime.GOOS, runtime.GOARCH)
		return nil
	},
}

// jsonOutput is the shared --json flag for read-only commands.
var jsonOutput bool

// stdinIsTTY reports whether stdin is a terminal, used to decide whether to
// page or format for humans.
func stdinIsTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
