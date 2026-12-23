// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/raihankhan/kubelium/internal/agent"
	"github.com/raihankhan/kubelium/internal/bpf"
)

// statusCmd reports the running sensor's state.
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show sensor status",
	Long: `Query the running sensor for attached programs, map occupancy, event
loss counters and identity resolution statistics.

Requires a running sensor; it reads the sensor's unix socket.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
		defer cancel()

		st, err := agent.NewAPIClient(cfg.Paths.Socket).Status(ctx)
		if err != nil {
			if errors.Is(err, agent.ErrNoDaemon) {
				return fmt.Errorf("%w\n\nStart the sensor with: kubelium run", err)
			}
			return err
		}

		out := cmd.OutOrStdout()

		if jsonOutput {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}

		fmt.Fprintf(out, "KUBELIUM STATUS\n\n")
		fmt.Fprintf(out, "Node:     %s\n", orDash(st.NodeName))
		fmt.Fprintf(out, "Host:     %s\n", orDash(st.HostID))
		fmt.Fprintf(out, "Boot ID:  %s\n", orDash(st.BootID))
		fmt.Fprintf(out, "Uptime:   %s\n\n", st.Uptime)

		fmt.Fprintf(out, "Kernel:   %s (%s)\n\n", st.Capabilities.KernelRelease, st.Capabilities.Architecture)

		fmt.Fprintf(out, "PROGRAMS\n")
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "  NAME\tMODE\tTARGET\tSTATE\n")
		for _, a := range st.Attachments {
			state := "attached"
			if !a.Attached {
				state = "NOT ATTACHED: " + a.Error
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", a.Name, a.Mode, a.Target, state)
		}
		_ = tw.Flush()

		fmt.Fprintf(out, "\nMAPS\n")
		tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "  NAME\tTYPE\tKEY\tVALUE\tMAX\tENTRIES\n")
		for _, m := range st.Maps {
			entries := "-"
			if m.Entries > 0 || m.Type == "Hash" || m.Type == "LRUHash" {
				entries = fmt.Sprintf("%d", m.Entries)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%d\t%d\t%d\t%s\n",
				m.Name, m.Type, m.KeySize, m.ValueSize, m.MaxEntries, entries)
		}
		_ = tw.Flush()

		fmt.Fprintf(out, "\nEVENTS\n")
		fmt.Fprintf(out, "  records read:       %d\n", st.Reader.RecordsRead)
		fmt.Fprintf(out, "  records lost:       %d\n", st.Reader.RecordsLost)
		fmt.Fprintf(out, "  decode failures:    %d\n", st.Reader.DecodeFailures)
		fmt.Fprintf(out, "  unknown event types:%d\n", st.Reader.UnknownTypes)

		if len(st.Kernel) > 0 {
			fmt.Fprintf(out, "\nKERNEL COUNTERS\n")
			for _, slot := range bpf.AllCounterSlots {
				v, ok := st.Kernel[slot.Name()]
				if !ok {
					continue
				}
				fmt.Fprintf(out, "  %-26s %d\n", slot.Name()+":", v)
			}
		}

		fmt.Fprintf(out, "\nPROCESS CACHE\n")
		fmt.Fprintf(out, "  entries:            %d / %d\n", st.Process.Entries, st.Process.MaxEntries)
		fmt.Fprintf(out, "  lookups:            %d (hits %d, misses %d)\n",
			st.Process.Lookups, st.Process.Hits, st.Process.Misses)
		fmt.Fprintf(out, "  PID reuse detected: %d\n", st.Process.PIDReuse)
		fmt.Fprintf(out, "  evictions:          %d\n", st.Process.Evictions)
		fmt.Fprintf(out, "  partial resolutions:%d\n", st.Process.Partial)

		fmt.Fprintf(out, "\nFLOW TABLE\n")
		fmt.Fprintf(out, "  entries:            %d / %d\n", st.Flows.Entries, st.Flows.MaxEntries)
		fmt.Fprintf(out, "  established:        %d\n", st.Flows.Established)
		fmt.Fprintf(out, "  closed:             %d\n", st.Flows.Closed)
		fmt.Fprintf(out, "  failed attempts:    %d\n", st.Flows.Failed)
		fmt.Fprintf(out, "  correlation misses: %d\n", st.Flows.CorrelMisses)

		fmt.Fprintf(out, "\nEXPORT\n")
		fmt.Fprintf(out, "  written:            %d\n", st.Export.Written)
		fmt.Fprintf(out, "  write failures:     %d\n", st.Export.WriteFails)
		fmt.Fprintf(out, "  flush failures:     %d\n", st.Export.FlushFails)

		if st.Capabilities.Degraded() {
			fmt.Fprintf(out, "\nDEGRADED CAPABILITIES\n")
			for _, r := range st.Capabilities.DegradedReasons {
				fmt.Fprintf(out, "  - %s\n", r)
			}
		}

		return nil
	},
}

// flowsCmd shows aggregated flows from a running sensor.
var flowsCmd = &cobra.Command{
	Use:   "flows",
	Short: "Show aggregated network flows",
	Long: `Show aggregated connection flows from the running sensor.

A connect attempt is reported as "pending" until an ESTABLISHED transition is
correlated. An attempt that never establishes is reported as "failed", never as
a confirmed connection.

Use --json for machine-readable output, or --watch to stream flows as they
change.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
		defer cancel()

		client := agent.NewAPIClient(cfg.Paths.Socket)
		watch, _ := cmd.Flags().GetBool("watch")

		if watch {
			// Streaming has no natural deadline; run until interrupted.
			streamCtx, streamCancel := signal.NotifyContext(cmd.Context(),
				os.Interrupt, syscall.SIGTERM)
			defer streamCancel()

			out := cmd.OutOrStdout()
			enc := json.NewEncoder(out)

			return client.StreamFlows(streamCtx, func(rec agent.FlowRecord) error {
				if jsonOutput {
					return enc.Encode(rec)
				}
				fmt.Fprintf(out, "%-10s %-12s %-9s %-24s -> %-24s %s\n",
					rec.State, rec.Direction, rec.Protocol,
					orDash(rec.Source), orDash(rec.Destination), rec.Process.Comm)
				return nil
			})
		}

		flows, stats, err := client.Flows(ctx)
		if err != nil {
			if errors.Is(err, agent.ErrNoDaemon) {
				return fmt.Errorf("%w\n\nStart the sensor with: kubelium run", err)
			}
			return err
		}

		out := cmd.OutOrStdout()

		if jsonOutput {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"flows": flows,
				"count": len(flows),
				"stats": stats,
			})
		}

		fmt.Fprintf(out, "KUBELIUM FLOWS\n\n")
		if len(flows) == 0 {
			fmt.Fprintf(out, "No flows observed yet.\n")
		} else {
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintf(tw, "STATE\tDIR\tPROTO\tSOURCE\tDESTINATION\tPROCESS\tIDENTITY\n")
			for _, f := range flows {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					f.State, orDash(f.Direction), orDash(f.Protocol),
					orDash(f.Source), orDash(f.Destination),
					orDash(f.Process.Comm), f.IdentityStatus)
			}
			_ = tw.Flush()
		}

		fmt.Fprintf(out, "\nFLOW TABLE\n")
		fmt.Fprintf(out, "  entries:      %d / %d\n", stats.Entries, stats.MaxEntries)
		fmt.Fprintf(out, "  created:      %d\n", stats.Created)
		fmt.Fprintf(out, "  established:  %d\n", stats.Established)
		fmt.Fprintf(out, "  closed:       %d\n", stats.Closed)
		fmt.Fprintf(out, "  failed:       %d\n", stats.Failed)
		fmt.Fprintf(out, "  expired:      %d\n", stats.Expired)
		fmt.Fprintf(out, "  evicted:      %d\n", stats.Evicted)
		fmt.Fprintf(out, "  correl misses:%d\n", stats.CorrelMisses)
		fmt.Fprintf(out, "  unknown states: %d\n", stats.UnknownStates)

		return nil
	},
}

// debugCmd groups diagnostic subcommands.
var debugCmd = &cobra.Command{
	Use:   "debug",
	Short: "Diagnostic commands",
	Args:  cobra.NoArgs,
}

var debugEBPFCmd = &cobra.Command{
	Use:   "ebpf",
	Short: "Report kernel program and map state",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
		defer cancel()

		st, err := agent.NewAPIClient(cfg.Paths.Socket).Status(ctx)
		if err != nil {
			if errors.Is(err, agent.ErrNoDaemon) {
				return fmt.Errorf("%w\n\nStart the sensor with: kubelium run", err)
			}
			return err
		}

		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"attachments": st.Attachments,
			"maps":        st.Maps,
			"counters":    st.Kernel,
			"reader":      st.Reader,
		})
	},
}

var debugIdentityCmd = &cobra.Command{
	Use:   "identity",
	Short: "Report identity resolution statistics",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
		defer cancel()

		st, err := agent.NewAPIClient(cfg.Paths.Socket).Status(ctx)
		if err != nil {
			if errors.Is(err, agent.ErrNoDaemon) {
				return fmt.Errorf("%w\n\nStart the sensor with: kubelium run", err)
			}
			return err
		}

		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(st.Process)
	},
}

var debugMapsCmd = &cobra.Command{
	Use:   "maps",
	Short: "Report BPF map geometry and occupancy",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
		defer cancel()

		st, err := agent.NewAPIClient(cfg.Paths.Socket).Status(ctx)
		if err != nil {
			if errors.Is(err, agent.ErrNoDaemon) {
				return fmt.Errorf("%w\n\nStart the sensor with: kubelium run", err)
			}
			return err
		}

		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(st.Maps)
	},
}

func init() {
	statusCmd.Flags().BoolVar(&jsonOutput, "json", false, "output JSON")
	flowsCmd.Flags().BoolVar(&jsonOutput, "json", false, "output JSON")
	flowsCmd.Flags().Bool("watch", false, "stream events as they are observed")

	debugCmd.AddCommand(debugEBPFCmd)
	debugCmd.AddCommand(debugIdentityCmd)
	debugCmd.AddCommand(debugMapsCmd)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ensure os is referenced for builds where stdinIsTTY is unused.
var _ = os.Stdin
