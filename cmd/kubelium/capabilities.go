// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/raihankhan/kubelium/internal/bpf"
)

// capabilitiesCmd reports what the running kernel supports.
//
// This is the per-node record that makes a heterogeneous fleet auditable: an
// operator must be able to see exactly which hook and which fallback rung is in
// use on each node.
var capabilitiesCmd = &cobra.Command{
	Use:     "capabilities",
	Aliases: []string{"caps"},
	Short:   "Report kernel capabilities",
	Long: `Probe the running kernel and report which observation features are
available.

Support is decided by runtime probes, never by comparing a kernel version
string, because a production fleet spans several kernels and both
architectures.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		caps := bpf.Probe(cfg.Paths.BTF)
		out := cmd.OutOrStdout()

		if jsonOutput {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(caps)
		}

		mark := func(ok bool) string {
			if ok {
				return "available"
			}
			return "UNAVAILABLE"
		}

		fmt.Fprintf(out, "KUBELIUM CAPABILITIES\n\n")
		fmt.Fprintf(out, "Kernel:       %s\n", caps.KernelRelease)
		fmt.Fprintf(out, "Architecture: %s\n\n", caps.Architecture)

		fmt.Fprintf(out, "Foundation\n")
		fmt.Fprintf(out, "  BTF:              %s\n", mark(caps.BTFAvailable))
		if !caps.BTFAvailable {
			fmt.Fprintf(out, "    reason: %s\n", caps.BTFReason)
		}
		fmt.Fprintf(out, "  fentry/fexit/tp_btf: %s\n", mark(caps.Tracing))
		if !caps.Tracing {
			fmt.Fprintf(out, "    reason: %s\n", caps.TracingReason)
		}
		fmt.Fprintf(out, "  raw_tracepoint:   %s\n", mark(caps.RawTracepoint))
		fmt.Fprintf(out, "  ring buffer:      %s\n", mark(caps.RingBuffer))
		fmt.Fprintf(out, "  bounded loops:    %s\n\n", mark(caps.BoundedLoops))

		fmt.Fprintf(out, "Helpers (tracing programs)\n")
		fmt.Fprintf(out, "  bpf_get_socket_cookie:     %s\n", mark(caps.SocketCookieTracing))
		if !caps.SocketCookieTracing && caps.SocketCookieReason != "" {
			fmt.Fprintf(out, "    reason: %s\n", caps.SocketCookieReason)
		}
		fmt.Fprintf(out, "  bpf_get_current_cgroup_id: %s\n", mark(caps.CgroupIDTracing))
		fmt.Fprintf(out, "  bpf_ringbuf_reserve:       %s\n\n", mark(caps.RingbufReserveTracing))

		fmt.Fprintf(out, "Features\n")
		fmt.Fprintf(out, "  tcp.connect:       %s\n", mark(caps.TCPConnect))
		fmt.Fprintf(out, "  tcp.accept:        %s\n", mark(caps.TCPAccept))
		fmt.Fprintf(out, "  tcp.lifecycle:     %s\n", mark(caps.TCPState))
		fmt.Fprintf(out, "  process lifecycle: %s\n", mark(caps.ProcessLifecycle))
		fmt.Fprintf(out, "  udp:               %s\n", mark(caps.UDP))
		fmt.Fprintf(out, "  dns:               %s\n\n", mark(caps.DNS))

		fmt.Fprintf(out, "Kernel signature variants\n")
		fmt.Fprintf(out, "  inet_csk_accept takes proto_accept_arg: %v\n", caps.AcceptProtoArg)

		if caps.Degraded() {
			fmt.Fprintf(out, "\nDEGRADED (%d reason(s)):\n", len(caps.DegradedReasons))
			for _, r := range caps.DegradedReasons {
				fmt.Fprintf(out, "  - %s\n", r)
			}
		} else {
			fmt.Fprintf(out, "\nNo degraded capabilities.\n")
		}

		return nil
	},
}

func init() {
	capabilitiesCmd.Flags().BoolVar(&jsonOutput, "json", false, "output JSON")
}
