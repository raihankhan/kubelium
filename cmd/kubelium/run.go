// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/raihankhan/kubelium/internal/agent"
	"github.com/raihankhan/kubelium/internal/bpf"
	"github.com/raihankhan/kubelium/internal/health"
	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// metricsAddr is the Prometheus listen address. Empty disables the server.
var metricsAddr string

func init() {
	runCmd.Flags().StringVar(&metricsAddr, "metrics-addr", ":9108",
		"Prometheus metrics listen address (empty disables)")
}

// runCmd starts the sensor.
var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the node sensor",
	Long: `Run loads the kernel programs, attaches them, and emits normalized
JSON records until interrupted.

The sensor is read-only: it never drops packets, modifies sockets, redirects
traffic, or enforces policy.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		log := newLogger(cfg.Logging.Level, cfg.Logging.Format)

		if metricsAddr == "" {
			metricsAddr = ":9108"
		}

		// Bound the Go heap before any allocation happens. GOMEMLIMIT makes the
		// process's footprint an explicit ceiling rather than a function of GC
		// timing: without it, a growth regression surfaces as an OOM kill
		// instead of as collector pressure. An explicit GOMEMLIMIT in the
		// environment wins, so an operator can override without a config change.
		if cfg.Runtime.MemoryLimitMB > 0 && os.Getenv("GOMEMLIMIT") == "" {
			limit := cfg.Runtime.MemoryLimitMB << 20
			debug.SetMemoryLimit(int64(limit))
			log.Info().
				Int("memoryLimitMB", cfg.Runtime.MemoryLimitMB).
				Msg("go runtime memory limit set")
		}

		// Capability probing happens BEFORE anything is loaded, so a degraded
		// node is reported clearly instead of failing mid-attach.
		caps := bpf.Probe(cfg.Paths.BTF)

		if caps.Degraded() {
			for _, reason := range caps.DegradedReasons {
				log.Warn().Str("reason", reason).Msg("degraded capability")
			}
		}

		// A node with no BTF cannot run any kernel program. Failing here with
		// an explicit reason is correct: continuing would produce a sensor that
		// reports healthy while observing nothing.
		if !caps.BTFAvailable {
			return fmt.Errorf("cannot start: BTF unavailable (%s)", caps.BTFReason)
		}

		// Resolve the node name UNCONDITIONALLY, before the Kubernetes branch.
		//
		// It used to be resolved only inside `if cfg.Kubernetes.Enabled`, so
		// with attribution disabled every record carried an EMPTY nodeName and
		// a downstream consumer could not tell which node produced it. That is a
		// silent failure: the sensor looks healthy while its output is
		// unattributable.
		//
		// An unresolvable node name is now a hard failure rather than a warning.
		// A crashloop is loud and gets fixed; unattributable records are quiet
		// and get shipped.
		if cfg.Agent.NodeName == "" {
			cfg.Agent.NodeName = os.Getenv("NODE_NAME")
		}
		if cfg.Agent.NodeName == "" {
			return fmt.Errorf(
				"no node name: set agent.nodeName in the config or the NODE_NAME " +
					"environment variable. Records without a node name cannot be " +
					"attributed to a node, and a downstream consumer would " +
					"silently merge every node together")
		}

		// The Kubernetes client is built here, not inside the agent, so an API
		// configuration failure degrades attribution instead of preventing the
		// sensor from collecting from the kernel (PLAN.md §23).
		var k8sClient kubernetes.Client
		if cfg.Kubernetes.Enabled {
			client, cerr := kubernetes.NewClient(kubernetes.ClientOptions{
				Kubeconfig: cfg.Kubernetes.Kubeconfig,
				NodeName:   cfg.Agent.NodeName,
			})
			if cerr != nil {
				log.Warn().Err(cerr).Msg("kubernetes client unavailable; attribution degraded")
			} else {
				k8sClient = client

				// The server version is reported, never used as a gate: an
				// out-of-range version is a warning, and collection continues.
				vctx, vcancel := context.WithTimeout(context.Background(), 5*time.Second)
				if v, verr := client.ServerVersion(vctx); verr == nil {
					if kubernetes.VersionInRange(v) {
						log.Info().Str("serverVersion", v).Msg("kubernetes api detected")
					} else {
						log.Warn().Str("serverVersion", v).
							Str("supported", kubernetes.SupportedVersionRange).
							Msg("kubernetes version outside tested range; continuing")
					}
				}
				vcancel()
			}
		}

		a, err := agent.New(agent.Options{
			Config:       cfg,
			Logger:       log,
			Capabilities: caps,
			Kubernetes:   k8sClient,
			// Records go to stdout; logs go to stderr.
			Out: os.Stdout,
		})
		if err != nil {
			return fmt.Errorf("start sensor: %w", err)
		}
		defer func() { _ = a.Close() }()

		ctx, cancel := signal.NotifyContext(context.Background(),
			os.Interrupt, syscall.SIGTERM)
		defer cancel()

		// The read-only API lets `kubelium status|capabilities|debug` query a
		// running sensor without a second set of kernel programs.
		api, err := agent.NewAPIServer(a, cfg.Paths.Socket, log)
		if err != nil {
			return fmt.Errorf("start status API: %w", err)
		}
		defer func() { _ = api.Close() }()

		go func() {
			if err := api.Serve(ctx); err != nil {
				log.Error().Err(err).Msg("status API stopped")
			}
		}()

		log.Info().Str("socket", cfg.Paths.Socket).Msg("status API listening")

		// Prometheus metrics on a separate port so a scrape cannot reach the
		// status socket, and vice versa.
		if metricsAddr != "" {
			ms, merr := health.NewServer(metricsAddr, a.Metrics())
			if merr != nil {
				log.Warn().Err(merr).Msg("metrics server unavailable")
			} else {
				defer func() { _ = ms.Close() }()
				go func() {
					if serr := ms.Serve(ctx); serr != nil {
						log.Error().Err(serr).Msg("metrics server stopped")
					}
				}()
				log.Info().Str("addr", metricsAddr).Msg("metrics listening")
			}
		}
		log.Info().Msg("waiting for network activity")

		if err := a.Run(ctx); err != nil {
			return fmt.Errorf("sensor stopped: %w", err)
		}

		// Give the exporter a moment to flush before the process exits.
		time.Sleep(50 * time.Millisecond)
		log.Info().Msg("kubelium sensor stopped")

		return nil
	},
}
