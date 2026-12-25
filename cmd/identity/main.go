// SPDX-License-Identifier: Apache-2.0

// Command identity is the cluster-wide Kubernetes identity service.
//
// It holds the ClusterRole that the node sensor used to carry, so a privileged
// DaemonSet no longer has credentials to read every Pod in the cluster. One
// deployment runs one cluster-wide watch, which is the production mode PLAN.md
// §10.1 and §18 describe.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/raihankhan/kubelium/internal/health"
	"github.com/raihankhan/kubelium/internal/identity"
	"github.com/raihankhan/kubelium/internal/kubernetes"
)

// Version is set at build time.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

var (
	listenAddr  string
	metricsAddr string
	logLevel    string
	logFormat   string
	maxPods     int
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "identity: %v\n", err)
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "identity",
		Short:        "Cluster-wide Kubernetes identity service",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE:         run,
	}

	cmd.Flags().StringVar(&listenAddr, "listen", ":8080", "identity API listen address")
	cmd.Flags().StringVar(&metricsAddr, "metrics-addr", ":9109",
		"Prometheus metrics and health listen address")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug|info|warn|error")
	cmd.Flags().StringVar(&logFormat, "log-format", "json", "json|console")
	cmd.Flags().IntVar(&maxPods, "max-pods", 10000, "maximum Pods held in cache")

	cmd.AddCommand(versionCmd())
	return cmd
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "identity %s (%s, %s)\n", Version, Commit, BuildDate)
		},
	}
}

func run(cmd *cobra.Command, _ []string) error {
	log := newLogger(logLevel, logFormat)

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// A cluster-wide client, which is the whole point of this service. The
	// sensor path refuses an unscoped watch; this one opts in explicitly.
	client, err := kubernetes.NewClient(kubernetes.ClientOptions{
		ClusterWide: true,
		Logger:      log,
	})
	if err != nil {
		return fmt.Errorf("kubernetes client: %w", err)
	}

	svc := identity.New(client, identity.Options{
		MaxPods: maxPods,
		Logger:  log,
	})

	if err := svc.Start(ctx); err != nil {
		return fmt.Errorf("start watches: %w", err)
	}
	defer func() { _ = svc.Close() }()

	// Metrics on a separate port from the API, matching the sensor, so a scrape
	// cannot reach the lookup surface and vice versa.
	metrics := health.NewMetrics()
	metricsSrv, err := health.NewServer(metricsAddr, metrics)
	if err != nil {
		return fmt.Errorf("metrics server: %w", err)
	}
	go func() { _ = metricsSrv.Serve(ctx) }()
	defer func() { _ = metricsSrv.Close() }()

	api := identity.NewAPI(svc, log)
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		// No WriteTimeout: /v1/identity/changes is a long-lived stream and a
		// write timeout would sever it mid-flight. ReadHeaderTimeout and
		// IdleTimeout still bound the unauthenticated surface.
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 8 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info().Str("addr", listenAddr).Msg("identity api listening")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("identity api: %w", err)
	case <-ctx.Done():
		log.Info().Msg("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func newLogger(level, format string) zerolog.Logger {
	lvl, err := zerolog.ParseLevel(level)
	if err != nil {
		lvl = zerolog.InfoLevel
	}

	if format == "console" {
		return zerolog.New(zerolog.ConsoleWriter{
			Out:        os.Stderr,
			TimeFormat: "15:04:05",
		}).Level(lvl).With().Timestamp().Logger()
	}

	// Logs to stderr so stdout stays free for any piped consumer.
	return zerolog.New(os.Stderr).Level(lvl).With().Timestamp().Logger()
}
