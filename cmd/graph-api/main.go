// SPDX-License-Identifier: Apache-2.0

// Command graph-api serves the topology over GraphQL.
//
// It polls trace-ingest and the identity service, aggregates once at pod level,
// and rolls up on read. It holds NO state of its own beyond the live subscriber
// fan-out, so it can be restarted at any time without losing topology history.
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

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/99designs/gqlgen/graphql/playground"
	coderws "github.com/coder/websocket"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/raihankhan/kubelium/internal/graph"
	"github.com/raihankhan/kubelium/internal/graph/graphql"
	"github.com/raihankhan/kubelium/internal/health"
)

// Version is set at build time.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

var (
	listenAddr   string
	metricsAddr  string
	ingestURL    string
	identityURL  string
	logLevel     string
	logFormat    string
	tickInterval time.Duration
	maxSubs      int
	playgroundOn bool
	ingestCAFile string
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "graph-api: %v\n", err)
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "graph-api",
		Short:        "Serve the network topology over GraphQL",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE:         run,
	}

	cmd.Flags().StringVar(&listenAddr, "listen", ":8082", "GraphQL listen address")
	cmd.Flags().StringVar(&metricsAddr, "metrics-addr", ":9112",
		"Prometheus metrics and health listen address")
	cmd.Flags().StringVar(&ingestURL, "ingest-url", "http://trace-ingest:8081",
		"trace-ingest base URL")
	cmd.Flags().StringVar(&identityURL, "identity-url", "http://identity:8080",
		"identity service base URL")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug|info|warn|error")
	cmd.Flags().StringVar(&logFormat, "log-format", "json", "json|console")
	cmd.Flags().DurationVar(&tickInterval, "tick", 5*time.Second,
		"how often to poll the pipeline and push to subscribers")
	cmd.Flags().IntVar(&maxSubs, "max-subscribers", 32,
		"maximum concurrent live subscribers")
	cmd.Flags().BoolVar(&playgroundOn, "playground", false,
		"serve the GraphQL playground at / (development only)")
	cmd.Flags().StringVar(&ingestCAFile, "ingest-ca-file", "",
		"CA that signs trace-ingest's server certificate; empty uses the system roots")

	cmd.AddCommand(versionCmd())
	return cmd
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "graph-api %s (%s, %s)\n", Version, Commit, BuildDate)
		},
	}
}

func run(cmd *cobra.Command, _ []string) error {
	log := newLogger(logLevel, logFormat)

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The CA is what lets graph-api verify trace-ingest's certificate. Without
	// it an https ingest URL fails verification and the graph looks dead rather
	// than misconfigured.
	src, err := graph.NewSource(ingestURL, identityURL, ingestCAFile)
	if err != nil {
		return fmt.Errorf("topology source: %w", err)
	}
	subs := graphql.NewSubscriberSet(maxSubs)

	resolver := &graphql.Resolver{
		Source:      newSourceAdapter(src),
		Subscribers: subs,
	}

	srv := handler.New(graphql.NewExecutableSchema(graphql.Config{
		Resolvers: resolver,
	}))

	srv.AddTransport(transport.Options{})
	srv.AddTransport(transport.GET{})
	srv.AddTransport(transport.POST{})
	srv.AddTransport(transport.Websocket{
		KeepAlivePingInterval: 10 * time.Second,
		Implementation: transport.CoderWebsocketImplementation{
			AcceptOptions: coderws.AcceptOptions{
				// The UI is served from a different origin than the API, so the
				// upgrade must allow it. This is a read-only surface carrying no
				// credentials, so cross-origin is acceptable here; a credentialed
				// API would need an explicit origin list instead.
				InsecureSkipVerify: true,
			},
		},
	})

	metrics := health.NewMetrics()
	metricsSrv, err := health.NewServer(metricsAddr, metrics)
	if err != nil {
		return fmt.Errorf("metrics server: %w", err)
	}
	go func() { _ = metricsSrv.Serve(ctx) }()
	defer func() { _ = metricsSrv.Close() }()

	// The ticker that pushes deltas. It fetches once and fans out, rather than
	// letting each subscriber fetch, so N subscribers cost one fetch.
	//
	// It fans out per (scope, level) that is ACTUALLY subscribed, not just to
	// "*"/namespace. A view is a function of both, so an event built for one
	// pair is a different graph for another. Publishing only the cluster-wide
	// namespace view meant every other subscriber received its snapshot and then
	// nothing, forever, with no error anywhere -- a UI that renders once and
	// silently stops updating.
	go func() {
		t := time.NewTicker(tickInterval)
		defer t.Stop()

		seq := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				targets := subs.Targets()
				if len(targets) == 0 {
					// Nothing is listening, so there is no reason to poll the
					// pipeline at all.
					continue
				}

				seq++

				fctx, cancel := context.WithTimeout(ctx, tickInterval)
				in, ferr := resolver.Source.Fetch(fctx)
				cancel()

				if ferr != nil {
					log.Warn().Err(ferr).Msg("topology fetch failed")
					continue
				}

				// The per-target view is rendered from the ONE fetch, so N
				// subscribers still cost one fetch rather than N.
				for _, target := range targets {
					view := graphql.FilterNamespace(
						graphql.BuildView(in, target.Level), target.Scope)

					subs.Publish(&graphql.TopologyEvent{
						Kind:     "DELTA",
						Sequence: seq,
						Topology: view,
					}, target.Scope, target.Level)
				}
			}
		}
	}()

	mux := http.NewServeMux()
	mux.Handle("/graphql", srv)
	mux.Handle("/query", srv)
	if playgroundOn {
		mux.Handle("/", playground.Handler("kubelium", "/query"))
	}

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		// No WriteTimeout: a WebSocket subscription is long-lived and a write
		// timeout would sever it mid-stream.
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 8 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info().
			Str("addr", listenAddr).
			Str("ingest", ingestURL).
			Str("identity", identityURL).
			Dur("tick", tickInterval).
			Msg("graph-api listening")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("graph-api: %w", err)
	case <-ctx.Done():
		log.Info().Msg("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdownCtx)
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

	return zerolog.New(os.Stderr).Level(lvl).With().Timestamp().Logger()
}
