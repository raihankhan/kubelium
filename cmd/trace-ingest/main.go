// SPDX-License-Identifier: Apache-2.0

// Command trace-ingest receives flow records from node sensors and aggregates
// them into a topology edge table.
//
// It is deliberately the smallest service in the pipeline: no database, no
// disk, no dependency on the Kubernetes API. It aggregates into a rolling
// in-memory window and answers "who talks to whom, how much, when".
//
// It runs as a SINGLE replica. Two would need a distributed edge table, which
// v1 does not have; a second replica would see half the traffic each and produce
// two partial topologies.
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
	"github.com/raihankhan/kubelium/internal/ingest"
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
	logLevel     string
	logFormat    string
	bucket       time.Duration
	window       time.Duration
	maxEdges     int
	maxBodyBytes int64
	identityURL  string

	tlsCertFile      string
	tlsKeyFile       string
	tlsClientCAFile  string
	tlsRequireClient bool

	// geoCityDB and geoASNDB are paths to MaxMind databases. Both empty is the
	// default and disables enrichment; see internal/ingest/geoip.go for why the
	// database is mounted rather than baked into the image.
	geoCityDB string
	geoASNDB  string
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "trace-ingest: %v\n", err)
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "trace-ingest",
		Short:        "Aggregate sensor flow records into a topology edge table",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE:         run,
	}

	cmd.Flags().StringVar(&listenAddr, "listen", ":8081", "ingest and topology listen address")
	cmd.Flags().StringVar(&metricsAddr, "metrics-addr", ":9111",
		"Prometheus metrics and health listen address")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug|info|warn|error")
	cmd.Flags().StringVar(&logFormat, "log-format", "json", "json|console")
	cmd.Flags().DurationVar(&bucket, "bucket", ingest.DefaultBucket,
		"aggregation bucket size")
	cmd.Flags().DurationVar(&window, "window", ingest.DefaultWindow,
		"how much history to retain")
	cmd.Flags().IntVar(&maxEdges, "max-edges", ingest.DefaultMaxEdgesTotal,
		"maximum edges retained across the window")
	cmd.Flags().Int64Var(&maxBodyBytes, "max-body-bytes", 16<<20,
		"maximum accepted request body")
	cmd.Flags().StringVar(&identityURL, "identity-url", "",
		"identity service base URL; empty resolves endpoints from sensor fields only")

	// TLS is opt-in at the flag level but the chart turns it on by default.
	// Sensor records carry pod UIDs, executable paths and DNS names, so shipping
	// them in plaintext hands an on-path attacker the map the product exists to
	// protect.
	cmd.Flags().StringVar(&tlsCertFile, "tls-cert-file", "",
		"server certificate; enabling TLS requires both this and --tls-key-file")
	cmd.Flags().StringVar(&tlsKeyFile, "tls-key-file", "", "server private key")
	cmd.Flags().StringVar(&tlsClientCAFile, "tls-client-ca-file", "",
		"CA that signs sensor client certificates; enables client-certificate verification")
	cmd.Flags().StringVar(&geoCityDB, "geo-city-db", "",
		"path to a MaxMind City database (GeoLite2-City.mmdb / GeoIP2-City.mmdb); empty disables city enrichment")
	cmd.Flags().StringVar(&geoASNDB, "geo-asn-db", "",
		"path to a MaxMind ASN database (GeoLite2-ASN.mmdb / GeoIP2-ASN.mmdb); empty disables ASN enrichment")
	cmd.Flags().BoolVar(&tlsRequireClient, "tls-require-client-cert", false,
		"refuse connections without a verified client certificate (requires --tls-client-ca-file)")

	cmd.AddCommand(versionCmd())
	return cmd
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "trace-ingest %s (%s, %s)\n", Version, Commit, BuildDate)
		},
	}
}

func run(cmd *cobra.Command, _ []string) error {
	log := newLogger(logLevel, logFormat)

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := ingest.NewStore(ingest.Options{
		Bucket:            bucket,
		Window:            window,
		MaxEdgesPerBucket: maxEdges,
		MaxEdgesTotal:     maxEdges,
	})

	// The identity mirror is a DEPENDENCY, not a precondition: an unreachable
	// identity service degrades attribution to visible unknown nodes rather than
	// stopping ingest. That is why it is started as a background loop instead of
	// being awaited before the listener opens.
	var resolver *ingest.Resolver
	if identityURL != "" {
		resolver = ingest.NewResolver(ingest.ResolverOptions{
			IdentityURL: identityURL,
			Logger:      log,
		})
		go resolver.Run(ctx)
	} else {
		log.Warn().Msg("no identity url configured; endpoints resolve from sensor fields only " +
			"and pods will show as unknown once the sensor loses its ClusterRole")
	}

	// GeoIP enrichment is OPTIONAL and off by default.
	//
	// A configured path that fails to open is fatal, deliberately: a typo would
	// otherwise look exactly like "MaxMind has no data for any of these
	// addresses", which is indistinguishable from a working deployment with an
	// empty database. No path means no enrichment, which is honest and not an
	// error.
	enricher, err := ingest.NewEnricher(ingest.EnricherOptions{
		CityDB: geoCityDB,
		ASNDB:  geoASNDB,
		Logger: log,
	})
	if err != nil {
		return fmt.Errorf("geoip: %w", err)
	}
	if enricher != nil {
		defer func() { _ = enricher.Close() }()
	} else {
		log.Info().Msg("no geoip database configured; external peers are not enriched")
	}

	receiver := ingest.NewReceiver(store, log, maxBodyBytes, resolver, tlsRequireClient, enricher)

	metrics := health.NewMetrics()
	metricsSrv, err := health.NewServer(metricsAddr, metrics)
	if err != nil {
		return fmt.Errorf("metrics server: %w", err)
	}
	go func() { _ = metricsSrv.Serve(ctx) }()
	defer func() { _ = metricsSrv.Close() }()

	// TLS is configured BEFORE the listener starts, so a bad certificate fails
	// the process rather than silently serving plaintext on a port an operator
	// believed was encrypted.
	tlsCfg, err := ingest.ServerTLSOptions{
		CertFile:          tlsCertFile,
		KeyFile:           tlsKeyFile,
		ClientCAFile:      tlsClientCAFile,
		RequireClientCert: tlsRequireClient,
	}.Config()
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}

	srv := &http.Server{
		Addr:    listenAddr,
		Handler: receiver.Handler(),
		// A sensor batch is POSTed in one request, so ReadTimeout bounds the
		// whole body read.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    8 << 10,
		TLSConfig:         tlsCfg,
	}

	if tlsCfg == nil {
		// Loud, because this is the one configuration where the deployment is
		// carrying pod UIDs, executable paths and DNS names in the clear.
		log.Warn().Msg("TLS not configured: sensor records will arrive in PLAINTEXT. " +
			"Set --tls-cert-file and --tls-key-file, or terminate TLS at the mesh.")
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info().
			Str("addr", listenAddr).
			Dur("bucket", bucket).
			Dur("window", window).
			Int("maxEdges", maxEdges).
			Bool("tls", tlsCfg != nil).
			Bool("ingestRequiresClientCert", tlsRequireClient).
			Msg("trace-ingest listening")

		// ListenAndServeTLS with empty paths uses the TLSConfig's own
		// certificate, which is what Config() loaded.
		var lerr error
		if tlsCfg != nil {
			lerr = srv.ListenAndServeTLS("", "")
		} else {
			lerr = srv.ListenAndServe()
		}
		if lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
			errCh <- lerr
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("trace-ingest: %w", err)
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

	return zerolog.New(os.Stderr).Level(lvl).With().Timestamp().Logger()
}
