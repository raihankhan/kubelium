// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
)

// ServerTLSOptions configures the ingest listener's TLS.
//
// The sensor's records are not public data: they carry pod UIDs, executable
// paths, command names, cgroup paths and DNS question names. Shipping those in
// plaintext across a cluster network hands an attacker on the path a map of
// which workload runs what and talks to whom, which is the same information the
// product exists to protect.
//
// mTLS is therefore not decoration. A client certificate makes `nodeName` a
// VERIFIED fact rather than a claim in the payload, which is what per-node
// attribution and dedup rest on: a sensor that can name any node it likes can
// corrupt another node's edges.
type ServerTLSOptions struct {
	// CertFile and KeyFile are the server's own certificate. Both or neither.
	CertFile string
	KeyFile  string

	// ClientCAFile enables client-certificate verification against this CA.
	// Empty means TLS without client auth.
	ClientCAFile string

	// RequireClientCert refuses an INGEST request with no verified client
	// certificate.
	//
	// It is enforced per PATH, not per listener. Requiring a certificate at the
	// TLS layer would also demand one from every READER -- graph-api fetching
	// the topology, Prometheus scraping -- which broke the read path entirely
	// while adding nothing: the sensitive boundary is the sensor writing
	// records, not a same-cluster service reading an aggregate.
	//
	// It is only meaningful with ClientCAFile.
	RequireClientCert bool
}

// Enabled reports whether any TLS material is configured.
func (o ServerTLSOptions) Enabled() bool {
	return o.CertFile != "" || o.KeyFile != "" || o.ClientCAFile != ""
}

// Config builds a tls.Config, or nil when no TLS is configured.
//
// Nil is a legitimate result for a development or mesh-terminated deployment:
// some environments terminate TLS at the CNI or a sidecar, where a second
// listener would be redundant. The chart makes the choice explicit rather than
// defaulting to plaintext.
func (o ServerTLSOptions) Config() (*tls.Config, error) {
	if !o.Enabled() {
		return nil, nil
	}

	if o.CertFile == "" || o.KeyFile == "" {
		return nil, errors.New("tls: certFile and keyFile must be set together")
	}

	// Configuration errors are checked BEFORE loading files, so a
	// misconfiguration reports what is actually wrong. Validating after the
	// load meant a half-configured deployment surfaced "no such file" for the
	// certificate instead of the client-auth mistake that caused it.
	if o.RequireClientCert && o.ClientCAFile == "" {
		return nil, errors.New(
			"tls: requireClientCert needs clientCAFile: without a CA to verify " +
				"against, requiring a certificate would accept any self-signed one")
	}

	cert, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tls: load server key pair: %w", err)
	}

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	if o.ClientCAFile == "" {
		return cfg, nil
	}

	pem, err := os.ReadFile(o.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("tls: read client ca: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("tls: no certificates found in %s", o.ClientCAFile)
	}

	cfg.ClientCAs = pool
	// Verify IF GIVEN, never Require. A presented certificate is verified
	// against the CA; an absent one is allowed through the handshake and
	// rejected by requireClientCert on the ingest path alone.
	cfg.ClientAuth = tls.VerifyClientCertIfGiven

	return cfg, nil
}

// requireClientCert wraps a handler so it refuses requests without a verified
// client certificate.
//
// It reads the certificate the TLS layer already verified, so it cannot be
// bypassed by presenting an unverified one: with VerifyClientCertIfGiven, a
// certificate that fails verification never reaches PeerCertificates.
func requireClientCert(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "a verified client certificate is required to submit records",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
