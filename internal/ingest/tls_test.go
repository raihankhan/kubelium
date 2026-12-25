// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTLSDisabledIsNil documents that no TLS material means plaintext, and that
// the caller is the one who decides whether that is acceptable.
func TestTLSDisabledIsNil(t *testing.T) {
	cfg, err := ServerTLSOptions{}.Config()
	require.NoError(t, err)
	assert.Nil(t, cfg)
}

// TestTLSRequiresBothKeyAndCert guards the half-configured case, which would
// otherwise start a listener that silently serves plaintext.
func TestTLSRequiresBothKeyAndCert(t *testing.T) {
	_, err := ServerTLSOptions{CertFile: "/tmp/only-cert.pem"}.Config()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "together")
}

// TestRequireClientCertNeedsCA guards the setting that would make mTLS a lie.
//
// tls.RequireAndVerifyClientCert with no ClientCAs cannot verify anything, so a
// self-signed certificate would be accepted -- which is worse than not asking
// for one at all, because it looks like mutual auth.
func TestRequireClientCertNeedsCA(t *testing.T) {
	_, err := ServerTLSOptions{
		CertFile:          "/tmp/cert.pem",
		KeyFile:           "/tmp/key.pem",
		RequireClientCert: true,
	}.Config()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "clientCAFile")
}

// TestIngestPathRejectsAnonymousClient is the regression test for a deployment
// bug found on a live cluster.
//
// Requiring a client certificate at the TLS layer blocked graph-api and
// Prometheus from reading the topology, so the read path failed entirely while
// protecting nothing. Enforcement moved to the WRITE path, which is the actual
// sensitive boundary: a same-cluster service reading an aggregate is not the
// threat a fabricated flow record is.
func TestIngestPathRejectsAnonymousClient(t *testing.T) {
	store := NewStore(Options{})
	r := NewReceiver(store, zerolog.Nop(), 0, nil, true, nil)

	// No TLS at all: r.TLS is nil, which is exactly what an anonymous caller
	// looks like.
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec,
		httptest.NewRequest(http.MethodPost, "/v1/ingest", strings.NewReader("")))

	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"the write path must refuse a caller with no verified certificate")
}

// TestReadPathsDoNotRequireClientCert verifies the other half: readers are not
// blocked. graph-api has no client certificate and must still work.
func TestReadPathsDoNotRequireClientCert(t *testing.T) {
	store := NewStore(Options{})
	r := NewReceiver(store, zerolog.Nop(), 0, nil, true, nil)

	for _, path := range []string{"/v1/topology", "/v1/status", "/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusOK, rec.Code,
			"%s must remain readable without a client certificate", path)
	}
}
