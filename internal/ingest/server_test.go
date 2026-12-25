// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestReceiver(t *testing.T) *Receiver {
	t.Helper()
	return NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)
}

func post(t *testing.T, r *Receiver, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/ingest", strings.NewReader(body))
	req.Header.Set("X-Kubelium-Node", "node-1")
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)
	return rec
}

func TestIngestAcceptsBatch(t *testing.T) {
	r := newTestReceiver(t)

	body := string(flowRecord(nil)) + "\n" +
		string(flowRecord(func(m map[string]any) { m["eventId"] = "flow-abc-2" })) + "\n"

	rec := post(t, r, body)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp map[string]int
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, 2, resp["accepted"])
	assert.Equal(t, 0, resp["malformed"])

	assert.Equal(t, uint64(2), r.store.Stats().Ingested)
}

// TestIngestKeepsGoodLinesFromABadBatch is the partial-loss guard.
//
// Rejecting a whole batch because of one bad line would turn partial loss into
// total loss, which is worse: the good records are already paid for.
func TestIngestKeepsGoodLinesFromABadBatch(t *testing.T) {
	r := newTestReceiver(t)

	body := "{not json\n" + string(flowRecord(nil)) + "\n" + "also not json\n"

	rec := post(t, r, body)
	require.Equal(t, http.StatusAccepted, rec.Code,
		"a batch with bad lines must still be accepted, not rejected")

	var resp map[string]int
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, 1, resp["accepted"], "the good line must be kept")
	assert.Equal(t, 2, resp["malformed"], "the bad lines must be counted")
}

func TestIngestCountsNonFlowRecords(t *testing.T) {
	r := newTestReceiver(t)

	body := string(flowRecord(func(m map[string]any) { m["eventType"] = "tcp.state" })) + "\n"

	rec := post(t, r, body)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp map[string]int
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, 0, resp["accepted"])
	assert.Equal(t, 1, resp["nonFlow"],
		"a raw tcp.state record carries no topology and must be counted as skipped")
}

func TestIngestEmptyBodyIsAccepted(t *testing.T) {
	r := newTestReceiver(t)

	rec := post(t, r, "")
	assert.Equal(t, http.StatusAccepted, rec.Code,
		"an empty batch must not be an error; a quiet node sends one")
}

func TestTopologyLabelsEdges(t *testing.T) {
	r := newTestReceiver(t)

	post(t, r, string(flowRecord(nil))+"\n")

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/topology", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		Nodes []NodeRef `json:"nodes"`
		Edges []struct {
			Key   EdgeKey   `json:"key"`
			Stats EdgeStats `json:"stats"`
			Src   NodeRef   `json:"src"`
			Dst   NodeRef   `json:"dst"`
		} `json:"edges"`
		Unit string `json:"unit"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	require.Len(t, resp.Edges, 1)
	assert.Equal(t, "pod:pod-uid-1", resp.Edges[0].Key.SrcNode)
	assert.Equal(t, "web-0", resp.Edges[0].Src.Name, "edges must carry display labels")
	assert.Equal(t, "connections", resp.Unit,
		"the unit must say connections: the sensor emits no byte counts")
}

func TestStatusEndpoint(t *testing.T) {
	r := newTestReceiver(t)
	post(t, r, string(flowRecord(nil))+"\n")

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var st Stats
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	assert.Equal(t, uint64(1), st.Ingested)
	assert.Equal(t, 1, st.Edges)
}

func TestHealthEndpoints(t *testing.T) {
	r := newTestReceiver(t)

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusOK, rec.Code, "path %s", path)
	}
}

func TestIngestRejectsNonPost(t *testing.T) {
	r := newTestReceiver(t)

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ingest", nil))

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
}

// TestNodeRegistryPrefersResolvedOverUnknown verifies an unknown placeholder
// never overwrites a resolved entry.
func TestNodeRegistryPrefersResolvedOverUnknown(t *testing.T) {
	r := newTestReceiver(t)

	r.rememberNodes(
		NodeRef{Key: "pod:x", Kind: NodePod, Name: "web-0"},
		NodeRef{Key: "pod:y", Kind: NodePod, Name: "api-0"},
	)
	r.rememberNodes(
		NodeRef{Key: "pod:x", Kind: NodeUnknown, Name: "unattributed"},
		NodeRef{Key: "pod:y", Kind: NodePod, Name: "api-0"},
	)

	got, ok := r.node("pod:x")
	require.True(t, ok)
	assert.Equal(t, NodePod, got.Kind, "an unknown entry must not overwrite a resolved one")
	assert.Equal(t, "web-0", got.Name)
}

// TestNodeRegistryIsBounded verifies the registry cannot grow without limit.
//
// An unbounded registry would be a second leak alongside the edge table: every
// distinct IP would add an entry forever.
func TestNodeRegistryIsBounded(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)
	r.maxNodes = 10

	for i := 0; i < 50; i++ {
		r.rememberNodes(
			NodeRef{Key: "pod:" + itoa(i), Kind: NodePod, Name: "p" + itoa(i)},
			NodeRef{Key: "svc:" + itoa(i), Kind: NodeService, Name: "s" + itoa(i)},
		)
	}

	assert.LessOrEqual(t, len(r.knownNodes()), 10,
		"the node registry must be bounded, or every distinct IP leaks an entry")
}

func TestOversizedBodyIsRejected(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 1024, nil, false, nil)

	// A body far larger than the limit.
	var b bytes.Buffer
	for i := 0; i < 200; i++ {
		b.Write(flowRecord(nil))
		b.WriteByte('\n')
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/ingest", &b)
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)

	// The assertion must be SPECIFIC. An earlier version asserted only
	// NotEqual(StatusOK), which passed vacuously because the handler returns
	// 202 on success -- so it would have passed even while the body was being
	// silently truncated at the limit and accepted as if complete.
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code,
		"an oversized body must be reported, so the sender counts a delivery "+
			"failure rather than believing a truncated batch was accepted in full")
}
