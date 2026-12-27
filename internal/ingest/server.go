// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"

	"github.com/rs/zerolog"
)

// Receiver accepts NDJSON batches from sensors and folds them into the store.
//
// It is the counterpart of the sensor's push exporter: the sensor POSTs
// newline-delimited JSON, and this decodes and aggregates. Nothing is retained
// per record, so a batch is processed and discarded.
type Receiver struct {
	store *Store
	log   zerolog.Logger

	// resolver attributes endpoints from the identity mirror. Nil is a
	// legitimate configuration -- the sensor's own fields are then the only
	// source -- so the ingest path must work without it.
	resolver *Resolver

	// enricher adds offline GeoIP data to external peers. Nil is the DEFAULT,
	// not an error: enrichment is optional and the sensor is fully functional
	// without a database mounted. See internal/ingest/geoip.go for why the
	// database is never baked into an image.
	enricher *Enricher

	// requireClientCert gates POST /v1/ingest on a verified client
	// certificate. Read paths are unaffected by design.
	requireClientCert bool

	// maxBodyBytes bounds one request, so a malformed or hostile client cannot
	// force an unbounded allocation. The sensor's batches are ~256 KiB, so 16
	// MiB is generous headroom.
	maxBodyBytes int64

	// nodeMu guards the node registry.
	nodeMu   sync.RWMutex
	nodes    map[string]NodeRef
	maxNodes int

	nodeDrops uint64

	// selfAddrs records each node's own addresses, learned from the
	// X-Kubelium-Self-Addrs header on its batches.
	//
	// It is receiver-wide rather than per-request because the set is a property
	// of the node and persists across batches, so a batch that arrives without
	// the header still benefits from what earlier batches declared. The header
	// is per-batch because that is where the sensor can attach it without
	// changing the record format.
	selfAddrs *SelfAddrs
}

// NewReceiver builds a receiver.
//
// resolver may be nil.
func NewReceiver(
	store *Store,
	log zerolog.Logger,
	maxBodyBytes int64,
	resolver *Resolver,
	requireClientCert bool,
	enricher *Enricher,
) *Receiver {
	if maxBodyBytes <= 0 {
		maxBodyBytes = 16 << 20
	}
	if log.GetLevel() == zerolog.Disabled {
		log = zerolog.Nop()
	}

	return &Receiver{
		store:             store,
		log:               log,
		resolver:          resolver,
		enricher:          enricher,
		requireClientCert: requireClientCert,
		maxBodyBytes:      maxBodyBytes,
		nodes:             make(map[string]NodeRef, 1024),
		maxNodes:          100000,
		selfAddrs:         NewSelfAddrs(),
	}
}

// Handler returns the HTTP handler.
func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()

	// Client-certificate enforcement is per PATH.
	//
	// Requiring it at the TLS layer would also demand one from every reader --
	// graph-api fetching the topology, Prometheus scraping -- which broke the
	// read path entirely while protecting nothing: the sensitive boundary is
	// the sensor WRITING records, not a same-cluster service reading an
	// aggregate. Only the write path is guarded.
	ingest := http.HandlerFunc(r.handleIngest)
	if r.requireClientCert {
		ingest = requireClientCert(ingest).(http.HandlerFunc)
	}
	mux.Handle("POST /v1/ingest", ingest)

	mux.HandleFunc("GET /v1/topology", r.handleTopology)
	mux.HandleFunc("GET /v1/status", r.handleStatus)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	return mux
}

// handleIngest folds one NDJSON batch.
//
// It returns 202 even when individual lines were malformed: a batch is not
// all-or-nothing, and rejecting a whole batch because of one bad line would turn
// partial loss into total loss. Bad lines are counted instead.
func (r *Receiver) handleIngest(w http.ResponseWriter, req *http.Request) {
	body := http.MaxBytesReader(w, req.Body, r.maxBodyBytes)

	node := req.Header.Get("X-Kubelium-Node")
	if node == "" {
		node = "unknown"
	}

	// Learn this node's own addresses from the header. An absent header leaves
	// whatever earlier batches declared, so a sensor that stops sending it
	// degrades to the previous classification rather than losing self-recognition
	// on every batch.
	if hdr := req.Header.Get("X-Kubelium-Self-Addrs"); hdr != "" && node != "unknown" {
		r.selfAddrs.Set(node, ParseSelfAddrs(hdr))
	}
	// The node's client-port range, so client ports collapse against this node's
	// real configuration rather than a default it may not use. An absent header
	// leaves the default in place.
	if hdr := req.Header.Get("X-Kubelium-Ephemeral-From"); hdr != "" && node != "unknown" {
		if from, err := strconv.Atoi(hdr); err == nil && from > 0 {
			r.selfAddrs.SetEphemeralFrom(node, from)
		}
	}

	sc := bufio.NewScanner(body)
	// A single record can be a few KB; the default 64 KiB line limit is fine, but
	// give headroom for a record with a long cgroup path.
	sc.Buffer(make([]byte, 0, 256<<10), 8<<20)

	var accepted, malformed, nonFlow int

	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}

		obs, src, dst, ok, err := DecodeWithSelf(line, r.resolver, r.selfAddrs, node)
		if err != nil {
			malformed++
			continue
		}
		if !ok {
			// A record that carries no topology, such as a process lifecycle
			// event. Not an error.
			nonFlow++
			continue
		}

		r.store.Ingest(obs)
		// Enrich AFTER decode, because Decode is pure and has no database. The
		// enricher is nil-safe and returns the node unchanged when no database
		// is mounted, which is the default.
		r.rememberNodes(enrichExternal(src, r.enricher), enrichExternal(dst, r.enricher))
		accepted++
	}

	status := http.StatusAccepted
	if err := sc.Err(); err != nil {
		// Whatever was decoded is kept: rejecting the whole batch would turn
		// partial loss into total loss. But the sender must be TOLD, so it
		// counts a delivery failure instead of believing a truncated batch was
		// accepted in full.
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
		}

		r.log.Warn().Err(err).
			Str("node", node).
			Int("accepted", accepted).
			Msg("ingest batch ended early; records already decoded are kept")
	}

	r.log.Debug().
		Str("node", node).
		Int("accepted", accepted).
		Int("malformed", malformed).
		Int("nonFlow", nonFlow).
		Msg("ingest batch")

	writeJSON(w, status, map[string]any{
		"accepted":  accepted,
		"malformed": malformed,
		"nonFlow":   nonFlow,
	})
}

// rememberNodes records node display metadata.
//
// The registry is BOUNDED. An unbounded one would be a second leak alongside the
// edge table: every distinct IP seen would add an entry forever, which on a
// cluster with churn is unbounded growth disguised as a feature. When full, the
// whole registry is dropped rather than partially evicted -- a consumer
// re-derives display labels from the edges it is shown, and a stale label is
// worse than a missing one.
func (r *Receiver) rememberNodes(src, dst NodeRef) {
	r.nodeMu.Lock()
	defer r.nodeMu.Unlock()

	for _, n := range []NodeRef{src, dst} {
		if n.Key == "" {
			continue
		}
		prev, had := r.nodes[n.Key]

		// An unknown placeholder must not overwrite a resolved entry.
		if had && prev.Kind != NodeUnknown && n.Kind == NodeUnknown {
			continue
		}

		// ACCUMULATE processes rather than replacing.
		//
		// Each record carries one process, and a node sees many records. Keeping
		// only the newest would leave whichever process happened to report last,
		// silently dropping the sidecar, the init container, or the shell — and
		// which binary opened a socket is the whole point of surfacing this.
		if had {
			n.Processes = mergeProcesses(prev.Processes, n.Processes)
		}

		// An entry that already carries a workload must not be replaced by one
		// that does not.
		//
		// This is the second half of a rule the Kind check above already
		// states, and it was missing: a pod seen while the identity mirror was
		// still priming resolves with no owner chain, and a later record for
		// the same pod carries the chain but is otherwise identical. Without
		// this, the two flip back and forth and the workload view loses the pod
		// depending on which record arrived last.
		if had && prev.WorkloadName != "" && n.WorkloadName == "" {
			continue
		}

		// Labels and containers are the same story, and need the same guard.
		//
		// Both come from the identity mirror, so a record that arrived before
		// the mirror was primed resolves a pod with neither — and a later
		// record for the same pod carries both. Letting the empty one through
		// would make the node's labels appear and disappear with record order,
		// which is worse than never showing them: a filter on `app=coredns`
		// would match a pod one second and miss it the next.
		if had {
			if len(n.Labels) == 0 && len(prev.Labels) > 0 {
				n.Labels = prev.Labels
			}
			if len(n.Containers) == 0 && len(prev.Containers) > 0 {
				n.Containers = prev.Containers
			}
		}

		// The tombstone is NOT guarded, and deliberately so.
		//
		// Every other field here is protected from being overwritten by an
		// emptier record, because the emptier one is the older one: a record that
		// arrived before the mirror was primed. Deleted is the opposite case —
		// it comes from the mirror's own state, which is authoritative and moves
		// in both directions. A pod deleted and recreated under the same UID is a
		// real Kubernetes sequence, and the mirror reports it by upserting with
		// Deleted=false. Carrying the previous value forward would leave a node
		// stuck as deleted after it came back.
		//
		// The one thing that IS true: a node with no pod behind it never resolved
		// through the mirror at all, so it has no tombstone to report and must
		// not clear one that a resolved record established. That is the case where
		// `n` could not be resolved but `prev` was — a record for a pod whose
		// mirror entry has since been evicted entirely.
		if had && prev.Deleted && n.PodUID == "" {
			n.Deleted = prev.Deleted
		}

		r.nodes[n.Key] = n
	}

	if len(r.nodes) > r.maxNodes {
		r.log.Warn().Int("nodes", len(r.nodes)).
			Msg("node registry full; dropping it so labels are re-derived rather than stale")
		r.nodes = make(map[string]NodeRef, 1024)
		r.nodeDrops++
	}
}

// node returns a node by key.
func (r *Receiver) node(key string) (NodeRef, bool) {
	r.nodeMu.RLock()
	defer r.nodeMu.RUnlock()
	n, ok := r.nodes[key]
	return n, ok
}

// knownNodes returns every known node.
//
// Each node's tombstone is RE-READ from the mirror rather than served from the
// registry.
//
// The registry is written per record, and a deleted pod sends no more records —
// so its entry would keep Deleted=false forever and the graph would draw a
// terminated pod as live indefinitely. That is not hypothetical: two pods my own
// rollout replaced were still reporting deleted=false on a live cluster, with
// the field correctly plumbed all the way from the cache to the UI. The value
// was right, the plumbing was right, and nothing refreshed it.
//
// The mirror is authoritative for liveness and moves in both directions, so
// reading it here also clears a stale tombstone when a pod is recreated under the
// same UID — which a registry written once per record could never do.
//
// Only the tombstone is refreshed. Labels, containers and the workload chain
// stay as the registry recorded them: a pod that stopped reporting is exactly
// the one whose mirror entry may be about to be evicted, and a node must not
// lose its identity because it went quiet.
func (r *Receiver) knownNodes() []NodeRef {
	r.nodeMu.RLock()
	defer r.nodeMu.RUnlock()

	out := make([]NodeRef, 0, len(r.nodes))
	for _, n := range r.nodes {
		if r.resolver != nil && n.PodUID != "" {
			n.Deleted = r.resolver.podDeleted(n.PodUID)
		}
		out = append(out, n)
	}
	return out
}

// handleTopology returns the current edge table with node labels.
func (r *Receiver) handleTopology(w http.ResponseWriter, _ *http.Request) {
	edges := r.store.Snapshot()

	type labelledEdge struct {
		Key   EdgeKey   `json:"key"`
		Stats EdgeStats `json:"stats"`
		Src   NodeRef   `json:"src"`
		Dst   NodeRef   `json:"dst"`
	}

	out := make([]labelledEdge, 0, len(edges))
	for _, e := range edges {
		src, _ := r.node(e.Key.SrcNode)
		dst, _ := r.node(e.Key.DstNode)
		// Same reasoning as knownNodes: the registry is written per record and a
		// deleted pod sends no more, so an edge's endpoints must have their
		// tombstones re-read from the mirror.
		if r.resolver != nil {
			if src.PodUID != "" {
				src.Deleted = r.resolver.podDeleted(src.PodUID)
			}
			if dst.PodUID != "" {
				dst.Deleted = r.resolver.podDeleted(dst.PodUID)
			}
		}
		out = append(out, labelledEdge{Key: e.Key, Stats: e.Stats, Src: src, Dst: dst})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": r.knownNodes(),
		"edges": out,
		// Be explicit that these are CONNECTIONS, not bytes: the sensor's flow
		// records carry no byte count.
		"unit": "connections",
	})
}

// handleStatus reports store and mirror state.
//
// The identity mirror's state is included because "the graph is missing pods"
// has two very different causes -- identity is behind, or identity is not
// configured at all -- and a consumer cannot tell them apart from the topology
// alone. Reporting it here is what lets graph-api surface an accurate
// degradation rather than guessing.
func (r *Receiver) handleStatus(w http.ResponseWriter, _ *http.Request) {
	st := r.store.Stats()

	if r.resolver == nil {
		st.IdentityConfigured = false
		writeJSON(w, http.StatusOK, st)
		return
	}

	synced, cacheStats := r.resolver.Stats()
	st.IdentityConfigured = true
	st.IdentitySynced = synced
	st.IdentityPods = cacheStats.Pods
	st.IdentityServices = cacheStats.Services

	writeJSON(w, http.StatusOK, st)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

// mergeProcesses unions two process lists, deduplicating by identity.
//
// Deduplication is by (pid, comm, exePath, systemdUnit) rather than by pid
// alone: a PID is reused across a container restart, and a reused PID with a
// different executable is a different fact. Comparing the whole tuple keeps both
// while still collapsing the hundreds of records one long-lived process emits.
//
// The result is BOUNDED. A node could otherwise accumulate every process that
// ever ran in it, which for a long-lived pod is unbounded growth disguised as
// telemetry. The cap keeps the most recently seen entries.
func mergeProcesses(prev, next []ProcessRef) []ProcessRef {
	const maxProcessesPerNode = 16

	type key struct {
		pid  uint32
		comm string
		exe  string
		unit string
	}

	seen := make(map[key]struct{}, len(prev)+len(next))
	out := make([]ProcessRef, 0, len(prev)+len(next))

	// next first: it is the more recent observation, so when the cap bites the
	// newest processes survive.
	for _, list := range [][]ProcessRef{next, prev} {
		for _, p := range list {
			k := key{p.PID, p.Comm, p.ExePath, p.SystemdUnit}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, p)
		}
	}

	if len(out) > maxProcessesPerNode {
		out = out[:maxProcessesPerNode]
	}
	return out
}
