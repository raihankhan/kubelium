// SPDX-License-Identifier: Apache-2.0

// Package graph turns trace-ingest's edge table into a topology view.
//
// It aggregates ONCE at pod level and rolls up on read. Storing namespace,
// workload and pod levels separately would triple memory and create three
// sources of truth that could disagree; a GROUP BY over the pod-level edges is
// cheap in Go, so the rollup happens per query.
//
// The level a node belongs to is a property of the NODE, not of the edge, which
// is what lets one table serve every view: an external IP has no namespace and
// therefore never rolls up into one, no matter which level is requested.
package graph

import (
	"sort"
	"strings"
	"time"
)

// Level is the granularity a view requests.
type Level string

// Levels, coarsest first.
const (
	LevelNamespace Level = "namespace"
	LevelWorkload  Level = "workload"
	LevelPod       Level = "pod"
)

// Valid reports whether l is a known level.
func (l Level) Valid() bool {
	switch l {
	case LevelNamespace, LevelWorkload, LevelPod:
		return true
	}
	return false
}

// NodeKind classifies a node. It mirrors ingest.NodeKind so this package does
// not import the ingest implementation for a label.
type NodeKind string

// Node kinds.
const (
	KindPod      NodeKind = "pod"
	KindWorkload NodeKind = "workload"
	KindService  NodeKind = "service"
	KindHost     NodeKind = "host"
	KindExternal NodeKind = "external"
	KindUnknown  NodeKind = "unknown"

	// KindLANPeer is a private-network address that resolved to neither a pod
	// nor a Service, including RFC 6598 CGNAT.
	//
	// It is a distinct kind rather than UNKNOWN because the two answer different
	// questions. An unknown node is a gap in attribution — "we could not work out
	// what this is". A LAN peer is a positive statement: this is a machine on
	// your network, reachable, and worth noticing. Collapsing them would hide
	// that difference, and a rising unknown bucket is the signal that identity is
	// falling behind, which a LAN peer is not.
	KindLANPeer NodeKind = "lan_peer"

	// KindIMDS is a cloud instance metadata service endpoint.
	//
	// Its own kind rather than a LAN peer with a badge, because the finding is
	// categorically different. A LAN peer is a machine that happens to be
	// reachable; IMDS is the address that hands out cloud credentials to whoever
	// asks, and a pod that can reach it can often read the node's IAM role.
	// SSRF against it is one of the highest-yield escalations in cloud security.
	//
	// It rolls up as itself at every level, like an external address: it has no
	// namespace, and folding it into one would hide which workload can reach it.
	KindIMDS NodeKind = "imds"
)

// Node is one graph vertex.
type Node struct {
	Key  string   `json:"key"`
	Kind NodeKind `json:"kind"`

	// Label is what a UI draws. It is never a raw key: an unknown node reads
	// "unattributed", not "unknown:unattributed".
	Label string `json:"label"`

	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`
	PodUID      string `json:"podUID,omitempty"`
	ClusterNode string `json:"clusterNode,omitempty"`

	// WorkloadKind and WorkloadName name the CONTROLLER that owns this pod
	// ("Deployment/coredns"), not the pod itself.
	//
	// They are the only thing that makes the workload view different from the
	// pod view. Without them the rollup groups by pod name, so every pod stays
	// its own node and the two levels return identical graphs -- which is what
	// a live cluster showed: 45 nodes at both levels, each labelled with a
	// ReplicaSet hash suffix like "metrics-server-7b9c8d4f5-2xk9v". An operator
	// switching to workload level saw nothing change.
	//
	// Empty means the owner chain is not known, which is NOT the same as a pod
	// with no controller. The rollup keeps such a pod at pod level rather than
	// inventing a workload for it.
	WorkloadKind string `json:"workloadKind,omitempty"`
	WorkloadName string `json:"workloadName,omitempty"`

	// Processes are the executables seen opening sockets from this node.
	//
	// Empty when the sensor resolved none, which is a real state: a listening
	// socket with no accepted connection carries pid 0 and no comm.
	Processes []Process `json:"processes,omitempty"`

	// Geo is the offline MaxMind enrichment for an external peer.
	//
	// Nil means not enriched, which is the default and is NOT an error: the
	// database is optional and never baked into an image. The UI must render nil
	// as "not enriched" rather than as a location with empty fields.
	Geo *Geo `json:"geo,omitempty"`

	// Labels are the Kubernetes labels on this node's pod.
	//
	// At a ROLLED-UP level they are the INTERSECTION across the group's members,
	// not a union, and the distinction is a correctness question rather than a
	// taste one. A namespace holding `app=coredns` and `app=metrics-server` has
	// no single `app`, and a union would let a filter on `app=coredns` match the
	// whole namespace — which is the filter silently returning pods that do not
	// carry the label. An intersection only ever reports a label that is true of
	// every member, so a match at namespace level means every pod in it matches.
	//
	// Empty at a rolled-up level therefore means "no label is common to every
	// member", which is different from a pod with no labels at all — but the two
	// are indistinguishable to a consumer, and both render honestly as "no
	// labels".
	Labels map[string]string `json:"labels,omitempty"`

	// Containers are the container images running on this node's pod.
	//
	// At a rolled-up level this is a UNION across members, like Processes and
	// unlike Labels: a namespace running six images genuinely runs six images,
	// and the question "what is deployed here" is answered by all of them. A
	// union cannot produce a false positive the way a label union can — an
	// image in the list really is in the group — so the two fields aggregate
	// differently on purpose.
	Containers []Container `json:"containers,omitempty"`

	// Deleted marks a Pod that no longer exists but is retained so a late event
	// resolves. A live graph must not draw it as current.
	Deleted bool `json:"deleted,omitempty"`
}

// Container is one container in a pod.
type Container struct {
	// Name is the container name within the pod ("nginx", "istio-proxy").
	Name string `json:"name,omitempty"`
	// Image is the image reference ("docker.io/library/nginx:1.27").
	Image string `json:"image,omitempty"`
	// ImageID is the resolved image digest, which is what identifies an image
	// when a tag has been re-pushed.
	ImageID string `json:"imageID,omitempty"`
	// Running reports whether the container is currently running.
	//
	// Carried because a terminated init container still appears in a pod's
	// status, and drawing it the same as a running one would claim something is
	// executing that is not.
	Running bool `json:"running,omitempty"`
}

// Process is the executable behind a socket.
type Process struct {
	PID         uint32 `json:"pid,omitempty"`
	Comm        string `json:"comm,omitempty"`
	ExePath     string `json:"exePath,omitempty"`
	SystemdUnit string `json:"systemdUnit,omitempty"`
}

// Geo is what an offline MaxMind database says about an external peer.
//
// Latitude and longitude are deliberately absent. MaxMind's own documentation
// warns that coordinates must not be used to identify a particular address or
// household, and a security surface that renders a map pin invites exactly that
// use. Country and city carry the same investigative value without the
// precision.
type Geo struct {
	ASN         uint   `json:"asn,omitempty"`
	ASOrg       string `json:"asOrg,omitempty"`
	Country     string `json:"country,omitempty"`
	CountryName string `json:"countryName,omitempty"`
	City        string `json:"city,omitempty"`
	Region      string `json:"region,omitempty"`
}

// Edge is one aggregated relationship between two nodes.
type Edge struct {
	ID  string `json:"id"`
	Src string `json:"src"`
	Dst string `json:"dst"`

	Protocol  string `json:"protocol,omitempty"`
	PortClass string `json:"portClass,omitempty"`

	// Connections is a count of DISTINCT flows, never a sum of kernel
	// observations: those are roughly eleven per connection.
	Connections uint64 `json:"connections"`

	// NewFlows counts flows first seen in the current bucket. It is what drives
	// animation: an edge with no new flows is quiet and must not shimmer.
	NewFlows uint64 `json:"newFlows"`

	ClosedFlows uint64 `json:"closedFlows"`

	// Truncated marks an edge whose sensor records were evicted before their
	// lifecycle completed, so its lifecycle data is incomplete.
	Truncated uint64 `json:"truncated"`

	Errors uint64 `json:"errors"`

	// Inbound counts flows the local side ACCEPTED, Outbound counts flows it
	// initiated, and UnknownDirection counts flows whose direction the sensor
	// never observed.
	//
	// The three sum to Connections. That invariant is what lets a reader trust
	// the split: if they did not sum, the difference would be indistinguishable
	// from traffic the store lost.
	//
	// UnknownDirection is usually the LARGEST of the three on a live cluster --
	// measured at 354 of 550 flows -- because direction is set only by a connect
	// or accept event, so a socket already open when the sensor started, or one
	// whose correlation entry was evicted, never gets one. Reporting it is
	// deliberate: folding it into Outbound would fabricate confidence, and
	// inbound connections from the public internet are precisely the finding
	// this graph exists to surface.
	Inbound          uint64 `json:"inbound"`
	Outbound         uint64 `json:"outbound"`
	UnknownDirection uint64 `json:"unknownDirection"`

	LastSeen time.Time `json:"lastSeen"`

	// Processes are the executables seen opening flows on this edge, with the
	// container image each ran in where the sensor could attribute one.
	//
	// This is what distinguishes an attacker from the legitimate client. A
	// node-level process list cannot: a pod running a sidecar, an init container
	// and a shell shows all three on the NODE, so an edge to an external address
	// would say only that the pod talked to it. Naming the binary on the edge
	// that carries it is the difference between "this pod talks to 203.0.113.5"
	// and "curl in the debug sidecar talks to 203.0.113.5".
	Processes []EdgeProcess `json:"processes,omitempty"`
}

// EdgeProcess is one executable seen on an edge.
//
// A separate type from Process because it carries two fields a node-level
// process cannot: the image, and a flow count. The flow count is what makes the
// list actionable -- an executable that opened one flow and one that opened four
// thousand are both "present", and the difference is the whole question.
type EdgeProcess struct {
	PID      uint32    `json:"pid,omitempty"`
	Comm     string    `json:"comm,omitempty"`
	ExePath  string    `json:"exePath,omitempty"`
	Image    string    `json:"image,omitempty"`
	Records  uint64    `json:"records"`
	LastSeen time.Time `json:"lastSeen"`
}

// Topology is one rendered view.
type Topology struct {
	Level Level  `json:"level"`
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`

	// GeneratedAt is when this view was built, so a consumer can show staleness.
	GeneratedAt time.Time `json:"generatedAt"`

	// Degraded lists every reason this view is incomplete. It is never empty on
	// a healthy path and never omitted on an unhealthy one: a security engineer
	// must not conclude "no egress exists" from a graph that simply did not see
	// it.
	Degraded []Degradation `json:"degraded"`

	// Unit names what Connections counts. It is always "connections": the
	// sensor emits no byte counts.
	Unit string `json:"unit"`
}

// Degradation is one reason a view is incomplete.
type Degradation struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Degradation codes.
const (
	DegradedIdentityUnsynced = "identity_unsynced"
	DegradedNoSensors        = "no_sensors"
	DegradedTruncatedFlows   = "truncated_flows"
	DegradedEdgesDropped     = "edges_dropped"
	DegradedUnknownNodes     = "unknown_nodes"
	DegradedIngestStale      = "ingest_stale"
)

// InputEdge is an edge from trace-ingest, with its endpoint nodes.
type InputEdge struct {
	SrcNode Node
	DstNode Node

	Protocol  string
	PortClass string

	Connections uint64
	NewFlows    uint64
	ClosedFlows uint64
	Truncated   uint64
	Errors      uint64

	Inbound          uint64
	Outbound         uint64
	UnknownDirection uint64

	LastSeen time.Time

	// Processes are the executables trace-ingest saw on this edge.
	Processes []EdgeProcess
}

// Input is everything a view is built from.
type Input struct {
	Edges []InputEdge

	// IdentitySynced reports whether the identity service has completed its
	// initial sync. Before it has, a podUID that does not resolve means "not
	// yet seen", not "does not exist".
	IdentitySynced bool

	// Sensors is how many sensors have reported recently. Zero means the graph
	// is empty because nothing is reporting, not because the cluster is idle.
	Sensors int

	// DroppedEdges is how many edges trace-ingest could not retain.
	DroppedEdges uint64

	// LastIngest is when a batch last arrived.
	LastIngest time.Time

	Now func() time.Time
}

// rollupKey returns the grouping key for a node at a level.
//
// The kind prefix is retained so a namespace node and a service node cannot
// collide on the same name.
func rollupKey(n Node, level Level) string {
	switch n.Kind {
	case KindPod:
		switch level {
		case LevelPod:
			return n.Key
		case LevelWorkload:
			// Group by the CONTROLLER, not by the pod.
			//
			// This used to key on n.Name, the pod's own name, which made the
			// workload view identical to the pod view -- the grouping was a
			// no-op. The key also has to include the kind: a namespace can hold
			// a Deployment and a StatefulSet with the same name, and merging
			// them would attribute one controller's traffic to the other.
			if n.Namespace == "" || n.WorkloadName == "" {
				// The owner chain is unknown. Keep the pod at pod level rather
				// than inventing a workload, and rather than collapsing every
				// unresolved pod into one node named "".
				return n.Key
			}
			return "workload:" + n.Namespace + "/" + n.WorkloadKind + "/" + n.WorkloadName
		default:
			if n.Namespace == "" {
				return "unknown:" + n.PodUID
			}
			return "namespace:" + n.Namespace
		}
	default:
		// A node with no hierarchy (external, host, service, unknown) stays
		// itself at every level. This is what keeps external IPs their own node
		// class: they have no namespace to roll into.
		return n.Key
	}
}

// rollupLabel returns a human label for a grouped key.
func rollupLabel(n Node, level Level, key string) string {
	switch n.Kind {
	case KindPod:
		switch level {
		case LevelPod:
			if n.Name != "" {
				return n.Name
			}
			return n.PodUID
		case LevelWorkload:
			if n.Namespace == "" || n.WorkloadName == "" {
				return n.Name
			}
			// "Deployment/coredns" rather than "coredns": the kind is what tells
			// an operator whether two nodes with the same name are the same
			// thing, and the workload view is where that question comes up.
			if n.WorkloadKind != "" {
				return n.WorkloadKind + "/" + n.WorkloadName
			}
			return n.WorkloadName
		default:
			if n.Namespace == "" {
				return "unattributed"
			}
			return n.Namespace
		}
	default:
		if n.Label != "" {
			return n.Label
		}
		return strings.TrimPrefix(key, string(n.Kind)+":")
	}
}

// Build renders a topology view at a level.
func Build(in Input, level Level) Topology {
	if !level.Valid() {
		level = LevelNamespace
	}

	now := time.Now
	if in.Now != nil {
		now = in.Now
	}

	// Group edges by their rolled-up endpoint keys.
	type acc struct {
		edge Edge
	}
	grouped := make(map[string]*acc, len(in.Edges))

	for _, e := range in.Edges {
		srcKey := rollupKey(e.SrcNode, level)
		dstKey := rollupKey(e.DstNode, level)

		// A self-edge after rollup is real: two pods in one namespace do talk
		// to each other, and a namespace-level view must show intra-namespace
		// traffic rather than hiding it.
		id := srcKey + "|" + dstKey + "|" + e.Protocol + "|" + e.PortClass

		a, ok := grouped[id]
		if !ok {
			a = &acc{edge: Edge{
				ID:        id,
				Src:       srcKey,
				Dst:       dstKey,
				Protocol:  e.Protocol,
				PortClass: e.PortClass,
			}}
			grouped[id] = a
		}

		a.edge.Connections += e.Connections
		a.edge.NewFlows += e.NewFlows
		a.edge.ClosedFlows += e.ClosedFlows
		a.edge.Truncated += e.Truncated
		a.edge.Errors += e.Errors
		a.edge.Inbound += e.Inbound
		a.edge.Outbound += e.Outbound
		a.edge.UnknownDirection += e.UnknownDirection
		if e.LastSeen.After(a.edge.LastSeen) {
			a.edge.LastSeen = e.LastSeen
		}
		// Union across grouped edges, or a namespace-level view would show one
		// entry per pod rather than one per executable. Identity is Comm, not
		// pid, for the same reason the ingest store uses Comm: pids churn.
		mergeEdgeProcesses(&a.edge, e.Processes)
	}

	nodes := make(map[string]Node, len(grouped)*2)
	edges := make([]Edge, 0, len(grouped))
	var unknownNodes int

	for _, a := range grouped {
		edges = append(edges, a.edge)

	}

	// Node registry is built from the input, not from the grouped edges, so a
	// label survives even when its edge rolled up.
	//
	// A rolled-up node is created by its FIRST member and then merged with every
	// later one. The properties that differ per member — the processes, and
	// whether the member is deleted — are only true of the group once they have
	// been combined. Taking the first member's values presents one pod's binary
	// as the namespace's, which is how a live namespace came to be labelled
	// "coredns" while its comment claimed a union.
	for _, e := range in.Edges {
		for _, n := range []Node{e.SrcNode, e.DstNode} {
			key := rollupKey(n, level)
			rolled := key != n.Key

			if existing, exists := nodes[key]; exists {
				if rolled {
					merged := make([]Process, 0, len(existing.Processes)+len(n.Processes))
					merged = append(merged, existing.Processes...)
					merged = append(merged, n.Processes...)
					existing.Processes = groupProcesses(merged)

					// Containers union, like processes and unlike labels: a
					// namespace running six images genuinely runs six images, and
					// an image in the list really is in the group, so a union
					// cannot produce a false positive.
					mergedContainers := make([]Container, 0, len(existing.Containers)+len(n.Containers))
					mergedContainers = append(mergedContainers, existing.Containers...)
					mergedContainers = append(mergedContainers, n.Containers...)
					existing.Containers = groupContainers(mergedContainers)

					// Labels INTERSECT, and the asymmetry with containers is
					// deliberate: a union here would let a filter on
					// `app=coredns` match a namespace that also holds
					// `app=metrics-server`, so the filter would silently return
					// pods that do not carry the label. An intersection only ever
					// reports a label true of EVERY member.
					existing.Labels = intersectLabels(existing.Labels, n.Labels)

					// A group is deleted only when EVERY member is. One deleted
					// pod inside a live namespace must not mark the namespace
					// deleted, and a live graph must not dim it.
					existing.Deleted = existing.Deleted && n.Deleted
					nodes[key] = existing
				}
				continue
			}

			{
				// Name, PodUID and ClusterNode are deliberately NOT copied onto a
				// rolled-up node. At namespace level there is no single pod behind
				// the node, so a pod UID or pod name on it would be a claim about
				// one member presented as a property of the group. The namespace
				// survives because it is true of every member by construction.
				node := Node{
					Key:       key,
					Kind:      n.Kind,
					Label:     rollupLabel(n, level, key),
					Namespace: n.Namespace,
					Deleted:   n.Deleted,
					// Geo is copied UNCONDITIONALLY, unlike Name and PodUID below.
					//
					// A rolled-up node has no single pod behind it, so a pod UID
					// would be one member's property presented as the group's. Geo
					// is different: an external node is never rolled up (rollupKey
					// returns its own key at every level), so every member of this
					// key is the same address and the enrichment is a property of
					// the key itself.
					//
					// It was dropped here when the field was added, which is the
					// same omission the workload fields suffered: the field existed
					// on the input, survived ingest, and died in the aggregation.
					Geo: n.Geo,
					// Processes are carried unconditionally for the same reason as
					// Geo, but a GROUP's list is a union over its members rather
					// than a copy of one — see groupProcesses.
					Processes: processesFor(n, rolled),

					// Labels and containers are copied for an unrolled node and
					// seeded for a group, which the merge above then narrows.
					// Seeding through the same helpers keeps a one-member group
					// identical to a node built from two, which a plain copy would
					// not guarantee.
					Labels:     labelsFor(n, rolled),
					Containers: containersFor(n, rolled),
				}
				if key == n.Key {
					node.Name = n.Name
					node.PodUID = n.PodUID
					node.ClusterNode = n.ClusterNode
					// The owning controller belongs on the POD node too, not only
					// on the rolled-up one.
					//
					// A pod name carries a ReplicaSet hash
					// ("metrics-server-7ff696777f-2kg6w") which tells an operator
					// nothing without the mapping. Copying this only inside the
					// rollup branch made the field invisible at exactly the level
					// where the question "which Deployment is this?" arises.
					node.WorkloadKind = n.WorkloadKind
					node.WorkloadName = n.WorkloadName
				}
				// At a rolled-up level the kind of a pod group is no longer a
				// single pod, which the UI needs in order to draw it correctly.
				//
				// The kind is derived from the KEY, not from the requested level.
				// A pod whose workload could not be resolved keeps a pod: key at
				// workload level (rollupKey declines to invent a workload), so
				// relabelling it "workload" would make the node claim a grouping
				// it does not have.
				if n.Kind == KindPod && key != n.Key {
					node.Kind = KindWorkload
					if level == LevelNamespace {
						node.Kind = KindNamespace
					}
					// The workload identity survives rollup because it is a
					// property of the GROUP: every member has the same controller,
					// which is what makes them one group. Name and PodUID are
					// excluded above precisely because they differ per member.
					if level == LevelWorkload {
						node.WorkloadKind = n.WorkloadKind
						node.WorkloadName = n.WorkloadName
					}
				}
				if node.Kind == KindUnknown {
					unknownNodes++
				}
				nodes[key] = node
			}
		}
	}

	out := Topology{
		Level:       level,
		Nodes:       mapToSortedNodes(nodes),
		Edges:       sortEdges(edges),
		GeneratedAt: now(),
		Unit:        "connections",
		Degraded:    buildDegradations(in, edges, unknownNodes, now()),
	}

	return out
}

// NodeKindNamespace is a synthetic kind for rolled-up namespace nodes.
const KindNamespace NodeKind = "namespace"

// maxEdgeProcesses bounds a rolled-up edge's process list, matching the ingest
// store's bound so a rollup cannot grow past what the store itself allowed.
const maxEdgeProcesses = 32

// mergeEdgeProcesses folds one input edge's processes into a grouped edge.
//
// Flows ADD: grouped edges are distinct relationships folded together, so the
// same executable appearing on two of them opened flows on both. Taking a max
// would under-count whichever was smaller.
func mergeEdgeProcesses(dst *Edge, src []EdgeProcess) {
	for _, sp := range src {
		found := false
		for i := range dst.Processes {
			if dst.Processes[i].Comm != sp.Comm {
				continue
			}
			dst.Processes[i].Records += sp.Records
			if sp.PID != 0 {
				dst.Processes[i].PID = sp.PID
			}
			if sp.ExePath != "" {
				dst.Processes[i].ExePath = sp.ExePath
			}
			if sp.Image != "" {
				dst.Processes[i].Image = sp.Image
			}
			if sp.LastSeen.After(dst.Processes[i].LastSeen) {
				dst.Processes[i].LastSeen = sp.LastSeen
			}
			found = true
			break
		}
		if found {
			continue
		}
		if len(dst.Processes) >= maxEdgeProcesses {
			continue
		}
		dst.Processes = append(dst.Processes, sp)
	}
}

// maxGroupProcesses bounds a rolled-up node's process list.
//
// A namespace is a group of every pod in it, and every pod may run several
// binaries, so the union is not bounded by anything the caller controls. Without
// a cap the list grows with cluster size on every Build, and the UI tooltip —
// which draws one line per process — grows with it.
const maxGroupProcesses = 32

// processesFor returns the process list to seed a node with.
//
// An unrolled node's list is already a property of that one key, so it is
// copied. A rolled-up node's list is the start of a union and goes through the
// same dedup the merge uses, so a node created from one member and a node
// created from two produce the same list for the same members.
func processesFor(n Node, rolled bool) []Process {
	if !rolled {
		return n.Processes
	}
	return groupProcesses(n.Processes)
}

// groupProcesses deduplicates and bounds a rolled-up node's process list.
//
// A group's list answers "which executables in this group opened sockets", so
// the dedup key is the EXECUTABLE — comm, path and unit — and deliberately NOT
// the pid. Every replica of a Deployment runs the same binary at a different
// pid, so keying on pid made a namespace report the same executable once per
// replica: a live temporal namespace came back with sixteen identical
// `pg_isready` entries, and the UI's "+N" counted replicas rather than
// binaries.
//
// The pid is zeroed rather than kept from whichever member happened to be
// first. A pid belongs to one process in one pod's PID namespace; carrying one
// onto a namespace node presents a member's property as the group's, and
// invites an operator to go looking for a pid that the node does not identify.
// Zero means "not applicable at this level", which is what the pod-level view
// is for.
//
// A namespace's union is honest — "these are the binaries in this namespace
// that opened sockets" — which is why the UI shows a count rather than implying
// a single process. It is bounded here rather than at the caller because this
// is the only place that knows how many members a group has.
func groupProcesses(ps []Process) []Process {
	if len(ps) == 0 {
		return nil
	}

	type key struct {
		comm string
		exe  string
		unit string
	}

	seen := make(map[key]struct{}, len(ps))
	out := make([]Process, 0, len(ps))
	for _, p := range ps {
		k := key{p.Comm, p.ExePath, p.SystemdUnit}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		p.PID = 0
		out = append(out, p)
	}

	if len(out) > maxGroupProcesses {
		out = out[:maxGroupProcesses]
	}
	return out
}

// maxGroupContainers bounds a rolled-up node's container list, for the same
// reason as maxGroupProcesses: a namespace's union grows with cluster size and
// the UI draws one row per entry.
const maxGroupContainers = 32

// containersFor returns the container list to seed a node with.
func containersFor(n Node, rolled bool) []Container {
	if !rolled {
		return n.Containers
	}
	return groupContainers(n.Containers)
}

// groupContainers deduplicates and bounds a rolled-up node's container list.
//
// The dedup key is the IMAGE, not the container name. Two replicas of a
// Deployment run containers with the same name AND image, and a namespace can
// hold two different workloads whose containers share a name — "app" in one and
// "app" in another — with different images. Keying on name alone would merge
// those and report an image that is not what that name runs; keying on the image
// answers the question the list exists for, which is what is deployed.
//
// The name is kept from whichever member came first, because a union over
// members does not have one true name for an image and a consumer matching on
// name at group level would be reaching for something the level cannot answer.
func groupContainers(cs []Container) []Container {
	if len(cs) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(cs))
	out := make([]Container, 0, len(cs))
	for _, c := range cs {
		if _, dup := seen[c.Image]; dup {
			continue
		}
		seen[c.Image] = struct{}{}
		out = append(out, c)
	}

	if len(out) > maxGroupContainers {
		out = out[:maxGroupContainers]
	}
	return out
}

// labelsFor returns the label map to seed a node with.
//
// An unrolled node's map is copied rather than aliased, so a caller holding the
// input cannot mutate a node already in the view. A rolled-up node's map is the
// start of an intersection and is copied for the same reason.
func labelsFor(n Node, rolled bool) map[string]string {
	if len(n.Labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(n.Labels))
	for k, v := range n.Labels {
		out[k] = v
	}
	return out
}

// intersectLabels returns the labels present, with the same value, in BOTH maps.
//
// This is what a rolled-up node's labels must be. A union would let a filter on
// `app=coredns` match a namespace that also holds `app=metrics-server`, so the
// filter would silently return pods that do not carry the label — a false
// positive in the one place a reader is filtering for something specific.
//
// An intersection only ever reports a label true of EVERY member, so a match at
// namespace level means every pod in it matches. That is the property that makes
// filtering trustworthy, and it is why labels and containers aggregate
// differently.
//
// An EMPTY map counts as a real "no labels" and clears the group, rather than
// being skipped as missing data. Skipping it would be the lenient reading, and
// it produces exactly the false positive the intersection exists to prevent: one
// pod with no labels would leave the namespace claiming `app=coredns` for all of
// it. The ambiguity is real — an empty map is also what an unresolved pod
// carries — and the strict reading is the one that never claims more than the
// data supports. The cost is that a group containing an unresolved pod reports
// no labels, which is visible and honest, and one drill-down away from the truth
// at pod level where labels are actually informative.
//
// A key present in both maps with a DIFFERENT value is dropped rather than
// reconciled: two pods both labelled `app` with different values have no common
// `app`, and picking either would be a claim about the group that no member
// supports.
func intersectLabels(a, b map[string]string) map[string]string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}

	out := make(map[string]string, len(a))
	for k, v := range a {
		if bv, ok := b[k]; ok && bv == v {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// mapToSortedNodes flattens and orders nodes so a view is deterministic.
//
// Determinism matters: a consumer diffing two snapshots must not see a reshuffle
// that reflects only map iteration order.
func mapToSortedNodes(m map[string]Node) []Node {
	out := make([]Node, 0, len(m))
	for _, n := range m {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// sortEdges orders edges deterministically.
func sortEdges(edges []Edge) []Edge {
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	return edges
}

// buildDegradations reports every reason the view is incomplete.
func buildDegradations(in Input, edges []Edge, unknownNodes int, now time.Time) []Degradation {
	var out []Degradation

	if !in.IdentitySynced {
		out = append(out, Degradation{
			Code: DegradedIdentityUnsynced,
			Detail: "identity service has not completed its initial sync; pods " +
				"that resolve to nothing may simply not have been seen yet",
		})
	}

	if in.Sensors == 0 {
		out = append(out, Degradation{
			Code: DegradedNoSensors,
			Detail: "no sensor has reported; an empty graph means nothing is " +
				"observing, not that the cluster is idle",
		})
	}

	var truncated uint64
	for _, e := range edges {
		truncated += e.Truncated
	}
	if truncated > 0 {
		out = append(out, Degradation{
			Code: DegradedTruncatedFlows,
			Detail: "some flows were evicted from a sensor's table before their " +
				"lifecycle completed, so their state data is incomplete",
		})
	}

	if in.DroppedEdges > 0 {
		out = append(out, Degradation{
			Code:   DegradedEdgesDropped,
			Detail: "trace-ingest could not retain every edge; this view is partial",
		})
	}

	if unknownNodes > 0 {
		out = append(out, Degradation{
			Code: DegradedUnknownNodes,
			Detail: "some endpoints could not be attributed to a pod, host or " +
				"external address and are shown as unknown",
		})
	}

	if !in.LastIngest.IsZero() && now.Sub(in.LastIngest) > 30*time.Second {
		out = append(out, Degradation{
			Code:   DegradedIngestStale,
			Detail: "no batch has arrived recently; this view may be stale",
		})
	}

	// Never nil: an empty list means "complete", and null would be ambiguous.
	if out == nil {
		out = []Degradation{}
	}
	return out
}
