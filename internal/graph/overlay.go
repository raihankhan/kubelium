// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"sort"
	"strconv"
)

// Overlay is a named finding computed from the edge table.
//
// Every overlay here is a PURE FUNCTION of a Topology's nodes and edges: no
// extra state, no history, no second data source. That is a deliberate scope
// choice — it means an overlay can never disagree with the graph it is drawn
// over, and it means the cost of computing one is a single pass over edges.
//
// The limitation is equally deliberate and is stated per overlay rather than
// hidden: a graph-computed overlay can only find what the topology shows.
type Overlay string

// The overlays.
const (
	// OverlayIMDS flags traffic to a cloud instance metadata service.
	//
	// The highest-signal overlay of the set, because it is nearly unambiguous: a
	// pod reaching 169.254.169.254 can often read the node's IAM role, and SSRF
	// against it is one of the highest-yield escalations in cloud security.
	// There are legitimate uses — a cloud provider's own agent reads it — so it
	// is a finding to triage, not proof of compromise.
	OverlayIMDS Overlay = "imds_access"

	// OverlayFleetSweep flags one external source reaching many internal
	// destinations.
	//
	// A scanner, a compromised partner host, or a misconfigured monitoring
	// system all look the same from here: breadth. The signal is the FAN-OUT, so
	// a single source talking to many hosts is the shape, and a source talking
	// to one host many times is not.
	//
	// It needs Inbound to be meaningful: a sweep is connections arriving FROM
	// outside, and an outbound edge from a pod to one external host is not a
	// sweep no matter how many connections it carries. That is why this overlay
	// was blocked until direction reached the graph.
	OverlayFleetSweep Overlay = "fleet_sweep"

	// OverlayLateralMovement flags east-west traffic between namespaces on a
	// sensitive service port.
	//
	// A pod in one namespace reaching another's database is ordinary in a
	// flat-network cluster and a finding in a segmented one, so the threshold is
	// deliberately narrow: the destination port must be one an attacker wants —
	// a database, a cache, an admin interface — and the traffic must cross a
	// namespace boundary.
	//
	// It cannot see a policy violation as such. A NetworkPolicy that was
	// supposed to forbid this is not visible to a flow sensor, only its effect
	// is, so the overlay reports what happened rather than what was allowed.
	OverlayLateralMovement Overlay = "lateral_movement"

	// OverlaySuspiciousEgress flags outbound traffic to an external peer on a
	// port that is not a normal client destination.
	//
	// This is the weakest of the four and says so. It cannot know whether a
	// destination is malicious — that needs reputation data this system does not
	// have — so it reports the SHAPE that exfiltration takes: a workload talking
	// out on a port that is not a web port, or to a peer with no resolvable
	// organisation. The GeoIP enrichment makes the second half legible but not
	// decidable.
	OverlaySuspiciousEgress Overlay = "suspicious_egress"
)

// Finding is one overlay hit.
type Finding struct {
	// Overlay names which overlay produced this.
	Overlay Overlay `json:"overlay"`

	// Severity is a coarse triage hint, not a score.
	//
	// Three levels rather than a number, because a number implies a precision
	// these heuristics do not have. An operator triaging a wall of findings
	// needs to know which to open first; a fabricated 0.73 does not help.
	Severity string `json:"severity"`

	// Nodes are the node keys involved, in a meaningful order: the actor first,
	// then what it reached. The UI highlights exactly these.
	Nodes []string `json:"nodes"`

	// Edges are the edge ids that constitute the finding.
	Edges []string `json:"edges"`

	// Detail is a one-line human explanation. It must say WHY this matched,
	// including the threshold, so a reader can disagree with it without reading
	// the source.
	Detail string `json:"detail"`
}

// Severities.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// Thresholds. Each is a judgement about what makes a shape worth surfacing,
// stated here so it can be argued with rather than discovered.
//
// They are package-level vars rather than consts so a test can tighten them and
// so a caller can tune them without a rebuild of the heuristic.
var (
	// FleetSweepMinTargets is how many distinct internal destinations one
	// external source must reach to count as a sweep.
	//
	// Three is low enough to catch a slow scanner and high enough that a
	// load balancer health-checking a handful of backends does not fire. A
	// scanner that touches one port on one host is not a sweep; a scanner that
	// touches one port on every host is, and three is where "a couple of
	// backends" ends and "it is walking the subnet" begins.
	FleetSweepMinTargets = 3

	// LateralSensitivePorts are destination ports whose reach across a
	// namespace boundary is worth reporting.
	//
	// Databases, caches, message brokers, and admin interfaces — the things an
	// attacker reaches FOR after gaining a foothold in one workload. Web ports
	// are deliberately absent: east-west HTTP between namespaces is the normal
	// shape of a microservices cluster, and flagging it would bury the signal.
	LateralSensitivePorts = map[string]bool{
		"5432":  true, // PostgreSQL
		"3306":  true, // MySQL / MariaDB
		"27017": true, // MongoDB
		"6379":  true, // Redis
		"9042":  true, // Cassandra
		"9200":  true, // Elasticsearch
		"5984":  true, // CouchDB
		"7474":  true, // Neo4j
		"1433":  true, // SQL Server
		"1521":  true, // Oracle
		"9092":  true, // Kafka
		"5672":  true, // RabbitMQ
		"2379":  true, // etcd
		"6443":  true, // Kubernetes API
		"10250": true, // kubelet
		"2375":  true, // Docker daemon (unauthenticated)
		"2376":  true, // Docker daemon (TLS)
		"4444":  true, // Metasploit default
		"4445":  true, // Metasploit default
	}

	// SuspiciousEgressPorts are destination ports an outbound connection would
	// normally use.
	//
	// The overlay flags the ABSENCE of these: a workload talking out on 4444 or
	// 8443 to an unknown ASN is the shape exfiltration takes, while talking out
	// on 443 is what every pod does.
	SuspiciousEgressNormalPorts = map[string]bool{
		"443": true, // HTTPS
		"80":  true, // HTTP
		"53":  true, // DNS
		"123": true, // NTP
		"853": true, // DNS over TLS
	}
)

// ComputeFindings runs every overlay over a topology.
//
// Findings are returned in a stable order — by overlay, then by node key — so a
// consumer diffing two snapshots does not see a reshuffle that reflects only map
// iteration order. That matters more here than for nodes: a security reader
// comparing "before" and "after" a policy change is comparing two finding lists.
func ComputeFindings(t Topology) []Finding {
	var out []Finding

	out = append(out, imdsFindings(t)...)
	out = append(out, fleetSweepFindings(t)...)
	out = append(out, lateralMovementFindings(t)...)
	out = append(out, suspiciousEgressFindings(t)...)

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Overlay != out[j].Overlay {
			return out[i].Overlay < out[j].Overlay
		}
		return firstNode(out[i]) < firstNode(out[j])
	})

	if out == nil {
		out = []Finding{}
	}
	return out
}

func firstNode(f Finding) string {
	if len(f.Nodes) == 0 {
		return ""
	}
	return f.Nodes[0]
}

// nodeIndex maps node keys to nodes.
func nodeIndex(t Topology) map[string]Node {
	m := make(map[string]Node, len(t.Nodes))
	for _, n := range t.Nodes {
		m[n.Key] = n
	}
	return m
}

// imdsFindings flags every edge whose destination is an IMDS endpoint.
//
// One finding per SOURCE rather than per edge: a pod that reads metadata three
// times has one problem, and three identical findings would bury the signal in
// its own repetition.
func imdsFindings(t Topology) []Finding {
	idx := nodeIndex(t)
	bySrc := map[string][]Edge{}

	for _, e := range t.Edges {
		if idx[e.Dst].Kind == KindIMDS {
			bySrc[e.Src] = append(bySrc[e.Src], e)
		}
	}

	out := make([]Finding, 0, len(bySrc))
	for src, edges := range bySrc {
		var conns uint64
		edgeIDs := make([]string, 0, len(edges))
		for _, e := range edges {
			conns += e.Connections
			edgeIDs = append(edgeIDs, e.ID)
		}
		sort.Strings(edgeIDs)

		// A cloud provider's own agent reads metadata legitimately, and so does a
		// workload that fetches a token it was told to fetch. What makes it a
		// finding is that the reader did not expect it — so this is high severity
		// rather than a confirmed compromise, and the detail says so.
		out = append(out, Finding{
			Overlay:  OverlayIMDS,
			Severity: SeverityHigh,
			Nodes:    []string{src, edges[0].Dst},
			Edges:    edgeIDs,
			Detail: "reached the cloud instance metadata service (" +
				edges[0].Dst + ") over " + plural(conns, "connection") +
				"; a workload that can read it can often obtain the node's IAM credentials",
		})
	}
	return out
}

// fleetSweepFindings flags one external source reaching many internal
// destinations.
//
// It requires INBOUND flows. An external node that only ever receives
// connections from inside is a client of this cluster, not a scanner of it, and
// the fan-out of an outbound edge is a different finding entirely — that is
// suspicious egress. Without the direction check the two would be confused, and
// the wrong one would be reported.
//
// UnknownDirection is deliberately NOT counted as inbound. Direction is set only
// by a connect or accept event, so a socket already open when the sensor started
// never gets one — measured at 354 of 550 flows on a live cluster. Counting
// those as inbound would turn an unmeasured edge into a sweep.
func fleetSweepFindings(t Topology) []Finding {
	idx := nodeIndex(t)

	// Distinct internal destinations per external source, counting only edges
	// that carry observed inbound traffic.
	targets := map[string]map[string]bool{}
	edgesBy := map[string][]Edge{}

	for _, e := range t.Edges {
		if e.Inbound == 0 {
			continue
		}
		src, dst := idx[e.Src], idx[e.Dst]
		if !isExternalKind(src.Kind) || !isInsideCluster(dst.Kind) {
			continue
		}
		if targets[e.Src] == nil {
			targets[e.Src] = map[string]bool{}
		}
		targets[e.Src][e.Dst] = true
		edgesBy[e.Src] = append(edgesBy[e.Src], e)
	}

	out := make([]Finding, 0, len(targets))
	for src, set := range targets {
		if len(set) < FleetSweepMinTargets {
			continue
		}

		nodes := make([]string, 0, len(set)+1)
		nodes = append(nodes, src)
		for d := range set {
			nodes = append(nodes, d)
		}
		sort.Strings(nodes[1:])

		edges := edgesBy[src]
		edgeIDs := make([]string, 0, len(edges))
		var inbound uint64
		for _, e := range edges {
			edgeIDs = append(edgeIDs, e.ID)
			inbound += e.Inbound
		}
		sort.Strings(edgeIDs)

		out = append(out, Finding{
			Overlay:  OverlayFleetSweep,
			Severity: SeverityMedium,
			Nodes:    nodes,
			Edges:    edgeIDs,
			Detail: "one external source opened inbound connections to " +
				strconv.Itoa(len(set)) + " distinct internal endpoints (" +
				plural(inbound, "connection") +
				"), which is the fan-out shape of a scan or a misconfigured monitor",
		})
	}
	return out
}

// lateralMovementFindings flags east-west traffic crossing a namespace boundary
// on a sensitive port.
//
// It requires OUTBOUND flows: the pod inside this cluster is the one reaching
// out, which is the direction lateral movement takes. An inbound flow to a
// sensitive port is a different question — something outside connecting in —
// and folding it in here would report a scanner as a pivot.
//
// The port must be one from LateralSensitivePorts, and that list is what makes
// this usable: east-west HTTP between namespaces is the normal shape of a
// microservices cluster, and flagging all of it would bury the signal.
func lateralMovementFindings(t Topology) []Finding {
	idx := nodeIndex(t)

	type pair struct{ src, dst string }
	grouped := map[pair][]Edge{}

	for _, e := range t.Edges {
		if e.Outbound == 0 {
			continue
		}
		if !LateralSensitivePorts[e.PortClass] {
			continue
		}
		src, dst := idx[e.Src], idx[e.Dst]
		if !isInsideCluster(src.Kind) || !isInsideCluster(dst.Kind) {
			continue
		}
		// Both namespaces must be known. An unresolved endpoint has no namespace
		// to compare, and treating "unknown namespace" as a boundary would flag
		// every unattributed edge.
		if src.Namespace == "" || dst.Namespace == "" || src.Namespace == dst.Namespace {
			continue
		}
		grouped[pair{e.Src, e.Dst}] = append(grouped[pair{e.Src, e.Dst}], e)
	}

	out := make([]Finding, 0, len(grouped))
	for p, edges := range grouped {
		ports := map[string]bool{}
		var conns uint64
		edgeIDs := make([]string, 0, len(edges))
		for _, e := range edges {
			ports[e.PortClass] = true
			conns += e.Outbound
			edgeIDs = append(edgeIDs, e.ID)
		}
		sort.Strings(edgeIDs)

		portList := make([]string, 0, len(ports))
		for port := range ports {
			portList = append(portList, port)
		}
		sort.Strings(portList)

		src, dst := idx[p.src], idx[p.dst]
		out = append(out, Finding{
			Overlay:  OverlayLateralMovement,
			Severity: SeverityMedium,
			Nodes:    []string{p.src, p.dst},
			Edges:    edgeIDs,
			Detail: src.Namespace + " reached " + dst.Namespace + " on " +
				joinPorts(portList) + " (" + plural(conns, "connection") +
				"); a sensitive service port crossing a namespace boundary is the " +
				"shape of a pivot, and whether a policy forbids it is not visible here",
		})
	}
	return out
}

// suspiciousEgressFindings flags outbound traffic to an external peer that does
// not look like ordinary client traffic.
//
// This is the weakest overlay and the detail says so. It cannot know whether a
// destination is malicious — that needs reputation data this system does not
// have — so it reports the SHAPE exfiltration takes: a workload talking out on a
// port that is not a normal client destination, or to a peer with no resolvable
// organisation.
//
// The two conditions are ORed rather than ANDed because either alone is worth a
// look, and requiring both would miss the common case of exfiltration over 443
// to a rented host — which is exactly what a competent attacker does.
func suspiciousEgressFindings(t Topology) []Finding {
	idx := nodeIndex(t)

	type pair struct{ src, dst string }
	grouped := map[pair][]Edge{}
	reasons := map[pair][]string{}

	for _, e := range t.Edges {
		if e.Outbound == 0 {
			continue
		}
		src, dst := idx[e.Src], idx[e.Dst]
		if !isInsideCluster(src.Kind) || !isExternalKind(dst.Kind) {
			continue
		}

		var why []string
		if e.PortClass != "" && !SuspiciousEgressNormalPorts[e.PortClass] {
			why = append(why, "destination port "+e.PortClass+" is not a normal client port")
		}
		// A peer with no organisation is not evidence of anything on its own — the
		// GeoIP database is optional and often absent — so it is reported as a
		// weaker signal, and only when enrichment is actually running. Without a
		// database EVERY external peer has no organisation, and flagging all of
		// them would be noise.
		if dst.Geo != nil && dst.Geo.ASOrg == "" {
			why = append(why, "peer has no resolvable organisation")
		}
		if len(why) == 0 {
			continue
		}

		p := pair{e.Src, e.Dst}
		grouped[p] = append(grouped[p], e)
		for _, w := range why {
			if !containsString(reasons[p], w) {
				reasons[p] = append(reasons[p], w)
			}
		}
	}

	out := make([]Finding, 0, len(grouped))
	for p, edges := range grouped {
		var conns uint64
		edgeIDs := make([]string, 0, len(edges))
		for _, e := range edges {
			conns += e.Outbound
			edgeIDs = append(edgeIDs, e.ID)
		}
		sort.Strings(edgeIDs)

		why := reasons[p]
		sort.Strings(why)

		out = append(out, Finding{
			Overlay: OverlaySuspiciousEgress,
			// Low, because the shape is suggestive rather than incriminating and
			// this overlay is the one most likely to fire on ordinary traffic.
			Severity: SeverityLow,
			Nodes:    []string{p.src, p.dst},
			Edges:    edgeIDs,
			Detail: "outbound to an external peer (" + plural(conns, "connection") +
				"): " + joinReasons(why) +
				". This is a shape, not a verdict — reputation data would be needed to judge the destination",
		})
	}
	return out
}

// isInsideCluster reports whether a kind is part of this cluster's own workload
// graph.
//
// LAN_PEER and UNKNOWN are deliberately excluded. A LAN peer is on the
// operator's network but outside the cluster, and an unknown node is unattributed
// — treating either as "inside" would make a sweep's targets look internal when
// they are not.
func isInsideCluster(k NodeKind) bool {
	switch k {
	case KindPod, KindWorkload, KindNamespace, KindService, KindHost:
		return true
	}
	return false
}

// isExternalKind reports whether a kind is outside the operator's network.
func isExternalKind(k NodeKind) bool {
	return k == KindExternal
}

func containsString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func joinPorts(ports []string) string {
	switch len(ports) {
	case 0:
		return "an unnamed port"
	case 1:
		return "port " + ports[0]
	default:
		return "ports " + joinComma(ports)
	}
}

func joinReasons(why []string) string {
	switch len(why) {
	case 0:
		return "no stated reason"
	case 1:
		return why[0]
	default:
		return joinComma(why[:len(why)-1]) + " and " + why[len(why)-1]
	}
}

func joinComma(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}

func plural(n uint64, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.FormatUint(n, 10) + " " + word + "s"
}
