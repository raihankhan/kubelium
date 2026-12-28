// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// wireRecord is the subset of the sensor's record this service needs.
//
// It is decoded from the sensor's own wire schema rather than importing
// exporter.Record, so the two can evolve independently: the sensor owns the
// contract and this decodes it. Unknown fields are ignored, which is what lets
// the sensor add fields without breaking ingest.
type wireRecord struct {
	EventID   string `json:"eventId"`
	EventType string `json:"eventType"`
	Timestamp string `json:"timestamp"`

	// FirstSeen places a REPLAYED record in the right bucket. Without it a
	// record delivered twice after a reconnect would be counted in the bucket
	// when it arrived the second time, smearing a spike across the window.
	FirstSeen string `json:"firstSeen"`

	NodeName  string `json:"nodeName"`
	ClusterID string `json:"clusterId"`

	Source      string `json:"source"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Family      string `json:"family"`

	// Direction is "inbound", "outbound" or "".
	//
	// Empty is a REAL state, not a decoding failure: the sensor sets direction
	// only on a connect or accept event, so a flow observed entirely through
	// state transitions -- a socket that was already open when the sensor
	// started, or whose correlation entry was evicted from the LRU -- carries
	// no direction at all. Measured on a live cluster: 354 of 550 flows.
	//
	// It must not be guessed from the addresses. The peer address of an
	// inbound connection is the caller's ephemeral port and the local address
	// is the service port, which is indistinguishable from an outbound
	// connection to a service on that port without knowing which side
	// initiated. Inventing a direction here would manufacture inbound
	// connections -- and inbound connections from the public internet are
	// exactly the finding the graph exists to surface, so a fabricated one is
	// worse than a missing one.
	Direction string `json:"direction"`

	State     string `json:"state"`
	Truncated bool   `json:"truncated"`

	Process struct {
		PID         uint32 `json:"pid"`
		Comm        string `json:"comm"`
		ExePath     string `json:"exePath"`
		SystemdUnit string `json:"systemdUnit"`
	} `json:"process"`

	Container struct {
		ID      string `json:"id"`
		PodUID  string `json:"podUID"`
		Runtime string `json:"runtime"`
		QoS     string `json:"qos"`
	} `json:"container"`

	Kubernetes struct {
		PodUID       string `json:"podUID"`
		PodName      string `json:"podName"`
		Namespace    string `json:"namespace"`
		WorkloadKind string `json:"workloadKind"`
		WorkloadName string `json:"workloadName"`
	} `json:"kubernetes"`

	DNS *struct {
		QName string `json:"qname"`
	} `json:"dns"`
}

// NodeKind classifies a graph node.
type NodeKind string

// Node kinds.
const (
	NodePod      NodeKind = "pod"
	NodeWorkload NodeKind = "workload"
	NodeService  NodeKind = "service"
	NodeHost     NodeKind = "host"
	NodeExternal NodeKind = "external"
	NodeUnknown  NodeKind = "unknown"

	// NodeLANPeer is a private-network address that resolved to neither a pod
	// nor a Service.
	//
	// It exists because the alternatives both lie. Such an address used to be
	// classified as a SERVICE, which claims a Kubernetes Service backs an
	// address that has no Service at all — an operator reading the graph would
	// go looking for one. Marking it UNKNOWN would be honest but useless: it
	// would collapse every private peer into one anonymous bucket alongside
	// genuinely unattributable traffic, and hide the difference between "we
	// could not attribute this" and "this is a machine on your network".
	//
	// The distinction matters to a security reader. A LAN peer is a node, a
	// database, a printer, a second cluster's kubelet — infrastructure that is
	// reachable and worth noticing — while an unknown node is a gap in
	// attribution. They are drawn in different columns for the same reason.
	NodeLANPeer NodeKind = "lan_peer"

	// NodeIMDS is a cloud instance metadata service endpoint.
	//
	// It is its own kind rather than a LAN peer with a badge, because the finding
	// is categorically different. A LAN peer is a machine that happens to be
	// reachable; IMDS is the address that hands out cloud credentials to whoever
	// asks. A pod that can reach 169.254.169.254 can often read the node's IAM
	// role, and SSRF against it is one of the highest-yield escalations in cloud
	// security — the entire reason instance metadata is a network target.
	//
	// It was previously classified as an internal SERVICE, which is the worst
	// possible answer: it looked like an ordinary internal dependency, so
	// nothing about it asked for attention. Nothing was hidden, and nothing was
	// surfaced.
	NodeIMDS NodeKind = "imds"
)

// NodeRef is a resolved graph endpoint.
type NodeRef struct {
	// Key is the stable identity used as an edge endpoint. It is prefixed by
	// kind so a Pod and a Service that happen to share a name cannot collide.
	Key  string   `json:"key"`
	Kind NodeKind `json:"kind"`

	// Display fields, for a UI to label the node. Any may be empty when the
	// sensor could not resolve them, which is a real state and must not be
	// hidden.
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	PodUID    string `json:"podUID,omitempty"`

	// WorkloadKind and WorkloadName name the CONTROLLER that owns this pod
	// ("Deployment/coredns"), not the pod itself.
	//
	// Without these the workload-level view is a lie: the rollup grouped by
	// namespace and POD name, so at workload level every pod stayed its own
	// node and the three views returned identical node counts (measured on a
	// live cluster: 62 nodes at both pod and workload level, each labelled with
	// a ReplicaSet hash suffix like "coredns-b665f9f77-l529f"). An operator
	// switching to workload level saw nothing change and would reasonably
	// conclude the view was broken.
	//
	// Empty means the owner chain could not be resolved. A pod with no
	// controller is honestly a bare Pod, so the rollup declines to invent a
	// workload and keeps it at pod level.
	WorkloadKind string `json:"workloadKind,omitempty"`
	WorkloadName string `json:"workloadName,omitempty"`

	// Node is the cluster node the endpoint runs on.
	Node string `json:"node,omitempty"`

	// Processes are the executables seen opening sockets from this node.
	//
	// A LIST, not one. A pod commonly runs several processes that each make
	// connections — a sidecar, an init container, a shell — and a single field
	// would keep only whichever record arrived last, silently dropping the
	// others. Which binary is making a connection is the question a pod name
	// cannot answer, so losing any of them loses the finding.
	//
	// Empty when the sensor resolved no process, which is a real state: a
	// listening socket with no accepted connection carries pid 0 and no comm.
	Processes []ProcessRef `json:"processes,omitempty"`

	// Geo is the offline MaxMind enrichment for an external peer.
	//
	// It is a POINTER so an unenriched node omits the field entirely rather
	// than sending an empty object. A UI that renders "country: " for a node
	// with no record is claiming something the data does not say; a missing
	// field is honest and is what the graph draws as "not enriched".
	//
	// Only external peers carry it. A pod's country is the cluster's country,
	// which is not a finding, and attaching it would invite the reader to
	// compare a pod's "location" against a peer's as though it meant something.
	Geo *GeoInfo `json:"geo,omitempty"`

	// Labels are the pod's Kubernetes labels.
	//
	// They are what makes a graph filterable the way an operator already thinks:
	// "everything with app=coredns", "everything in the payments team". Without
	// them a node can only be found by its generated name, and a pod name is a
	// ReplicaSet hash nobody can type from memory.
	//
	// They were already in the identity mirror — PodInfo.Labels is populated by
	// the informer and survives the change stream — and died here, at the same
	// hand-off where the workload and geo fields once did. A field that exists
	// on the input, survives ingest, and is dropped in resolution is
	// indistinguishable from a field that was never implemented.
	//
	// The map is COPIED out of the cache rather than aliased, so a later
	// informer update cannot mutate a node already handed to a consumer.
	Labels map[string]string `json:"labels,omitempty"`

	// Containers are the pod's container statuses: name and image.
	//
	// The image is the answer to "what is actually running", which a process
	// name alone does not give: `python3` says nothing about which of forty
	// images it came from, and a tag is how an operator decides whether a CVE
	// applies. It is also what distinguishes a sidecar from the main container
	// when both open sockets.
	//
	// Empty for a node that is not a pod, and for a pod whose status the
	// informer has not reported yet — which is a real state, not an error.
	Containers []ContainerRef `json:"containers,omitempty"`

	// Deleted marks a pod that no longer exists but is retained so a late event
	// still resolves.
	//
	// A live graph must not draw it as current, and the graph layer already
	// knows that — Node.Deleted exists, the aggregation narrows it correctly for
	// a group, and the UI dims it. What was missing is this field: neither
	// NodeRef nor graph's ingestNode had one, so nothing could ever set
	// Node.Deleted and every terminated pod rendered as live. Verified on a live
	// cluster: a pod my own rollout had already replaced reported deleted=false.
	//
	// The cache is right — DeletePod sets PodInfo.Deleted and retains the
	// record. The value died at this hand-off, which is the same omission class
	// the workload, geo, labels and containers fields all suffered.
	Deleted bool `json:"deleted,omitempty"`
}

// ContainerRef is one container in a pod.
type ContainerRef struct {
	// ID is the runtime container ID, prefix stripped ("<64hex>").
	//
	// Carried so a process can be attributed to the container it actually ran
	// in rather than to whichever container happens to be first in the pod. The
	// sensor's record carries the container ID for the socket's process, and
	// matching it here is what makes the image on an edge process a fact rather
	// than a guess -- which matters most on a pod with a sidecar, where the
	// first container is frequently not the one that opened the connection.
	ID string `json:"id,omitempty"`
	// Name is the container name within the pod ("nginx", "istio-proxy").
	Name string `json:"name,omitempty"`
	// Image is the image reference ("docker.io/library/nginx:1.27").
	Image string `json:"image,omitempty"`
	// ImageID is the resolved image digest, which is what identifies an image
	// when a tag has been re-pushed.
	ImageID string `json:"imageID,omitempty"`
	// Running reports whether the container is currently running.
	//
	// It is carried because a terminated init container still appears in the
	// pod's status, and drawing it the same as a running one would claim
	// something is executing that is not.
	Running bool `json:"running,omitempty"`
}

// nodeKey builds a kind-prefixed key.
func nodeKey(kind NodeKind, id string) string {
	return string(kind) + ":" + id
}

// imageForContainer returns the image of the container a process actually ran in.
//
// It matches the record's container ID against the resolved node's containers,
// so a pod running a sidecar reports the image of the container that opened the
// socket rather than whichever one is first in the pod's status. That
// distinction is the point: "which container" is how an operator separates an
// attacker's foothold from the application, and taking the first container made
// it wrong exactly where it mattered most.
//
// The ID is compared with the runtime prefix stripped on both sides, because the
// sensor derives it from a cgroup path ("cri-containerd-<id>.scope") while the
// mirror reports the Pod status form ("containerd://<id>").
//
// It falls back to the pod's first image when there is no match: a record whose
// container ID was not resolved still yields something more useful than an empty
// string, and the fallback is what the field previously always did.
func imageForContainer(containerID string, n NodeRef) string {
	if containerID == "" {
		return ""
	}
	want := normalizeContainerID(containerID)
	for _, c := range n.Containers {
		if c.ID != "" && normalizeContainerID(c.ID) == want {
			return c.Image
		}
	}
	if len(n.Containers) == 0 {
		return ""
	}
	return n.Containers[0].Image
}

// normalizeContainerID strips a runtime scheme or cgroup prefix from a
// container ID, leaving the bare hex.
func normalizeContainerID(id string) string {
	if i := strings.LastIndex(id, "://"); i >= 0 {
		id = id[i+3:]
	}
	// "cri-containerd-<id>.scope" from a cgroup path.
	if strings.HasSuffix(id, ".scope") {
		id = strings.TrimSuffix(id, ".scope")
	}
	if i := strings.LastIndex(id, "-"); i >= 0 && len(id)-i-1 == 64 {
		id = id[i+1:]
	}
	return id
}

// transientScopeRe matches the ephemeral systemd scopes that should share a node.
//
// Two shapes, both observed on the reference cluster:
//
//	session-8518.scope                       a login session
//	80f5dc17-73ef-fb49-5d10-0a8f6b5e09d9.go-binary.scope   a per-process scope
//
// A UUID prefix is what systemd gives a transient unit started by a manager
// rather than a packaged service, so the UUID carries no identity to preserve.
var transientScopeRe = regexp.MustCompile(
	`^(?:session-\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.`)

// isTransientScope reports whether a unit is ephemeral rather than a stable
// service.
//
// Container scopes (cri-containerd-<id>.scope) never reach here: the container
// ID is matched first and they become pods. So a .scope that arrives here is a
// non-container scope, and these two shapes are the transient ones.
func isTransientScope(unit string) bool {
	if !strings.HasSuffix(unit, ".scope") {
		return false
	}
	return transientScopeRe.MatchString(unit)
}

// Decode converts a sensor record into an Observation.
//
// It returns ok=false for records that carry no topology: process lifecycle
// events, and raw TCP state records (the aggregate already carries their
// information in the flow record).
//
// res may be nil, which is the sensor-only deployment: endpoints resolve from
// the record's own fields and anything unresolvable becomes a visible unknown
// node.
func Decode(line []byte, res *Resolver) (Observation, NodeRef, NodeRef, bool, error) {
	return DecodeWithSelf(line, res, nil, "")
}

// DecodeWithSelf is Decode with the sending node's own addresses, which turn a
// destination that is really the node itself from a LAN peer into a self node.
//
// The set is per-node state rather than per-record, so it arrives as a header
// on the batch and is threaded through here. A nil or empty set means
// self-recognition is off, which is exactly the previous behaviour -- an older
// sensor that does not send the header keeps working unchanged.
func DecodeWithSelf(
	line []byte,
	res *Resolver,
	self *SelfAddrs,
	nodeName string,
) (Observation, NodeRef, NodeRef, bool, error) {
	var r wireRecord
	if err := json.Unmarshal(line, &r); err != nil {
		return Observation{}, NodeRef{}, NodeRef{}, false, fmt.Errorf("decode record: %w", err)
	}

	// Only flow records describe an edge. Raw tcp.state records would multiply
	// every connection by ~11 with no new topology information.
	if r.EventType != "flow" {
		return Observation{}, NodeRef{}, NodeRef{}, false, nil
	}

	at, err := parseTimestamp(r.FirstSeen, r.Timestamp)
	if err != nil {
		return Observation{}, NodeRef{}, NodeRef{}, false, err
	}

	// The node name from the BATCH HEADER, falling back to the record's own.
	//
	// The record often has none: the sensor's flow record carries no nodeName
	// field, because the name is a property of the batch rather than of a flow
	// and repeating it per record would add bytes to a stream shipping at
	// roughly 5,900 records a second. Reading only r.NodeName therefore looked up
	// a per-node value under an empty key and silently missed every time -- which
	// is what made the ephemeral-range fix appear not to work while the unit test
	// passed, because the test fixture set nodeName on the record.
	if nodeName == "" {
		nodeName = r.NodeName
	}

	src := resolveSource(r)
	dst := resolveDest(r, self, nodeName)

	// The identity mirror can only IMPROVE a node, never downgrade one the
	// sensor already resolved. Applying it after the record's own fields is
	// what makes the two sources compose instead of competing.
	if res != nil {
		src = res.ResolveSource(src, r.Container.PodUID, r.Container.ID)
		dst = res.ResolveDest(dst, hostOf(r.Destination), at)
	}

	// The process belongs on the SOURCE: it is the executable that opened the
	// socket, which is by definition the local side. Attaching it to the
	// destination would claim the remote peer runs our binary.
	//
	// It also rides on the Observation, so the EDGE can name it. A node-level
	// list cannot answer "which binary talked to that external address": a pod
	// running a sidecar, an init container and a shell shows all three on the
	// node, so the edge would say only that the pod did.
	var proc ProcessRef
	if p := processRef(r); p != nil {
		src.Processes = []ProcessRef{*p}
		proc = *p
	}

	obs := Observation{
		Key: EdgeKey{
			SrcNode:  src.Key,
			DstNode:  dst.Key,
			Protocol: r.Protocol,
			DstPort:  ClassifyPort(portOf(r.Destination)),
		},
		FlowID:    r.EventID,
		At:        at,
		State:     r.State,
		Truncated: r.Truncated,
		Direction: normaliseDirection(r.Direction),
		Process:   proc,
		// The image comes from the resolved source node, not the raw record: the
		// identity mirror is what turns a container ID into an image reference,
		// and reading the record directly would miss every pod resolved through
		// the mirror. The record's container ID selects WHICH of the node's
		// containers, so a sidecar pod reports the right one.
		Image: imageForContainer(r.Container.ID, src),
	}

	return obs, src, dst, true, nil
}

// resolveSource builds the source node.
//
// An unidentified source is NOT dropped and NOT merged into a namespace: it
// becomes a visible unknown node, so a rising unknown bucket is how an operator
// notices identity is behind. Hiding it would make the graph look complete
// while silently missing traffic.
func resolveSource(r wireRecord) NodeRef {
	if r.Container.PodUID != "" {
		return NodeRef{
			Key:          nodeKey(NodePod, r.Container.PodUID),
			Kind:         NodePod,
			PodUID:       r.Container.PodUID,
			Namespace:    r.Kubernetes.Namespace,
			Name:         r.Kubernetes.PodName,
			WorkloadKind: r.Kubernetes.WorkloadKind,
			WorkloadName: r.Kubernetes.WorkloadName,
			Node:         r.NodeName,
		}
	}

	// A host process with a systemd unit is a named node, which is what makes
	// kubelet/containerd/CNI traffic attributable instead of anonymous.
	//
	// The unit is the only POSITIVE evidence that a record came from a host
	// process. It is parsed from the cgroup path, so its absence means the path
	// was not recognised as a container AND carried no unit.
	if unit := r.Process.SystemdUnit; unit != "" {
		// A TRANSIENT scope is grouped into one node rather than becoming a node
		// of its own.
		//
		// Measured on the reference cluster: 14 HOST nodes, of which 8 were
		// ephemeral -- five `session-N.scope` (one per SSH login) and three
		// UUID-prefixed transient scopes from a node agent. They carried 82
		// connections across 18 edges, but as 8 separate rows they set the
		// column height, which drove fitView to scale 0.383 and made every badge
		// on the canvas unreadable.
		//
		// They are also not stable identities: a session scope appears when
		// someone logs in and vanishes when they leave, so one node per session
		// makes the graph reshuffle and refit on ordinary activity.
		//
		// The detail is not lost -- the raw unit still rides on the process list,
		// so the drawer shows exactly which unit ran what. Only the NODE is
		// grouped.
		//
		// A `.service` is a stable unit and keeps its own node: k3s.service,
		// consul.service and ssh.service are the attribution this exists for.
		if isTransientScope(unit) {
			return NodeRef{
				Key:  nodeKey(NodeHost, r.NodeName+"/transient"),
				Kind: NodeHost,
				Name: "transient scopes",
				Node: r.NodeName,
			}
		}
		return NodeRef{
			Key:  nodeKey(NodeHost, r.NodeName+"/"+unit),
			Kind: NodeHost,
			Name: unit,
			Node: r.NodeName,
		}
	}

	// No pod UID and no unit: this is AMBIGUOUS between an unnamed host process
	// and a container whose identity failed to resolve.
	//
	// It must NOT be labelled a host node. Doing so asserts something the record
	// does not support, and for a security engineer the distinction matters:
	// egress from a host process and egress from an unresolved container have
	// different implications. A false attribution is worse than an honest
	// unknown, because it invites a conclusion the data cannot carry.
	//
	// The node name is retained as a LABEL so an operator can still see where it
	// came from, while the kind stays unknown and surfaces as a degradation.
	return NodeRef{
		Key:  nodeKey(NodeUnknown, "unattributed"),
		Kind: NodeUnknown,
		Name: "unattributed",
		Node: r.NodeName,
	}
}

// resolveDest builds the destination node.
//
// An external IP is its OWN node class and never rolls up into a namespace,
// because it has none. A DNS qname is preferred over a bare IP when present,
// which is what turns "10.1.2.3" into "api.stripe.com" in the graph.
func resolveDest(r wireRecord, self *SelfAddrs, nodeName string) NodeRef {
	host := hostOf(r.Destination)

	if r.DNS != nil && r.DNS.QName != "" {
		return NodeRef{
			Key:  nodeKey(NodeExternal, r.DNS.QName),
			Kind: NodeExternal,
			Name: r.DNS.QName,
		}
	}

	// A destination with no address at all, or an unroutable one.
	//
	// Both are real observations -- the flow genuinely happened -- but neither
	// is a peer an operator could investigate. An empty host previously fell
	// through to the external branch and became a node labelled "unknown"
	// classified as an EXTERNAL PEER.
	//
	// They are shown as unknown rather than dropped: hiding them would
	// understate traffic, and a rising unknown bucket is how an operator notices
	// a gap.
	if host == "" || isUnspecifiedIP(host) {
		name := "unspecified"
		if host == "" {
			name = "no-address"
		}
		return NodeRef{
			Key:  nodeKey(NodeUnknown, name),
			Kind: NodeUnknown,
			Name: name,
		}
	}

	// The node's own address, checked BEFORE every other classification.
	//
	// Without this the CNI bridge gateway is filed as a LAN peer: on a default
	// k3s node 10.42.0.1 belongs to cni0 and every pod routes through it, so the
	// node appears to be talking to another machine on the LAN when it is
	// talking to itself. Measured on the reference cluster, that produced the
	// largest edge in the graph -- 1,618 flows -- and a phantom peer that every
	// cluster would show.
	//
	// It is checked first because it is the most specific claim available: the
	// sensor read this address out of the host's own routing table, so there is
	// nothing to infer. A destination that is the node itself is not an
	// external peer, not a Service, and not a LAN machine.
	//
	// Keyed by NODE NAME rather than by address, so a node with several of its
	// own addresses (public, CNI bridge, tunnel, loopback) collapses into one
	// node instead of becoming a peer per interface. An empty node name falls
	// back to the address so the node is still identifiable.
	//
	// The kind is HOST rather than a new SELF kind on purpose. HOST already
	// means "this node, not a Kubernetes object", which is exactly the claim,
	// and reusing it avoids a new GraphQL enum member: adding one requires
	// regenerating committed gqlgen output, and the generator's tool-only
	// dependencies (urfave/cli, goccy/go-yaml, x/mod) are deliberately absent
	// from go.sum, so running it would add them to the main module and risk the
	// verify-pins drift check that guards the security-critical dependency set.
	// The name carries the distinction instead: a systemd unit is a bare unit
	// name, while this is prefixed so the two never collide in the same column.
	if self != nil && self.Contains(nodeName, host) {
		name := "self"
		if nodeName != "" {
			name = nodeName + "/self"
		}
		return NodeRef{
			Key:  nodeKey(NodeHost, name),
			Kind: NodeHost,
			Name: name,
			Node: nodeName,
		}
	}

	// Cloud instance metadata, checked BEFORE the private and CGNAT branches.
	//
	// 169.254.169.254 is link-local, so isPrivateIP matches it and it would
	// otherwise be filed as an ordinary LAN peer — or, before LAN peers existed,
	// as an internal Service. Both bury the single most security-relevant
	// address in the graph.
	//
	// The order matters: this is a positive identification, not a fallback.
	if isIMDS(host) {
		return NodeRef{
			Key:  nodeKey(NodeIMDS, host),
			Kind: NodeIMDS,
			Name: host,
		}
	}

	// An internal destination the sensor could not attribute. Keyed by IP so it
	// stays a stable node rather than collapsing into one bucket.
	//
	// It is NOT a Service. ResolveDest upgrades this node to a real Service when
	// the address matches a ClusterIP; reaching this branch means it matched
	// neither a Service nor a pod, and labelling it a Service would send an
	// operator looking for a Kubernetes object that does not exist.
	if isPrivateIP(host) {
		return NodeRef{
			Key:  nodeKey(NodeLANPeer, host),
			Kind: NodeLANPeer,
			Name: host,
		}
	}

	// CGNAT is neither private nor the public internet, and it is common in
	// exactly the environments this sensor runs in: a managed Kubernetes node
	// pool is routinely addressed from 100.64/10.
	//
	// It used to fall through to EXTERNAL, which is the worst of the three
	// options — an operator would read a 100.73.x.x peer as an internet endpoint
	// and go investigate a threat that is their own VPC. Two such peers were
	// measured on a live cluster (100.73.133.201, 100.73.56.18).
	if isCGNAT(host) {
		return NodeRef{
			Key:  nodeKey(NodeLANPeer, host),
			Kind: NodeLANPeer,
			Name: host,
		}
	}

	return NodeRef{
		Key:  nodeKey(NodeExternal, host),
		Kind: NodeExternal,
		Name: host,
	}
}

// enrichExternal attaches offline GeoIP data to an EXTERNAL node.
//
// It is a separate step rather than part of resolveDest because resolveDest is
// pure: it maps a wire record to a node and has no access to a database. The
// caller owns the Enricher and applies it afterwards.
//
// A DNS-named peer is deliberately NOT enriched. The node is keyed and labelled
// by qname, so its identity is the name, and MaxMind would describe whichever
// address the flow happened to resolve to — which can differ per flow and per
// resolver. Showing a country against "api.stripe.com" would attribute a
// property of one IP to the name.
func enrichExternal(n NodeRef, e *Enricher) NodeRef {
	if !e.Enabled() || n.Kind != NodeExternal {
		return n
	}

	geo := e.LookupString(n.Name)
	if geo.IsZero() {
		return n
	}

	// Copy, so the registry holds a distinct value rather than aliasing a local.
	// The pointer type is what lets an unenriched node omit the field entirely.
	g := geo
	n.Geo = &g
	return n
}

// hostOf extracts the host from "ip:port", "[v6]:port", or a bare host.
//
// It returns "" when there is no address to extract, and callers must treat
// that as "no destination", NOT as a hostname. Two real records produce it:
//
//   - an empty destination, which previously returned the literal string
//     "unknown" -- and that string then became a node classified as an EXTERNAL
//     PEER, so a missing destination appeared as an address an operator could
//     go and investigate;
//   - a port-only endpoint like ":2600", which the sensor emits when it has a
//     port but no address. SplitHostPort yields an empty host there.
//
// An empty return is unambiguous; a sentinel string is not, because it can
// collide with a real value.
func hostOf(addr string) string {
	if addr == "" {
		return ""
	}

	if strings.HasPrefix(addr, "[") {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			return host
		}
		return strings.Trim(addr, "[]")
	}

	// A bare IPv6 address has many colons and no port; SplitHostPort would
	// misread it, so count colons before assuming a port.
	if strings.Count(addr, ":") == 1 {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			return host
		}
	}

	return addr
}

// portOf extracts the port from an address, or 0.
func portOf(addr string) int {
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return p
}

// imdsAddresses are the cloud instance metadata service endpoints.
//
// The IPv4 address is the AWS, GCP, Azure and DigitalOcean default, and it is
// the address every SSRF advisory names. The IPv6 address is the AWS IMDSv6
// endpoint, which exists because IPv6-only instances cannot reach the link-local
// IPv4 address.
//
// Alibaba Cloud uses 100.100.100.200, which sits inside CGNAT space — a second
// reason the IMDS check must run BEFORE the CGNAT branch, or Alibaba's metadata
// service would be filed as an ordinary LAN peer.
//
// The list is deliberately exact addresses rather than a CIDR range. IMDS is
// served on a specific address, not a subnet, and flagging every link-local
// address would bury the finding in ordinary link-local traffic.
var imdsAddresses = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("100.100.100.200"),
}

// isIMDS reports whether host is a cloud instance metadata service endpoint.
//
// A positive identification rather than a fallback: IMDS is the address that
// hands out cloud credentials to whoever asks, so a pod that can reach it can
// often read the node's IAM role. It was previously classified as an internal
// Service, which is the worst possible answer — it looked like an ordinary
// internal dependency and nothing about it asked for attention.
func isIMDS(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, m := range imdsAddresses {
		if m != nil && m.Equal(ip) {
			return true
		}
	}
	return false
}

// isPrivateIP reports whether an address is RFC1918, loopback, link-local, or
// unique-local.
//
// This is a heuristic for CLASSIFYING a node, not a security boundary: it
// decides whether an address is drawn as an internal service or an external
// endpoint. A wrong answer mislabels a node; it grants nothing.
//
// CGNAT is deliberately NOT included — it is a separate question with a separate
// answer, because it is neither private nor the public internet. See isCGNAT.
//
// IMDS is not excluded here either; it is checked first by isIMDS, because
// 169.254.169.254 is link-local and would otherwise be filed as an ordinary
// private address.
func isPrivateIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		// Not an IP at all (a hostname), so not a private address.
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// cgnat is RFC 6598 shared address space, 100.64.0.0/10.
//
// Go's net package has no predicate for it: IsPrivate covers RFC1918 and
// RFC4193 only, so a CGNAT address tests as neither private nor loopback and
// fell through to EXTERNAL — which is how a cluster's own VPC peers came to be
// drawn as internet endpoints.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// isCGNAT reports whether host is in RFC 6598 shared address space.
//
// It is called after isPrivateIP, so an address that is both is classified by
// the stricter rule. Only IPv4 is in scope: RFC 6598 defines no IPv6 range.
func isCGNAT(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	// To4 is required: an IPv4-mapped IPv6 address parses as 16 bytes, and
	// IPNet.Contains on a 4-byte network against a 16-byte address does not
	// match the way it does for a native IPv4 address.
	if v4 := ip.To4(); v4 != nil {
		return cgnat.Contains(v4)
	}
	return false
}

// isUnspecifiedIP reports whether host is 0.0.0.0 or ::.
//
// These are genuine observations -- the kernel really does record them for some
// connects -- but they are not routable peers, so they must not become an
// external node an operator could go and investigate.
func isUnspecifiedIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsUnspecified()
}

// parseTimestamp prefers FirstSeen so a replayed record lands in its original
// bucket, falling back to Timestamp for records that predate the field.
func parseTimestamp(firstSeen, timestamp string) (time.Time, error) {
	for _, candidate := range []string{firstSeen, timestamp} {
		if candidate == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, candidate); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("record has no usable timestamp (firstSeen=%q timestamp=%q)",
		firstSeen, timestamp)
}

// normaliseDirection maps the sensor's direction string to the two values the
// store counts, or "" for unobserved.
//
// An unrecognised value becomes "" rather than being passed through. The store
// counts three buckets that must sum to Connections, so an unexpected string
// from a newer sensor would otherwise land in none of them and make the sum
// fall short -- which a reader cannot distinguish from lost traffic. Folding it
// into unknown keeps the invariant, and unknown is the honest bucket for
// "we cannot say which side initiated".
func normaliseDirection(s string) string {
	switch s {
	case "inbound", "outbound":
		return s
	default:
		return ""
	}
}

// ProcessRef is the executable behind a socket.
type ProcessRef struct {
	// PID is the process ID. 0 when the sensor could not attribute one, which
	// happens for a listening socket that has not accepted a connection.
	PID uint32 `json:"pid,omitempty"`
	// Comm is the kernel's 15-character task name ("coredns", "k3s-server").
	Comm string `json:"comm,omitempty"`
	// ExePath is the resolved executable path.
	ExePath string `json:"exePath,omitempty"`
	// SystemdUnit is the unit name for a host process, parsed from the cgroup
	// path. It is what makes a host process a NAMED node rather than an
	// anonymous one.
	SystemdUnit string `json:"systemdUnit,omitempty"`
}

// IsZero reports whether the sensor resolved nothing.
//
// A record with pid 0 and no comm is a listening socket with no accepted
// connection, not an unknown process — attaching an empty ProcessRef to that
// node would make it look like a process was found and had no name.
func (p ProcessRef) IsZero() bool {
	return p.PID == 0 && p.Comm == "" && p.ExePath == "" && p.SystemdUnit == ""
}

// processRef extracts the process from a wire record, or nil.
//
// Nil rather than an empty struct: a listening socket with no accepted
// connection carries pid 0 and no comm, and an empty ProcessRef on the node
// would read as "a process was found and has no name" — which is a different
// and wrong claim.
func processRef(r wireRecord) *ProcessRef {
	p := ProcessRef{
		PID:         r.Process.PID,
		Comm:        r.Process.Comm,
		ExePath:     r.Process.ExePath,
		SystemdUnit: r.Process.SystemdUnit,
	}
	if p.IsZero() {
		return nil
	}
	return &p
}
