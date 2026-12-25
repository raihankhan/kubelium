// SPDX-License-Identifier: Apache-2.0

// Package container derives container identity from cgroup v2 metadata.
//
// Container identity is derived WITHOUT a container runtime client: the
// container ID and Pod UID come from the cgroup path, and the container
// name/image/digest come from the Pod's containerStatuses in the node-scoped
// informer. This avoids a containerd gRPC dependency, a host runtime socket
// mount, and the privilege that comes with it
// (docs/IMPLEMENTATION_PLAN.md §5.2).
//
// A ContainerResolver interface is retained so a runtime-backed implementation
// can be added later without changing callers.
//
// CGROUP LAYOUTS ARE NOT UNIVERSAL. The parser is deliberately driven by
// patterns rather than a single fixed prefix: these were verified against a
// real kind node, which uses the SYSTEMD cgroup driver with a non-obvious
// `kubelet.slice/kubelet-kubepods.slice/...` prefix, alongside the textbook
// `kubepods.slice/...` and cgroupfs `/kubepods/<qos>/<pod>/<cid>` forms.
// An unrecognised layout yields a PARTIAL identity, never a wrong one
// (PLAN.md §9).
package container

import (
	"regexp"
	"strings"
)

// Identity is what can be derived from a cgroup path alone.
//
// Name, image and digest are NOT available here: they come from the Pod's
// containerStatuses and are filled in by the Kubernetes layer.
type Identity struct {
	// ContainerID is the 64-hex container identifier.
	ContainerID string
	// PodUID is the Pod's UID, normalised to dashed form.
	PodUID string
	// QoS is the Pod's quality-of-service class, when derivable.
	QoS string
	// Runtime is the container runtime name when the path identifies it.
	Runtime string
	// SystemdUnit is set for host processes that belong to a systemd unit.
	SystemdUnit string
	// IsContainer reports whether this path belongs to a container.
	IsContainer bool
}

// prefixedContainerIDRe matches a container ID that carries an explicit runtime
// prefix.
//
// This is the AUTHORITATIVE form: when a path contains one, the ID is
// unambiguous. It must be tried before the bare form, because a host-procfs
// mount can prepend a containerd namespace directory that ALSO looks like a
// 64-hex ID. Observed in practice:
//
//	0::/../0b576cf89f44.../kubelet.slice/.../cri-containerd-082e589a61e6....scope
//	     ^^^^ containerd namespace dir (WRONG)      ^^^^ the real container ID
//
// Taking the first bare 64-hex match returned the namespace ID, which then
// failed to join against the Pod's containerStatuses and silently lost
// attribution.
var prefixedContainerIDRe = regexp.MustCompile(
	`(?:cri-containerd-|crio-|docker-|containerd-)([0-9a-f]{64})`)

// bareContainerIDRe matches a 64-hex container ID with no runtime prefix, as in
// the cgroupfs driver layout where the ID is a bare path component. It is only
// used when no prefixed form is present.
var bareContainerIDRe = regexp.MustCompile(`([0-9a-f]{64})`)

// podUIDRe matches a Pod UID in either dashed or systemd-underscored form.
//
// systemd encodes '-' as '_' in unit names, so a Pod UID appears as
// `pod95eb725a_9455_4ee3_9326_79db271e8412`. Both forms must be recognised and
// normalised to dashed form, or the UID would not match the Pod object.
var podUIDRe = regexp.MustCompile(
	`pod([0-9a-fA-F]{8}[_-][0-9a-fA-F]{4}[_-][0-9a-fA-F]{4}[_-][0-9a-fA-F]{4}[_-][0-9a-fA-F]{12})`)

// qosRe matches the quality-of-service class in a cgroup path.
var qosRe = regexp.MustCompile(`(?i)(besteffort|burstable|guaranteed)`)

// ParseCgroupPath derives container identity from a cgroup v2 path.
//
// The input is the path from /proc/<pid>/cgroup, which on cgroup v2 is the line
// `0::<path>`. Both the raw line and a bare path are accepted.
//
// A host process (for example `/system.slice/containerd.service`) yields
// IsContainer=false and a SystemdUnit where one can be derived.
func ParseCgroupPath(raw string) Identity {
	path := strings.TrimSpace(raw)

	// Strip the cgroup v2 `0::` prefix if present.
	if i := strings.Index(path, "0::"); i >= 0 {
		path = path[i+3:]
	}
	path = strings.TrimSpace(path)

	id := Identity{}

	// Prefer the runtime-prefixed form: it is unambiguous. Fall back to a bare
	// 64-hex component only when no prefix is present, which is the cgroupfs
	// layout. See prefixedContainerIDRe for why order matters.
	if m := prefixedContainerIDRe.FindStringSubmatch(path); m != nil {
		id.ContainerID = m[1]
		id.IsContainer = true

		switch {
		case strings.Contains(path, "cri-containerd-"):
			id.Runtime = "containerd"
		case strings.Contains(path, "crio-"):
			id.Runtime = "cri-o"
		case strings.Contains(path, "docker-"):
			id.Runtime = "docker"
		}
	} else if m := bareContainerIDRe.FindStringSubmatch(path); m != nil {
		id.ContainerID = m[1]
		id.IsContainer = true
	}

	if m := podUIDRe.FindStringSubmatch(path); m != nil {
		// Normalise systemd's underscores back to dashes so the UID matches the
		// Pod object's metadata.uid.
		id.PodUID = strings.ReplaceAll(strings.ToLower(m[1]), "_", "-")
	}

	if m := qosRe.FindStringSubmatch(path); m != nil {
		id.QoS = strings.ToLower(m[1])
	} else if id.IsContainer && id.PodUID != "" {
		// The QoS class appears in the cgroup path only for BestEffort and
		// Burstable Pods. A Guaranteed Pod gets no slice at all, so an empty
		// value here would silently mean "unknown" for the entire Guaranteed
		// class -- which is frequently the largest one, since anything with
		// requests == limits lands in it.
		//
		// For a container whose Pod UID was parsed from a kubepods path, the
		// absence of a QoS slice IS the Guaranteed signal. This is inference
		// from a negative, so it is scoped as tightly as possible: a container
		// path with a Pod UID and no QoS segment. A non-kubepods path yields
		// empty rather than a guess.
		if strings.Contains(path, "kubepods") {
			id.QoS = "guaranteed"
		}
	}

	// A host process under systemd: derive the unit so host activity can be
	// attributed to a service.
	if !id.IsContainer {
		id.SystemdUnit = systemdUnit(path)
	}

	return id
}

// systemdUnit extracts a systemd unit name from a cgroup path.
//
// A path such as `/system.slice/containerd.service` yields
// `containerd.service`. A Pod slice yields nothing useful, so only the trailing
// component is considered and only when it looks like a unit name.
func systemdUnit(path string) string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return ""
	}

	last := trimmed
	if i := strings.LastIndex(trimmed, "/"); i >= 0 {
		last = trimmed[i+1:]
	}

	// Recognised systemd unit suffixes. A pod slice name does not end in one of
	// these, so it is not misreported as a unit.
	switch {
	case strings.HasSuffix(last, ".service"),
		strings.HasSuffix(last, ".scope"),
		strings.HasSuffix(last, ".socket"),
		strings.HasSuffix(last, ".mount"),
		strings.HasSuffix(last, ".target"):
		return last
	}

	return ""
}

// IsPodPath reports whether a cgroup path belongs to a Kubernetes Pod.
func IsPodPath(raw string) bool {
	return podUIDRe.MatchString(raw)
}
