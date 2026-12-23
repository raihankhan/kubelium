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

// containerIDRe matches a 64-character lowercase hex container ID.
//
// The leading alternatives recognise the runtime prefixes that systemd and
// cgroupfs drivers prepend (`cri-containerd-`, `docker-`, `containerd-`), while
// the bare form covers the cgroupfs layout where the ID is a path component.
var containerIDRe = regexp.MustCompile(
	`(?:cri-containerd-|crio-|docker-|containerd-)?([0-9a-f]{64})`)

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

	// A 64-hex ID anywhere in the path is a container ID. Requiring the full
	// 64 hex characters avoids matching a short systemd scope name.
	if m := containerIDRe.FindStringSubmatch(path); m != nil {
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
	}

	if m := podUIDRe.FindStringSubmatch(path); m != nil {
		// Normalise systemd's underscores back to dashes so the UID matches the
		// Pod object's metadata.uid.
		id.PodUID = strings.ReplaceAll(strings.ToLower(m[1]), "_", "-")
	}

	if m := qosRe.FindStringSubmatch(path); m != nil {
		id.QoS = strings.ToLower(m[1])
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
