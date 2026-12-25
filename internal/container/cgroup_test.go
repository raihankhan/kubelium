// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseCgroupPathRealLayouts covers the layouts actually observed in the
// wild, including the kind cluster's SYSTEMD driver with its non-obvious
// `kubelet.slice/kubelet-kubepods.slice/...` prefix.
//
// The systemd-encoded Pod UID (`pod95eb725a_9455_...`) must be normalised to
// dashed form, or it would never match the Pod object's metadata.uid.
func TestParseCgroupPathRealLayouts(t *testing.T) {
	const (
		cid    = "ffaa0f5c2012ae440a21ea0fd68c5f7523e4e2a3f21e80745ef38810ee4518c3"
		podUID = "95eb725a-9455-4ee3-9326-79db271e8412"
	)

	tests := []struct {
		name        string
		path        string
		wantID      string
		wantPodUID  string
		wantQoS     string
		wantRuntime string
		wantIsCtr   bool
	}{
		{
			name: "kind systemd driver with kubelet.slice prefix (VERIFIED on real node)",
			path: "0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/" +
				"kubelet-kubepods-burstable-pod95eb725a_9455_4ee3_9326_79db271e8412.slice/" +
				"cri-containerd-" + cid + ".scope",
			wantID:      cid,
			wantPodUID:  podUID,
			wantQoS:     "burstable",
			wantRuntime: "containerd",
			wantIsCtr:   true,
		},
		{
			name: "textbook systemd kubepods.slice",
			path: "0::/kubepods.slice/kubepods-burstable.slice/" +
				"kubepods-burstable-pod95eb725a_9455_4ee3_9326_79db271e8412.slice/" +
				"cri-containerd-" + cid + ".scope",
			wantID:      cid,
			wantPodUID:  podUID,
			wantQoS:     "burstable",
			wantRuntime: "containerd",
			wantIsCtr:   true,
		},
		{
			name: "systemd besteffort",
			path: "0::/kubepods.slice/kubepods-besteffort.slice/" +
				"kubepods-besteffort-podce81cbd4_3532_4825_a580_1bfbb7131314.slice/" +
				"cri-containerd-4080a15d8d0ffb7126623a2f5709a14f508a6cc153da59823c9dfaee3a6ea177.scope",
			wantID:      "4080a15d8d0ffb7126623a2f5709a14f508a6cc153da59823c9dfaee3a6ea177",
			wantPodUID:  "ce81cbd4-3532-4825-a580-1bfbb7131314",
			wantQoS:     "besteffort",
			wantRuntime: "containerd",
			wantIsCtr:   true,
		},
		{
			name: "systemd guaranteed (no qos slice)",
			// Real path captured from a kind node: the UID begins immediately
			// after "pod", and systemd encodes '-' as '_'.
			path: "0::/kubelet.slice/kubelet-kubepods.slice/" +
				"kubelet-kubepods-podea13bf05_4c8f_447e_824a_231555351f8f.slice/" +
				"cri-containerd-1aa9086a6320f185451498fb632f75275451b2acaebb1616d24b6ed68ead4f1e.scope",
			wantID:      "1aa9086a6320f185451498fb632f75275451b2acaebb1616d24b6ed68ead4f1e",
			wantPodUID:  "ea13bf05-4c8f-447e-824a-231555351f8f",
			wantRuntime: "containerd",
			wantIsCtr:   true,
		},
		{
			name:       "cgroupfs driver bare container ID",
			path:       "0::/kubepods/burstable/pod95eb725a-9455-4ee3-9326-79db271e8412/" + cid,
			wantID:     cid,
			wantPodUID: podUID,
			wantQoS:    "burstable",
			wantIsCtr:  true,
		},
		{
			name: "cgroupfs driver with cri-containerd prefix",
			path: "0::/kubepods/besteffort/pod95eb725a-9455-4ee3-9326-79db271e8412/" +
				"cri-containerd-" + cid + ".scope",
			wantID:      cid,
			wantPodUID:  podUID,
			wantQoS:     "besteffort",
			wantRuntime: "containerd",
			wantIsCtr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseCgroupPath(tc.path)

			assert.Equal(t, tc.wantIsCtr, got.IsContainer, "IsContainer")
			if tc.wantID != "" {
				assert.Equal(t, tc.wantID, got.ContainerID, "ContainerID")
			}
			if tc.wantPodUID != "" {
				assert.Equal(t, tc.wantPodUID, got.PodUID,
					"PodUID must be normalised to dashed form")
			}
			if tc.wantQoS != "" {
				assert.Equal(t, tc.wantQoS, got.QoS, "QoS")
			}
			if tc.wantRuntime != "" {
				assert.Equal(t, tc.wantRuntime, got.Runtime, "Runtime")
			}
		})
	}
}

// TestParseCgroupPathHostProcesses verifies host processes are NOT reported as
// containers. Distinguishing host from container processes is an M5 acceptance
// criterion.
func TestParseCgroupPathHostProcesses(t *testing.T) {
	hostPaths := []string{
		"0::/system.slice/containerd.service",
		"0::/kubelet.service",
		"0::/init.scope",
		"0::/system.slice/systemd-journald.service",
		"0::/",
		"",
	}

	for _, p := range hostPaths {
		t.Run(p, func(t *testing.T) {
			got := ParseCgroupPath(p)
			assert.False(t, got.IsContainer,
				"a host process must not be reported as a container")
			assert.Empty(t, got.ContainerID,
				"a host process must not yield a container ID")
		})
	}
}

// TestSystemdUnitExtraction verifies host services are attributed to their unit.
func TestSystemdUnitExtraction(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"0::/system.slice/containerd.service", "containerd.service"},
		{"0::/kubelet.service", "kubelet.service"},
		{"0::/system.slice/systemd-journald.service", "systemd-journald.service"},
		{"0::/system.slice/docker-abc123.scope", "docker-abc123.scope"},
		{"0::/init.scope", "init.scope"},
		// A pod slice must NOT be misreported as a systemd unit.
		{"0::/kubepods.slice/kubepods-burstable.slice", ""},
		{"0::/", ""},
		{"", ""},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			got := ParseCgroupPath(tc.path)
			assert.Equal(t, tc.want, got.SystemdUnit)
		})
	}
}

// TestContainerIDRequiresFull64Hex ensures a short hex string is not mistaken
// for a container ID. A systemd scope like `docker-abc123.scope` must not
// produce a bogus ID.
func TestContainerIDRequiresFull64Hex(t *testing.T) {
	got := ParseCgroupPath("0::/system.slice/docker-abc123.scope")
	assert.False(t, got.IsContainer)
	assert.Empty(t, got.ContainerID,
		"a short hex string must not be treated as a container ID")
}

// TestPodUIDNormalisation pins the systemd underscore encoding.
func TestPodUIDNormalisation(t *testing.T) {
	// systemd form
	systemd := ParseCgroupPath("0::/kubepods.slice/kubepods-burstable-pod95eb725a_9455_4ee3_9326_79db271e8412.slice/x.scope")
	require.Equal(t, "95eb725a-9455-4ee3-9326-79db271e8412", systemd.PodUID)

	// cgroupfs form
	cgroupfs := ParseCgroupPath("0::/kubepods/burstable/pod95eb725a-9455-4ee3-9326-79db271e8412/x")
	require.Equal(t, "95eb725a-9455-4ee3-9326-79db271e8412", cgroupfs.PodUID)

	// Both forms must normalise identically, or the UID would not join to the
	// Pod object.
	assert.Equal(t, systemd.PodUID, cgroupfs.PodUID)
}

// TestUppercasePodUIDNormalised ensures case does not break the join.
func TestUppercasePodUIDNormalised(t *testing.T) {
	got := ParseCgroupPath("0::/kubepods/burstable/pod95EB725A-9455-4EE3-9326-79DB271E8412/x")
	require.Equal(t, "95eb725a-9455-4ee3-9326-79db271e8412", got.PodUID,
		"a Pod UID must be lowercased to match the Kubernetes object")
}

// TestIsPodPath is a small helper check.
func TestIsPodPath(t *testing.T) {
	assert.True(t, IsPodPath("0::/kubepods/burstable/pod95eb725a-9455-4ee3-9326-79db271e8412/x"))
	assert.False(t, IsPodPath("0::/system.slice/containerd.service"))
	assert.False(t, IsPodPath(""))
}

// TestIdentityString renders identities for diagnostics.
func TestIdentityString(t *testing.T) {
	ctr := Identity{
		IsContainer: true,
		ContainerID: "ffaa0f5c2012ae440a21ea0fd68c5f7523e4e2a3f21e80745ef38810ee4518c3",
		PodUID:      "95eb725a-9455-4ee3-9326-79db271e8412",
	}
	assert.Contains(t, ctr.String(), "container(")

	host := Identity{IsContainer: false, SystemdUnit: "containerd.service"}
	assert.Equal(t, "host(containerd.service)", host.String())

	bare := Identity{}
	assert.Equal(t, "host", bare.String())
}

// TestContainerIDPrefersRuntimePrefixedMatch is the regression guard for a bug
// that silently lost attribution.
//
// A host-procfs mount can prepend a containerd namespace directory that also
// looks like a 64-hex ID. Taking the FIRST bare match returned that namespace
// ID, which then failed to join against the Pod's containerStatuses.
//
// The real path observed in production:
//
//	0::/../0b576cf8.../kubelet.slice/.../cri-containerd-082e589a....scope
//	     ^^^^ namespace dir (WRONG)      ^^^^ the real container ID
func TestContainerIDPrefersRuntimePrefixedMatch(t *testing.T) {
	const (
		namespaceID = "0b576cf89f4400db7962019b93be2bd5f2aad55a3b2f513339d1be22ca6a0ee8"
		realID      = "082e589a61e69a35fb3aff4f606b43bf6bf6cb22246b1d4500a5b0fbfd420bc5"
	)

	path := "0::/../" + namespaceID +
		"/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/" +
		"kubelet-kubepods-burstable-pod95eb725a_9455_4ee3_9326_79db271e8412.slice/" +
		"cri-containerd-" + realID + ".scope"

	got := ParseCgroupPath(path)

	require.True(t, got.IsContainer)
	assert.Equal(t, realID, got.ContainerID,
		"the runtime-prefixed ID must win over an earlier bare 64-hex component")
	assert.NotEqual(t, namespaceID, got.ContainerID,
		"the containerd namespace directory must never be taken as a container ID")
	assert.Equal(t, "containerd", got.Runtime)
	assert.Equal(t, "95eb725a-9455-4ee3-9326-79db271e8412", got.PodUID)
}

// TestBareContainerIDStillWorks ensures the cgroupfs layout, which has no
// runtime prefix, is still recognised.
func TestBareContainerIDStillWorks(t *testing.T) {
	const cid = "ffaa0f5c2012ae440a21ea0fd68c5f7523e4e2a3f21e80745ef38810ee4518c3"

	got := ParseCgroupPath("0::/kubepods/burstable/pod95eb725a-9455-4ee3-9326-79db271e8412/" + cid)

	assert.True(t, got.IsContainer)
	assert.Equal(t, cid, got.ContainerID,
		"a bare 64-hex component must still be recognised when no prefix exists")
}

// TestQoSReachesContainerIdentity guards a field that was parsed and then
// dropped.
//
// ParseCgroupPath already derived QoS from the cgroup path, but
// events.ContainerIdentity had no field for it, so it never reached a record.
// Unlike Name and Image it needs no Kubernetes API call, which makes it one of
// the few identity fields that survives when enrichment moves downstream.
func TestQoSReachesContainerIdentity(t *testing.T) {
	// A 64-hex container ID is required: a shorter one is correctly rejected as
	// not-a-container, so a fake ID would test the wrong thing.
	const cid = "082e589a61e60000000000000000000000000000000000000000000000000000"
	const uid = "95eb725a_9455_4ee3_9326_79db271e8412"

	cases := []struct {
		name string
		path string
		want string
	}{
		{
			"besteffort",
			"0::/kubepods.slice/kubepods-besteffort.slice/" +
				"kubepods-besteffort-pod" + uid + ".slice/" +
				"cri-containerd-" + cid + ".scope",
			"besteffort",
		},
		{
			"burstable",
			"0::/kubepods.slice/kubepods-burstable.slice/" +
				"kubepods-burstable-pod" + uid + ".slice/" +
				"cri-containerd-" + cid + ".scope",
			"burstable",
		},
		{
			"guaranteed",
			"0::/kubepods.slice/kubepods-pod" + uid + ".slice/" +
				"cri-containerd-" + cid + ".scope",
			"guaranteed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewCgroupResolver(nil)

			got, err := r.ResolveByCgroup(context.Background(), tc.path)
			require.NoError(t, err, "a container cgroup must resolve with no API")
			require.NotNil(t, got)

			assert.Equal(t, tc.want, got.QoS,
				"QoS must survive into the identity, not be parsed and discarded")
			assert.NotEmpty(t, got.ID, "container ID must still be resolved")
		})
	}
}

// TestQoSSurvivesSandboxFallback verifies QoS is not lost on the sandbox path,
// which mutates the identity in place after a container-status miss.
func TestQoSSurvivesSandboxFallback(t *testing.T) {
	const cid = "082e589a61e60000000000000000000000000000000000000000000000000000"
	const uid = "95eb725a_9455_4ee3_9326_79db271e8412"

	// A resolver whose MetadataSource always misses, which is what a pod
	// sandbox looks like to the API.
	r := NewCgroupResolver(&stubMetadata{})

	got, err := r.ResolveByCgroup(context.Background(),
		"0::/kubepods.slice/kubepods-burstable.slice/"+
			"kubepods-burstable-pod"+uid+".slice/"+
			"cri-containerd-"+cid+".scope")
	require.NoError(t, err)
	require.NotNil(t, got)

	assert.Equal(t, "burstable", got.QoS,
		"QoS must survive the sandbox fallback path")
}

// stubMetadata is a MetadataSource that never resolves anything, modelling the
// pod-sandbox case where containerStatuses has no entry.
type stubMetadata struct{}

func (stubMetadata) ContainerMetadata(context.Context, string) (ContainerMetadata, error) {
	return ContainerMetadata{}, ErrNotFound
}

func (stubMetadata) PodMetadata(context.Context, string) (PodMetadata, error) {
	return PodMetadata{}, ErrNotFound
}

// TestHostUnitReturnsSystemdUnitForHostProcesses covers the accessor that lets
// host traffic be attributed to a named service.
//
// ResolveByCgroup returns ErrNotFound for a host process, so the unit it parsed
// was never attached to a record. Without this, kubelet/containerd/CNI traffic
// appears anonymous in a topology instead of as a named node.
func TestHostUnitReturnsSystemdUnitForHostProcesses(t *testing.T) {
	r := NewCgroupResolver(nil)

	cases := []struct {
		name string
		path string
		want string
	}{
		{"service", "0::/system.slice/k3s.service\n", "k3s.service"},
		{"service no newline", "0::/system.slice/containerd.service", "containerd.service"},
		{"scope", "0::/system.slice/system-sshd.scope\n", "system-sshd.scope"},
		{"socket", "0::/system.slice/docker.socket\n", "docker.socket"},
		// A container's cgroup also ends in .scope, so a suffix check alone would
		// misreport it as a host unit. HostUnit must return "" because
		// IsContainer is true, not because the suffix is unrecognised.
		//
		// The ID is built programmatically: a hand-typed 64-hex literal is easy
		// to get one character wrong, and a short ID parses as not-a-container,
		// which would make this case pass for the wrong reason.
		{"container yields nothing despite .scope suffix",
			"0::/kubepods.slice/kubepods-besteffort.slice/" +
				"kubepods-besteffort-pod95eb725a_9455_4ee3_9326_79db271e8412.slice/" +
				"cri-containerd-" + strings.Repeat("0", 64) + ".scope",
			""},
		{"empty path", "", ""},
		{"not a unit", "0::/user.slice\n", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.HostUnit(tc.path))
		})
	}
}
