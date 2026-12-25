// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// flowRecord builds a realistic sensor flow record.
func flowRecord(mutate func(map[string]any)) []byte {
	r := map[string]any{
		"eventId":        "flow-abc-1",
		"eventType":      "flow",
		"timestamp":      "2026-12-23T19:40:00.000000000Z",
		"firstSeen":      "2026-12-23T19:39:58.000000000Z",
		"monotonicNs":    123,
		"nodeName":       "node-1",
		"source":         "10.244.1.5:51234",
		"destination":    "10.96.0.10:443",
		"protocol":       "tcp",
		"family":         "ipv4",
		"state":          "closed",
		"identityStatus": "resolved",
		"process": map[string]any{
			"pid": 100, "tgid": 100, "uid": 0, "gid": 0,
			"startBoottime": 1, "comm": "curl",
		},
		"container":  map[string]any{"id": "abc123", "podUID": "pod-uid-1", "runtime": "containerd", "qos": "burstable"},
		"kubernetes": map[string]any{"podUID": "pod-uid-1", "podName": "web-0", "namespace": "prod"},
	}
	if mutate != nil {
		mutate(r)
	}
	b, _ := json.Marshal(r)
	return b
}

func TestDecodeFlowRecord(t *testing.T) {
	obs, src, dst, ok, err := Decode(flowRecord(nil), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, "flow-abc-1", obs.FlowID)
	assert.Equal(t, "tcp", obs.Key.Protocol)
	// A service port keeps its number rather than a range bucket, so the edge
	// says WHICH service was reached — "web -> db:5432" and "web -> db:6379" are
	// different relationships and used to collapse into one.
	assert.Equal(t, PortClass("443"), obs.Key.DstPort, "443 is named, not bucketed")
	assert.Equal(t, "closed", obs.State)

	assert.Equal(t, NodePod, src.Kind)
	assert.Equal(t, "pod:pod-uid-1", src.Key)
	assert.Equal(t, "prod", src.Namespace)
	assert.Equal(t, "web-0", src.Name)

	// 10.96.0.10 is in the Service ClusterIP range, but Decode has no mirror, so
	// nothing here says a Service exists at that address. ResolveDest upgrades it
	// to a real Service when the mirror knows one.
	//
	// It used to be classified as a SERVICE on the strength of being private,
	// which claimed a Kubernetes object that the data does not show. It is a LAN
	// peer until the mirror says otherwise.
	assert.Equal(t, NodeLANPeer, dst.Kind,
		"a private address with no Service behind it is a LAN peer, not a Service")
	assert.Equal(t, "10.96.0.10", dst.Name)
}

// TestDecodePrefersFirstSeen is the replay-placement guard.
//
// A record replayed after a reconnect must land in its ORIGINAL bucket. Using
// the arrival time would smear a spike across the window.
func TestDecodePrefersFirstSeen(t *testing.T) {
	obs, _, _, ok, err := Decode(flowRecord(nil), nil)
	require.NoError(t, err)
	require.True(t, ok)

	want, err := time.Parse(time.RFC3339Nano, "2026-12-23T19:39:58.000000000Z")
	require.NoError(t, err)
	assert.Equal(t, want.UTC(), obs.At, "firstSeen must win over timestamp")
}

// TestDecodeFallsBackToTimestamp covers records from a sensor predating
// firstSeen.
func TestDecodeFallsBackToTimestamp(t *testing.T) {
	obs, _, _, ok, err := Decode(flowRecord(func(r map[string]any) {
		delete(r, "firstSeen")
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	want, err := time.Parse(time.RFC3339Nano, "2026-12-23T19:40:00.000000000Z")
	require.NoError(t, err)
	assert.Equal(t, want.UTC(), obs.At)
}

func TestDecodeRejectsRecordWithoutTimestamp(t *testing.T) {
	_, _, _, _, err := Decode(flowRecord(func(r map[string]any) {
		delete(r, "firstSeen")
		delete(r, "timestamp")
	}), nil)
	assert.Error(t, err, "a record with no usable timestamp must be an error, not a zero time")
}

func TestDecodeSkipsNonFlowRecords(t *testing.T) {
	for _, et := range []string{"tcp.state", "tcp.connect", "process.exec", "udp.send", "dns.query"} {
		_, _, _, ok, err := Decode(flowRecord(func(r map[string]any) {
			r["eventType"] = et
		}), nil)
		require.NoError(t, err, "eventType=%s must not be an error", et)
		assert.False(t, ok, "eventType=%s carries no topology and must be skipped", et)
	}
}

func TestDecodeRejectsMalformedJSON(t *testing.T) {
	_, _, _, _, err := Decode([]byte("{not json"), nil)
	assert.Error(t, err)
}

// TestSourceUnknownIsVisibleNotDropped is the "everything gets identified"
// guard.
//
// An unidentified source becomes a visible unknown node rather than being
// dropped or merged into a namespace. A rising unknown bucket is how an operator
// notices identity is behind.
func TestSourceUnknownIsVisibleNotDropped(t *testing.T) {
	_, src, _, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["container"] = map[string]any{}
		r["kubernetes"] = map[string]any{}
		r["nodeName"] = ""
		delete(r, "process")
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeUnknown, src.Kind,
		"an unattributable source must be a visible node, not silently dropped")
	assert.Equal(t, "unknown:unattributed", src.Key)
}

func TestHostProcessBecomesNamedNode(t *testing.T) {
	_, src, _, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["container"] = map[string]any{}
		r["kubernetes"] = map[string]any{}
		r["process"] = map[string]any{"pid": 1, "systemdUnit": "k3s.service"}
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeHost, src.Kind)
	assert.Equal(t, "k3s.service", src.Name,
		"a host process must be attributable to its systemd unit, not anonymous")
}

// TestExternalIPIsOwnNodeClass verifies external endpoints never roll up into a
// namespace.
func TestExternalIPIsOwnNodeClass(t *testing.T) {
	_, _, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["destination"] = "140.82.121.4:443"
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeExternal, dst.Kind)
	assert.Equal(t, "external:140.82.121.4", dst.Key)
	assert.Empty(t, dst.Namespace, "an external endpoint has no namespace")
}

// TestDNSQNameLabelsExternalEndpoint turns an IP into a hostname.
func TestDNSQNameLabelsExternalEndpoint(t *testing.T) {
	_, _, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["destination"] = "140.82.121.4:443"
		r["dns"] = map[string]any{"qname": "api.example.com", "qtype": 1}
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeExternal, dst.Kind)
	assert.Equal(t, "api.example.com", dst.Name,
		"a DNS qname must label the external endpoint")
}

func TestHostOfHandlesIPv6(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"10.0.0.1:443", "10.0.0.1"},
		{"[::1]:443", "::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		// No address to extract. This used to return the literal "unknown",
		// which the caller then classified as an EXTERNAL PEER -- so a record
		// with no destination produced a node that looked like an address an
		// operator could go and investigate. Empty is unambiguous; a sentinel
		// string is not, because it can collide with a real value.
		{"", ""},
		// A port with no address, which the sensor really emits.
		{":2600", ""},
	}

	for _, tc := range cases {
		assert.Equal(t, tc.want, hostOf(tc.in), "input %q", tc.in)
	}
}

func TestPortOf(t *testing.T) {
	assert.Equal(t, 443, portOf("10.0.0.1:443"))
	assert.Equal(t, 443, portOf("[::1]:443"))
	assert.Equal(t, 0, portOf("10.0.0.1"))
	assert.Equal(t, 0, portOf(""))
}

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"127.0.0.1", true},
		{"169.254.1.1", true},
		{"::1", true},
		{"8.8.8.8", false},
		{"140.82.121.4", false},
		{"api.example.com", false},
	}

	for _, tc := range cases {
		assert.Equal(t, tc.want, isPrivateIP(tc.host), "host %q", tc.host)
	}
}

// TestAmbiguousSourceIsNotLabelledHost is the false-attribution guard.
//
// A record with no pod UID and no systemd unit is ambiguous between an unnamed
// host process and a container whose identity failed to resolve. Labelling it a
// host node asserts something the record does not support, and for a security
// engineer the distinction matters: egress from a host process and egress from an
// unresolved container have different implications.
//
// This was found by a live end-to-end test, which showed an unattributable
// source rendered as `host:production-lab-worker`.
func TestAmbiguousSourceIsNotLabelledHost(t *testing.T) {
	_, src, _, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["container"] = map[string]any{}
		r["kubernetes"] = map[string]any{}
		// A process with no unit at all, which is the ambiguous case.
		r["process"] = map[string]any{"pid": 1, "comm": "mystery"}
		r["nodeName"] = "node-1"
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeUnknown, src.Kind,
		"a record with no pod UID and no unit must not be labelled a host process")
	assert.Equal(t, "unattributed", src.Name)
	assert.Equal(t, "node-1", src.Node,
		"the cluster node is retained as context, without asserting a kind")
}

// TestNamedUnitIsStillHost verifies the fix did not break genuine host processes.
func TestNamedUnitIsStillHost(t *testing.T) {
	_, src, _, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["container"] = map[string]any{}
		r["kubernetes"] = map[string]any{}
		r["process"] = map[string]any{"pid": 1, "systemdUnit": "k3s.service"}
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeHost, src.Kind,
		"a systemd unit is positive evidence of a host process")
	assert.Equal(t, "k3s.service", src.Name)
}

// TestUnspecifiedDestinationIsNotAnExternalPeer is a regression test for a bug
// found on a real k3s cluster.
//
// events.Endpoint.IsUnspecified existed and was tested, but nothing in the
// pipeline called it, so a connect to 0.0.0.0 became a node labelled as an
// external peer -- `external:0.0.0.0` with 3 connections from k3s. That node
// cannot correspond to anything an operator could investigate.
//
// It is shown as unknown rather than dropped: the flow really happened, and
// hiding it would understate traffic.
func TestUnspecifiedDestinationIsNotAnExternalPeer(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:443", "[::]:10238"} {
		line := flowRecord(func(r map[string]any) {
			r["destination"] = addr
		})

		_, _, dst, ok, err := Decode(line, nil)
		require.NoError(t, err, addr)
		require.True(t, ok, addr)

		assert.Equal(t, NodeUnknown, dst.Kind,
			"%s must not become an external peer", addr)
		assert.NotEqual(t, NodeExternal, dst.Kind, addr)
	}
}

// TestUnspecifiedSourceKeepsItsHostAttribution verifies the source side is
// untouched: a host process with a real cgroup still resolves to the host, and
// only the unroutable DESTINATION becomes unknown.
func TestRealPeerStillResolves(t *testing.T) {
	line := flowRecord(func(r map[string]any) {
		r["destination"] = "1.1.1.1:443"
	})

	_, _, dst, ok, err := Decode(line, nil)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Equal(t, NodeExternal, dst.Kind,
		"a routable address must still be an external peer")
	assert.Equal(t, "1.1.1.1", dst.Name)
}

// TestEmptyDestinationIsNotAnExternalPeer is a regression test for a bug found
// on a real k3s cluster.
//
// hostOf("") returned the literal string "unknown", and resolveDest then fell
// through to its external branch -- producing `external:unknown`, a node
// classified as an external peer. A record with no destination is not an
// address anyone can investigate.
func TestEmptyDestinationIsNotAnExternalPeer(t *testing.T) {
	for _, addr := range []string{"", ":2600"} {
		line := flowRecord(func(r map[string]any) {
			r["destination"] = addr
		})

		_, _, dst, ok, err := Decode(line, nil)
		require.NoError(t, err, "destination=%q", addr)
		require.True(t, ok, "destination=%q", addr)

		assert.Equal(t, NodeUnknown, dst.Kind,
			"destination %q must not become an external peer", addr)
		assert.NotEqual(t, NodeExternal, dst.Kind, "destination %q", addr)
	}
}

// TestDecodeClassifiesCGNATAsLANPeer covers RFC 6598 shared address space.
//
// Go's net package has no CGNAT predicate, so 100.64/10 tested as neither
// private nor loopback and fell through to EXTERNAL — drawing a cluster's own
// VPC peers as internet endpoints. Two such peers were measured on a live
// cluster (100.73.133.201, 100.73.56.18).
func TestDecodeClassifiesCGNATAsLANPeer(t *testing.T) {
	for _, ip := range []string{"100.64.0.1", "100.73.133.201", "100.73.56.18", "100.127.255.255"} {
		_, _, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
			r["destination"] = ip + ":443"
		}), nil)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, NodeLANPeer, dst.Kind, "%s is CGNAT, not the public internet", ip)
	}
}

// TestDecodeKeepsPublicAddressesExternal is the other side: a real internet peer
// must still be external, or GeoIP enrichment and the egress view both break.
func TestDecodeKeepsPublicAddressesExternal(t *testing.T) {
	for _, ip := range []string{"1.2.3.4", "8.8.8.8", "2606:4700:4700::1111"} {
		_, _, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
			r["destination"] = ip + ":443"
		}), nil)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, NodeExternal, dst.Kind, "%s is a public address", ip)
	}
}

// TestIsCGNATBoundaries pins the /10 edges.
//
// 100.63.255.255 and 100.128.0.0 sit just outside RFC 6598 and must not be
// caught by an off-by-one in the mask.
func TestIsCGNATBoundaries(t *testing.T) {
	inside := []string{"100.64.0.0", "100.64.0.1", "100.100.100.100", "100.127.255.255"}
	outside := []string{"100.63.255.255", "100.128.0.0", "100.0.0.1", "10.0.0.1", "1.2.3.4"}

	for _, ip := range inside {
		assert.True(t, isCGNAT(ip), "%s is inside 100.64/10", ip)
	}
	for _, ip := range outside {
		assert.False(t, isCGNAT(ip), "%s is outside 100.64/10", ip)
	}
	// A hostname is not an address.
	assert.False(t, isCGNAT("api.stripe.com"))
}

// TestDecodeClassifiesIMDS covers cloud instance metadata endpoints.
//
// IMDS is the address that hands out cloud credentials to whoever asks, and a
// pod that can reach it can often read the node's IAM role. It was previously
// classified as an internal Service — 169.254.169.254 is link-local, so it
// matched isPrivateIP — which made the single most security-relevant address in
// the graph look like an ordinary internal dependency.
func TestDecodeClassifiesIMDS(t *testing.T) {
	// An IPv6 destination arrives BRACKETED on the wire, which is the only form
	// that is unambiguous: appending ":80" to a bare IPv6 address produces
	// "fd00:ec2::254:80", which is a different address entirely.
	for _, dstAddr := range []string{
		"169.254.169.254:80",
		"[fd00:ec2::254]:80",
		"100.100.100.200:80",
	} {
		_, _, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
			r["destination"] = dstAddr
		}), nil)
		require.NoError(t, err, "destination=%q", dstAddr)
		require.True(t, ok)
		assert.Equal(t, NodeIMDS, dst.Kind, "%s is an instance metadata endpoint", dstAddr)
	}
}

// TestIsIMDSIsExactAddressesNotASubnet pins the scope.
//
// IMDS is served on specific addresses, not a subnet. Flagging every link-local
// address would bury the finding in ordinary link-local traffic, and 169.254.169.253
// is a different host that must not be caught.
func TestIsIMDSIsExactAddressesNotASubnet(t *testing.T) {
	for _, ip := range []string{"169.254.169.254", "fd00:ec2::254", "100.100.100.200"} {
		assert.True(t, isIMDS(ip), "%s", ip)
	}
	for _, ip := range []string{
		"169.254.169.253", // a different link-local host
		"169.254.1.1",
		"100.100.100.201", // one off the Alibaba endpoint
		"10.0.0.1",
		"1.2.3.4",
	} {
		assert.False(t, isIMDS(ip), "%s is not IMDS", ip)
	}
	assert.False(t, isIMDS("metadata.google.internal"))
}

// TestIMDSTakesPrecedenceOverCGNAT is why the IMDS check runs first.
//
// Alibaba's metadata endpoint is 100.100.100.200, which sits inside 100.64/10.
// Ordering the CGNAT branch first would file it as an ordinary LAN peer and
// lose the finding.
func TestIMDSTakesPrecedenceOverCGNAT(t *testing.T) {
	assert.True(t, isCGNAT("100.100.100.200"), "precondition: it is in CGNAT space")
	assert.True(t, isIMDS("100.100.100.200"))

	_, _, dst, ok, err := Decode(flowRecord(func(r map[string]any) {
		r["destination"] = "100.100.100.200:80"
	}), nil)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, NodeIMDS, dst.Kind, "IMDS must win over CGNAT")
}
