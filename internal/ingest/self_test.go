// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/raihankhan/kubelium/internal/kubernetes"

	"github.com/rs/zerolog"
)

func mustAddrs(t *testing.T, ss ...string) []netip.Addr {
	t.Helper()
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// TestCNIGatewayBecomesSelfNotLANPeer is the regression this exists for.
//
// On a default k3s node 10.42.0.1 is cni0's address and every pod routes through
// it, so classifying it as a LAN peer made the node appear to talk to another
// machine -- and produced the largest edge in the graph (1,618 flows).
func TestCNIGatewayBecomesSelfNotLANPeer(t *testing.T) {
	self := NewSelfAddrs()
	self.Set("bm-54-39", mustAddrs(t, "10.42.0.1", "51.38.54.39"))

	_, _, dst, ok, err := DecodeWithSelf(
		flowRecord(func(r map[string]any) {
			r["destination"] = "10.42.0.1:443"
		}),
		nil, self, "bm-54-39")
	if err != nil || !ok {
		t.Fatalf("decode: ok=%v err=%v", ok, err)
	}

	if dst.Kind != NodeHost {
		t.Errorf("CNI gateway kind = %q, want %q (was %q before self-recognition)",
			dst.Kind, NodeHost, NodeLANPeer)
	}
	if dst.Key != "host:bm-54-39/self" {
		t.Errorf("key = %q, want host:bm-54-39/self", dst.Key)
	}
	if dst.Node != "bm-54-39" {
		t.Errorf("node = %q, want bm-54-39", dst.Node)
	}
}

// TestAddressIsSelfOnlyForItsOwnNode guards the multi-node case: node A's
// addresses must not classify node B's traffic, or a real LAN peer between two
// cluster nodes would be hidden as self.
func TestAddressIsSelfOnlyForItsOwnNode(t *testing.T) {
	self := NewSelfAddrs()
	self.Set("node-a", mustAddrs(t, "10.42.0.1"))

	_, _, dst, ok, err := DecodeWithSelf(
		flowRecord(func(r map[string]any) {
			r["destination"] = "10.42.0.1:443"
		}),
		nil, self, "node-b")
	if err != nil || !ok {
		t.Fatalf("decode: ok=%v err=%v", ok, err)
	}

	if dst.Kind == NodeHost {
		t.Error("node-a's address classified as self for node-b's record; " +
			"a real peer between cluster nodes would be hidden")
	}
	if dst.Kind != NodeLANPeer {
		t.Errorf("kind = %q, want %q", dst.Kind, NodeLANPeer)
	}
}

// TestNilSelfPreservesPreviousBehaviour proves an older sensor that does not
// send the header keeps working exactly as before.
func TestNilSelfPreservesPreviousBehaviour(t *testing.T) {
	_, _, dst, ok, err := DecodeWithSelf(
		flowRecord(func(r map[string]any) {
			r["destination"] = "10.42.0.1:443"
		}),
		nil, nil, "bm-54-39")
	if err != nil || !ok {
		t.Fatalf("decode: ok=%v err=%v", ok, err)
	}
	if dst.Kind != NodeLANPeer {
		t.Errorf("kind = %q, want %q with no self set", dst.Kind, NodeLANPeer)
	}
}

// TestDecodeMatchesDecodeWithSelfNil keeps the two entry points honest.
func TestDecodeMatchesDecodeWithSelfNil(t *testing.T) {
	line := flowRecord(func(r map[string]any) {
		r["nodeName"] = "bm-54-39"
		r["destination"] = "10.42.0.1:443"
	})

	_, _, a, okA, errA := Decode(line, nil)
	_, _, b, okB, errB := DecodeWithSelf(line, nil, nil, "")
	if errA != nil || errB != nil || okA != okB {
		t.Fatalf("Decode and DecodeWithSelf(nil) diverged on ok/err: %v/%v vs %v/%v",
			okA, errA, okB, errB)
	}
	if a.Key != b.Key || a.Kind != b.Kind || a.Name != b.Name {
		t.Errorf("Decode and DecodeWithSelf(nil) diverged: %+v vs %+v", a, b)
	}
}

// TestSelfDoesNotShadowIMDSOrExternal: self-recognition must not swallow the
// classifications that exist for security reasons.
func TestSelfDoesNotShadowIMDSOrExternal(t *testing.T) {
	self := NewSelfAddrs()
	// 169.254.169.254 is deliberately NOT in the set, but assert the ordering
	// holds even if a node somehow reported a link-local address as its own.
	self.Set("n1", mustAddrs(t, "10.42.0.1"))

	for _, tc := range []struct {
		dest string
		want NodeKind
	}{
		{"169.254.169.254:80", NodeIMDS},
		{"8.8.8.8:443", NodeExternal},
	} {
		_, _, dst, ok, err := DecodeWithSelf(
			flowRecord(func(r map[string]any) {
				r["destination"] = tc.dest
			}),
			nil, self, "n1")
		if err != nil || !ok {
			t.Fatalf("%s: decode ok=%v err=%v", tc.dest, ok, err)
		}
		if dst.Kind != tc.want {
			t.Errorf("%s kind = %q, want %q", tc.dest, dst.Kind, tc.want)
		}
	}
}

func TestSelfAddrsSetReplacesRatherThanMerges(t *testing.T) {
	self := NewSelfAddrs()
	self.Set("n1", mustAddrs(t, "10.42.0.1", "51.38.54.39"))
	self.Set("n1", mustAddrs(t, "10.42.0.1"))

	if self.Contains("n1", "51.38.54.39") {
		t.Error("stale address survived a replacement; an address that stopped " +
			"being the node's would keep being filed as self")
	}
	if !self.Contains("n1", "10.42.0.1") {
		t.Error("current address lost")
	}
}

func TestSelfAddrsEmptySetRemovesNode(t *testing.T) {
	self := NewSelfAddrs()
	self.Set("n1", mustAddrs(t, "10.42.0.1"))
	self.Set("n1", nil)

	if self.Len() != 0 {
		t.Errorf("Len = %d, want 0 after an empty set", self.Len())
	}
	if self.Contains("n1", "10.42.0.1") {
		t.Error("address survived an empty replacement")
	}
}

func TestSelfAddrsUnknownInputsAreNotSelf(t *testing.T) {
	self := NewSelfAddrs()
	self.Set("n1", mustAddrs(t, "10.42.0.1"))

	for _, tc := range []struct{ node, host string }{
		{"n1", "not-an-ip"},
		{"n1", ""},
		{"", "10.42.0.1"},
		{"other", "10.42.0.1"},
	} {
		if self.Contains(tc.node, tc.host) {
			t.Errorf("Contains(%q, %q) = true, want false", tc.node, tc.host)
		}
	}
}

func TestSelfAddrsNilIsSafe(t *testing.T) {
	var self *SelfAddrs
	if self.Contains("n1", "10.42.0.1") {
		t.Error("nil SelfAddrs matched")
	}
	if self.Len() != 0 {
		t.Error("nil SelfAddrs reported nodes")
	}
	self.Set("n1", mustAddrs(t, "10.42.0.1")) // must not panic
}

func TestParseSelfAddrsSkipsMalformed(t *testing.T) {
	got := ParseSelfAddrs("10.42.0.1, garbage ,51.38.54.39,,fe80::1")
	if len(got) != 3 {
		t.Fatalf("parsed %d addresses, want 3: %v", len(got), got)
	}
	if got[0].String() != "10.42.0.1" || got[1].String() != "51.38.54.39" {
		t.Errorf("unexpected parse: %v", got)
	}
	if ParseSelfAddrs("") != nil {
		t.Error("empty header should yield nil")
	}
}

func TestSelfAddrsUnmapsV4In6(t *testing.T) {
	self := NewSelfAddrs()
	self.Set("n1", mustAddrs(t, "10.42.0.1"))

	if !self.Contains("n1", "::ffff:10.42.0.1") {
		t.Error("4-in-6 form did not match the v4 entry")
	}
}

// TestReceiverLearnsSelfAddrsFromHeader exercises the whole path: a batch
// arrives with the header and the node's own address stops being a LAN peer.
func TestReceiverLearnsSelfAddrsFromHeader(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)

	body := string(flowRecord(func(m map[string]any) {
		m["nodeName"] = "node-1"
		m["destination"] = "10.42.0.1:443"
		m["eventId"] = "flow-self-1"
	})) + "\n"

	req := httptest.NewRequest(http.MethodPost, "/v1/ingest", strings.NewReader(body))
	req.Header.Set("X-Kubelium-Node", "node-1")
	req.Header.Set("X-Kubelium-Self-Addrs", "10.42.0.1,51.38.54.39")
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusAccepted)
	}
	if !r.selfAddrs.Contains("node-1", "10.42.0.1") {
		t.Error("receiver did not learn the node's own address from the header")
	}
	if r.selfAddrs.Contains("node-1", "10.99.99.99") {
		t.Error("receiver learned an address that was not sent")
	}
}

// TestReceiverWithoutHeaderKeepsPreviousBehaviour: an older sensor that does
// not send the header must still be accepted.
func TestReceiverWithoutHeaderKeepsPreviousBehaviour(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)

	body := string(flowRecord(func(m map[string]any) {
		m["nodeName"] = "node-1"
		m["destination"] = "10.42.0.1:443"
		m["eventId"] = "flow-self-2"
	})) + "\n"

	req := httptest.NewRequest(http.MethodPost, "/v1/ingest", strings.NewReader(body))
	req.Header.Set("X-Kubelium-Node", "node-1")
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusAccepted)
	}
	if r.selfAddrs.Len() != 0 {
		t.Errorf("learned %d nodes from a batch with no header", r.selfAddrs.Len())
	}
}

// TestReceiverIgnoresSelfHeaderWithoutNodeName: without a node name there is
// nothing to key the set by, so it must not be recorded against "unknown".
func TestReceiverIgnoresSelfHeaderWithoutNodeName(t *testing.T) {
	r := NewReceiver(NewStore(Options{}), zerolog.Nop(), 0, nil, false, nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/ingest",
		strings.NewReader(string(flowRecord(nil))+"\n"))
	req.Header.Set("X-Kubelium-Self-Addrs", "10.42.0.1")
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, req)

	if r.selfAddrs.Len() != 0 {
		t.Error("recorded self addresses for a batch with no node name")
	}
}

// TestSelfNodeIsNotOverwrittenByMirror is the regression for the second half of
// this change.
//
// ResolveDest upgrades an unattributed private address to a pod or Service. A
// node's own address is NOT unattributed, so without the guard a ClusterIP or
// pod IP that happened to equal one of the node's addresses would be relabelled
// and the self node would disappear from the graph.
func TestSelfNodeIsNotOverwrittenByMirror(t *testing.T) {
	res := resolveFixture(t, func(r *Resolver) {
		// A ClusterIP that collides with the node's own address. This is the
		// shape of the regression: without the guard the self node would be
		// relabelled a Service.
		r.cache.UpsertService(kubernetes.ServiceInfo{
			Name: "colliding", Namespace: "prod", ClusterIP: "10.96.0.10",
		})
	})

	selfNode := NodeRef{Key: "host:bm-54-39/self", Kind: NodeHost, Name: "bm-54-39/self", Node: "bm-54-39"}
	got := res.ResolveDest(selfNode, "10.96.0.10", time.Now())

	if got.Kind != NodeHost {
		t.Errorf("self node was re-resolved to %q; the mirror cannot see the "+
			"node's interfaces and must not overwrite the sensor's answer", got.Kind)
	}
	if got.Key != selfNode.Key {
		t.Errorf("key changed to %q, want %q", got.Key, selfNode.Key)
	}
}

// TestLANPeerStillUpgradesToService guards against the fix being too broad: the
// guard must protect self nodes only, not disable resolution generally.
func TestLANPeerStillUpgradesToService(t *testing.T) {
	res := resolveFixture(t, func(r *Resolver) {
		r.cache.UpsertService(kubernetes.ServiceInfo{
			Name: "db", Namespace: "prod", ClusterIP: "10.96.0.10",
		})
	})

	got := res.ResolveDest(NodeRef{Kind: NodeLANPeer, Name: "10.96.0.10"}, "10.96.0.10", time.Now())

	if got.Kind != NodeService {
		t.Errorf("kind = %q, want %q; the self guard must not disable resolution",
			got.Kind, NodeService)
	}
}

// TestEphemeralRangeCollapsesClientPorts is the regression for the 1,153-edge
// fragmentation: with the node's real range (10000), client ports between 10000
// and 32767 collapse to one class instead of one edge each.
func TestEphemeralRangeCollapsesClientPorts(t *testing.T) {
	self := NewSelfAddrs()
	self.SetEphemeralFrom("node-1", 10000)

	// A port the hardcoded 32768 default would have kept as a number.
	if got := ClassifyPortInRange(1159, self.EphemeralFrom("node-1")); got != PortClass("1159") {
		t.Errorf("1159 = %q, want a named port: it is below this node's range start", got)
	}
	for _, port := range []int{10000, 21462, 32614} {
		if got := ClassifyPortInRange(port, self.EphemeralFrom("node-1")); got != PortEphemeral {
			t.Errorf("%d = %q, want %q: this node allocates client ports from 10000",
				port, got, PortEphemeral)
		}
	}

	// Without the header the default applies, which is the previous behaviour.
	if got := ClassifyPortInRange(21462, 0); got != PortClass("21462") {
		t.Errorf("no range = %q, want a named port under the default threshold", got)
	}
}

// TestEphemeralRangeIsPerNode: a node that never sent the header must not
// inherit another node's range, or its service ports would collapse.
func TestEphemeralRangeIsPerNode(t *testing.T) {
	self := NewSelfAddrs()
	self.SetEphemeralFrom("node-1", 10000)

	if got := self.EphemeralFrom("node-2"); got != 0 {
		t.Errorf("node-2 inherited %d, want 0 (unknown)", got)
	}
	if got := self.EphemeralFrom(""); got != 0 {
		t.Errorf("empty node = %d, want 0", got)
	}
	var nilSet *SelfAddrs
	if got := nilSet.EphemeralFrom("node-1"); got != 0 {
		t.Errorf("nil set = %d, want 0", got)
	}
}

func TestEphemeralRangeRejectsNonsense(t *testing.T) {
	self := NewSelfAddrs()
	self.SetEphemeralFrom("node-1", 0)
	self.SetEphemeralFrom("node-1", -5)
	self.SetEphemeralFrom("", 10000)

	if got := self.EphemeralFrom("node-1"); got != 0 {
		t.Errorf("recorded a nonsensical range %d", got)
	}
}

// TestDecodeAppliesNodeEphemeralRange proves the range reaches Decode rather
// than only being stored: the same port classifies differently per node.
func TestDecodeAppliesNodeEphemeralRange(t *testing.T) {
	self := NewSelfAddrs()
	self.SetEphemeralFrom("wide", 10000)

	obs, _, _, ok, err := DecodeWithSelf(
		flowRecord(func(r map[string]any) {
			r["destination"] = "203.0.113.5:21462"
		}), nil, self, "wide")
	if err != nil || !ok {
		t.Fatalf("decode ok=%v err=%v", ok, err)
	}
	if obs.Key.DstPort != PortEphemeral {
		t.Errorf("dst port = %q, want %q for a node whose range starts at 10000",
			obs.Key.DstPort, PortEphemeral)
	}
}

// TestNodeNameComesFromHeaderNotRecord is the regression for the bug that made
// the ephemeral-range fix look broken while its unit test passed.
//
// The sensor's flow record carries NO nodeName -- it travels as the batch
// header, because the name is a property of the batch rather than of a flow.
// DecodeWithSelf read only the record's field, so it looked up a per-node value
// under an empty key and missed every time. The original test passed because its
// fixture set nodeName on the record, which the live sensor never does.
func TestNodeNameComesFromHeaderNotRecord(t *testing.T) {
	self := NewSelfAddrs()
	self.SetEphemeralFrom("bm-54-39", 10000)

	// A record with no nodeName at all, exactly as the sensor emits it.
	obs, _, _, ok, err := DecodeWithSelf(
		flowRecord(func(r map[string]any) {
			delete(r, "nodeName")
			r["destination"] = "203.0.113.5:21462"
		}), nil, self, "bm-54-39")
	if err != nil || !ok {
		t.Fatalf("decode ok=%v err=%v", ok, err)
	}
	if obs.Key.DstPort != PortEphemeral {
		t.Errorf("dst port = %q, want %q: the header node name must be used "+
			"when the record carries none", obs.Key.DstPort, PortEphemeral)
	}
}

// TestRecordNodeNameIsFallback: a caller with no header (the Decode entry
// point) still gets the record's value.
func TestRecordNodeNameIsFallback(t *testing.T) {
	self := NewSelfAddrs()
	self.SetEphemeralFrom("from-record", 10000)

	obs, _, _, ok, err := DecodeWithSelf(
		flowRecord(func(r map[string]any) {
			r["nodeName"] = "from-record"
			r["destination"] = "203.0.113.5:21462"
		}), nil, self, "")
	if err != nil || !ok {
		t.Fatalf("decode ok=%v err=%v", ok, err)
	}
	if obs.Key.DstPort != PortEphemeral {
		t.Errorf("dst port = %q, want %q from the record fallback",
			obs.Key.DstPort, PortEphemeral)
	}
}
