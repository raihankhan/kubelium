// SPDX-License-Identifier: Apache-2.0

package events

import (
	"encoding/binary"
	"net"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEventSizeMatchesABI pins the Go decoder's assumed record size against the
// kernel ABI.
//
// The size was MEASURED on linux/arm64 and linux/amd64 (identical), not
// assumed. If bpf/events.h changes without this constant being updated, the
// _Static_assert on the C side fails the BPF build, and this test fails the Go
// build. Both must move together.
func TestEventSizeMatchesABI(t *testing.T) {
	require.Equal(t, 272, EventSize,
		"EventSize must equal sizeof(struct kubelium_event) in bpf/events.h")

	// The union must fit within the record, with the trailing reserved[] slack.
	require.Equal(t, 144, dataLen, "union size changed")
	require.Equal(t, offData+dataLen+4, EventSize,
		"offset of data union + union size + reserved must equal EventSize")
}

// TestFieldOffsetsAreMonotonic guards against a field being reordered in a way
// that would silently overlap another field.
func TestFieldOffsetsAreMonotonic(t *testing.T) {
	offsets := []struct {
		name string
		off  int
	}{
		{"ktime_ns", offKtimeNS},
		{"cookie", offCookie},
		{"cgroup_id", offCgroupID},
		{"start_boottime", offStartBoottime},
		{"event_type", offEventType},
		{"pid", offPID},
		{"tgid", offTGID},
		{"ppid", offPPID},
		{"uid", offUID},
		{"gid", offGID},
		{"netns_inum", offNetnsInum},
		{"old_state", offOldState},
		{"new_state", offNewState},
		{"retval", offRetval},
		{"flags", offFlags},
		{"family", offFamily},
		{"sport", offSport},
		{"dport", offDport},
		{"dns_payload_len", offDNSPayloadLen},
		{"protocol", offProtocol},
		{"saddr", offSaddr},
		{"daddr", offDaddr},
		{"data", offData},
	}

	for i := 1; i < len(offsets); i++ {
		require.Greater(t, offsets[i].off, offsets[i-1].off,
			"field %s must come after %s", offsets[i].name, offsets[i-1].name)
	}
}

// buildRecord produces a synthetic kernel event with the given fields, using
// the same offsets the decoder reads. This is the cross-check that the decoder
// and the ABI agree.
func buildRecord(t *testing.T, typ EventType, mutate func([]byte)) []byte {
	t.Helper()
	raw := make([]byte, EventSize)
	le := binary.LittleEndian
	le.PutUint32(raw[offEventType:], uint32(typ))
	if mutate != nil {
		mutate(raw)
	}
	return raw
}

func TestDecodeRejectsShortRecord(t *testing.T) {
	d := NewDecoder()

	for _, n := range []int{0, 1, 100, EventSize - 1} {
		_, err := d.Decode(make([]byte, n))
		require.Error(t, err, "a %d-byte record must be rejected", n)
	}

	require.Equal(t, uint64(4), d.Rejected, "every short record must be counted")
}

func TestDecodeRejectsUnknownEventType(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, 0, nil)
	binary.LittleEndian.PutUint32(raw[offEventType:], 999)

	_, err := d.Decode(raw)
	require.Error(t, err)
	require.Equal(t, uint64(1), d.UnknownType,
		"an unknown event type must be counted so an ABI skew is visible")
}

// TestDecodePortsAreHostOrder documents and pins the byte-order contract.
//
// The kernel normalises every port to HOST order before storing it, because the
// underlying fields disagree: skc_dport is network order while skc_num and the
// tracepoint args are host order (docs/IMPLEMENTATION_PLAN.md §2.2).
//
// This test exists because applying bpf_ntohs() to a tracepoint port was
// observed to silently produce 11033 instead of 6443. The decoder must NOT
// perform any conversion: a value written by the kernel is used verbatim.
func TestDecodePortsAreHostOrder(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventTCPConnect, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint16(b[offFamily:], AFInet)
		le.PutUint16(b[offDport:], 5432) // host order, as the kernel writes it
		le.PutUint16(b[offSport:], 0)    // unknown at connect time
		le.PutUint32(b[offFlags:], FlagHasDest)
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)
	require.Equal(t, uint16(5432), e.Tuple.Dest.Port,
		"ports must be read verbatim; the kernel already normalised them to host order")
	require.Equal(t, uint16(0), e.Tuple.Source.Port)
}

// TestDecodeConnectHasNoSourcePort pins the verified finding that the source
// port is unknown at connect time, because the sock fields are empty at fentry
// (docs/IMPLEMENTATION_PLAN.md §2.3).
func TestDecodeConnectHasNoSourcePort(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventTCPConnect, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint16(b[offFamily:], AFInet)
		le.PutUint16(b[offDport:], 443)
		le.PutUint16(b[offSport:], 0)
		// The kernel sets HAS_DEST but not HAS_SRC at connect time: the
		// destination comes from the uaddr argument, while the source port is
		// not yet assigned.
		le.PutUint32(b[offFlags:], FlagHasDest)
		copy(b[offDaddr:], []byte{10, 244, 2, 20})
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)

	assert.Equal(t, uint16(443), e.Tuple.Dest.Port)
	assert.Equal(t, uint16(0), e.Tuple.Source.Port,
		"source port must be absent at connect; it is captured at ESTABLISHED")
	assert.True(t, e.Tuple.Source.IsZero(), "source endpoint must report as empty")
	assert.True(t, e.Tuple.Source.IsUnspecified(),
		"an absent source address is unspecified")
	assert.False(t, e.Tuple.Dest.IsUnspecified(), "destination is a real peer")
	assert.Equal(t, net.IPv4(10, 244, 2, 20).To4(), e.Tuple.Dest.IP.To4())
}

func TestDecodeIPv6(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventTCPConnect, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint16(b[offFamily:], AFInet6)
		le.PutUint16(b[offDport:], 8443)
		le.PutUint32(b[offFlags:], FlagHasDest)
		copy(b[offDaddr:], net.ParseIP("2001:db8::1").To16())
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)
	assert.Equal(t, AFInet6, e.Tuple.Family)
	assert.Equal(t, "2001:db8::1", e.Tuple.Dest.IP.String())
	assert.Equal(t, uint16(8443), e.Tuple.Dest.Port)
}

func TestDecodeProcessExec(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventProcExec, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint32(b[offPID:], 18422)
		le.PutUint64(b[offStartBoottime:], 2960837837556)
		copy(b[offDataComm:], "python3")
		copy(b[offDataFilename:], "/usr/bin/python3")
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)

	assert.Equal(t, EventProcExec, e.Type)
	assert.Equal(t, uint32(18422), e.PID)
	assert.Equal(t, "python3", e.Comm)
	assert.Equal(t, "/usr/bin/python3", e.Filename)
	assert.Equal(t, uint64(2960837837556), e.StartBoot)
}

// TestDecodeUnterminatedStringIsBounded ensures an unterminated string field
// cannot cause a read past the field boundary.
func TestDecodeUnterminatedStringIsBounded(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventProcExec, func(b []byte) {
		// Fill the filename field with non-zero bytes: no NUL terminator.
		for i := 0; i < filenameLen; i++ {
			b[offDataFilename+i] = 'A'
		}
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)
	assert.Len(t, e.Filename, filenameLen,
		"an unterminated string must be truncated at the field boundary")
}

// TestDecodeDNSBoundedPayload ensures the DNS payload cannot exceed its
// declared bound even if the length field claims more.
func TestDecodeDNSBoundedPayload(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventDNS, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint16(b[offDNSPayloadLen:], 65535) // claims far more than exists
		for i := 0; i < dnsRawLen; i++ {
			b[offDataDNSRaw+i] = byte(i)
		}
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)
	require.LessOrEqual(t, len(e.DNSPayload), dnsRawLen,
		"DNS payload must be clamped to the declared field size")
}

// TestDecodeDNSZeroLength ensures a zero-length DNS payload yields no slice
// rather than an empty-but-allocated one.
func TestDecodeDNSZeroLength(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventDNS, func(b []byte) {
		binary.LittleEndian.PutUint16(b[offDNSPayloadLen:], 0)
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)
	assert.Empty(t, e.DNSPayload)
}

// TestDecodeDoesNotAliasRecord ensures the decoded DNS payload is a copy: the
// ring-buffer reader may reuse its backing array for the next record.
func TestDecodeDoesNotAliasRecord(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventDNS, func(b []byte) {
		binary.LittleEndian.PutUint16(b[offDNSPayloadLen:], 16)
		for i := 0; i < 16; i++ {
			b[offDataDNSRaw+i] = 0xAA
		}
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)
	require.Len(t, e.DNSPayload, 16)

	// Mutate the source record; the decoded payload must be unaffected.
	for i := 0; i < 16; i++ {
		raw[offDataDNSRaw+i] = 0x00
	}
	assert.Equal(t, byte(0xAA), e.DNSPayload[0],
		"decoded payload must not alias the ring-buffer record")
}

// TestDecodeUnknownFamilyIsTolerated ensures an unrecognised address family
// does not reject an otherwise useful event.
func TestDecodeUnknownFamilyIsTolerated(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventTCPConnect, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint16(b[offFamily:], 999)
		le.PutUint32(b[offFlags:], FlagHasDest)
	})

	e, err := d.Decode(raw)
	require.NoError(t, err, "an unknown family must not reject the event")
	assert.Empty(t, e.Tuple.Dest.IP, "no address can be derived for an unknown family")
	assert.Equal(t, uint64(0), d.Rejected, "no record was rejected")
}

func TestEventTypeStrings(t *testing.T) {
	require.Equal(t, "tcp.connect", EventTCPConnect.String())
	require.Equal(t, "tcp.accept", EventTCPAccept.String())
	require.Equal(t, "tcp.state", EventTCPState.String())
	require.Equal(t, "process.exec", EventProcExec.String())
	require.Equal(t, "process.exit", EventProcExit.String())
	require.Equal(t, "process.fork", EventProcFork.String())
	require.Equal(t, "udp.send", EventUDPSend.String())
	require.Equal(t, "dns.query", EventDNS.String())
	require.Contains(t, EventType(99).String(), "unknown")
}

func TestTCPStateValidity(t *testing.T) {
	for s := TCPEstablished; s <= TCPNewSynRecv; s++ {
		assert.True(t, s.Valid(), "state %d must be valid", s)
		assert.NotContains(t, s.String(), "UNKNOWN")
	}
	assert.False(t, TCPState(0).Valid())
	assert.False(t, TCPState(99).Valid())
	assert.Contains(t, TCPState(99).String(), "UNKNOWN")
}

func TestEndpointString(t *testing.T) {
	assert.Equal(t, "10.0.0.1:443", Endpoint{IP: net.ParseIP("10.0.0.1"), Port: 443}.String())
	assert.Equal(t, ":0", Endpoint{}.String())
}

// TestEndpointStringBracketsIPv6 is a regression test for a bug found on a real
// k3s cluster.
//
// A bare IPv6 address already contains colons, so emitting `addr:port` is
// ambiguous. The downstream parser could not tell where the address ended and
// passed the whole string through as the IP, producing nodes labelled
// `2a00:::443` -- the port masquerading as part of the address.
func TestEndpointStringBracketsIPv6(t *testing.T) {
	cases := []struct {
		ip   string
		port uint16
		want string
	}{
		{"2001:db8::1", 443, "[2001:db8::1]:443"},
		{"::", 10238, "[::]:10238"},
		{"2a00:1450:4001:80f::200e", 443, "[2a00:1450:4001:80f::200e]:443"},
		// An IPv4-mapped IPv6 address is rendered as the IPv4 it really is.
		{"::ffff:10.0.0.1", 8080, "10.0.0.1:8080"},
	}

	for _, c := range cases {
		got := Endpoint{IP: net.ParseIP(c.ip), Port: c.port}.String()
		assert.Equal(t, c.want, got, "ip=%s port=%d", c.ip, c.port)

		// The contract that matters: a consumer must be able to split it back
		// into the same address and the same port.
		host, portStr, err := net.SplitHostPort(got)
		require.NoError(t, err, "must be parseable by net.SplitHostPort: %s", got)

		port, perr := strconv.ParseUint(portStr, 10, 16)
		require.NoError(t, perr)
		assert.Equal(t, c.port, uint16(port), "port round trip")

		assert.True(t, net.ParseIP(c.ip).Equal(net.ParseIP(host)),
			"address round trip changed it: %s -> %s", c.ip, host)
	}
}

// TestUnspecifiedDestinationIsRealObservation pins a verified finding: a
// connect to the unspecified address is a genuine observation, not a decoding
// failure.
//
// A test program connecting to 0.0.0.0:19991 produced exactly 0.0.0.0 in the
// kernel correlation map, and 0.0.0.0 entries appear in a busy cluster from
// kube-proxy / health-check style connects. Callers must not discard them as
// "destination missing", but they are also not a routable peer.
func TestUnspecifiedDestinationIsRealObservation(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventTCPConnect, func(b []byte) {
		le := binary.LittleEndian
		le.PutUint16(b[offFamily:], AFInet)
		le.PutUint16(b[offDport:], 19991)
		le.PutUint32(b[offFlags:], FlagHasDest)
		copy(b[offDaddr:], []byte{0, 0, 0, 0})
	})

	e, err := d.Decode(raw)
	require.NoError(t, err, "an unspecified destination must not be rejected")
	require.Equal(t, uint16(19991), e.Tuple.Dest.Port)
	require.True(t, e.Tuple.Dest.IsUnspecified(),
		"0.0.0.0 must be reported as unspecified")
	require.False(t, e.Tuple.Dest.IsZero(),
		"0.0.0.0:19991 is a real observation, not an empty endpoint")
}

// TestFieldOffsetsMatchABI pins EVERY decoder offset against the measured
// struct layout.
//
// These offsets were originally derived by hand arithmetic, and one was wrong:
// dns_payload_len was computed as 84 but the real offset is 82. The result was
// that every DNS payload read as empty while the kernel was writing it
// correctly — a silent data loss that no test caught, because the event still
// decoded and still had a valid type.
//
// If bpf/events.h changes, this test must be updated from a fresh offsetof()
// dump rather than by reasoning about it.
func TestFieldOffsetsMatchABI(t *testing.T) {
	// Measured with gcc offsetof() on linux/arm64 and linux/amd64 (identical).
	want := map[string]int{
		"ktime_ns":        0,
		"cookie":          8,
		"cgroup_id":       16,
		"start_boottime":  24,
		"event_type":      32,
		"pid":             36,
		"tgid":            40,
		"ppid":            44,
		"uid":             48,
		"gid":             52,
		"netns_inum":      56,
		"old_state":       60,
		"new_state":       64,
		"retval":          68,
		"flags":           72,
		"family":          76,
		"sport":           78,
		"dport":           80,
		"dns_payload_len": 82,
		"protocol":        88,
		"saddr":           92,
		"daddr":           108,
		"data":            124,
	}

	got := map[string]int{
		"ktime_ns":        offKtimeNS,
		"cookie":          offCookie,
		"cgroup_id":       offCgroupID,
		"start_boottime":  offStartBoottime,
		"event_type":      offEventType,
		"pid":             offPID,
		"tgid":            offTGID,
		"ppid":            offPPID,
		"uid":             offUID,
		"gid":             offGID,
		"netns_inum":      offNetnsInum,
		"old_state":       offOldState,
		"new_state":       offNewState,
		"retval":          offRetval,
		"flags":           offFlags,
		"family":          offFamily,
		"sport":           offSport,
		"dport":           offDport,
		"dns_payload_len": offDNSPayloadLen,
		"protocol":        offProtocol,
		"saddr":           offSaddr,
		"daddr":           offDaddr,
		"data":            offData,
	}

	require.Len(t, got, len(want), "offset table is incomplete")

	for name, wantOff := range want {
		gotOff, ok := got[name]
		require.True(t, ok, "missing offset for %s", name)
		assert.Equal(t, wantOff, gotOff,
			"offset for %s must match the measured ABI (verify with offsetof(), not arithmetic)", name)
	}
}

// TestDNSPayloadLengthIsReadFromCorrectOffset is the specific regression guard
// for the off-by-two that silently dropped every DNS payload.
func TestDNSPayloadLengthIsReadFromCorrectOffset(t *testing.T) {
	d := NewDecoder()

	raw := buildRecord(t, EventDNS, func(b []byte) {
		le := binary.LittleEndian
		// Write a length at the CORRECT offset, 82.
		le.PutUint16(b[82:84], 32)

		// Place recognisable bytes at the payload offset.
		for i := 0; i < 32; i++ {
			b[offDataDNSRaw+i] = byte(0xA0 + i%16)
		}
	})

	e, err := d.Decode(raw)
	require.NoError(t, err)

	require.Len(t, e.DNSPayload, 32,
		"the DNS payload length must be read from offset 82; reading 84 yields 0 and "+
			"silently drops every DNS payload")
	assert.Equal(t, byte(0xA0), e.DNSPayload[0])
}
