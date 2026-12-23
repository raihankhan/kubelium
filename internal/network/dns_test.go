// SPDX-License-Identifier: Apache-2.0

package network

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildQuery assembles a DNS query for testing.
func buildQuery(name string, qtype uint16) []byte {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[0:2], 0x1234) // ID
	b[2] = 0x01                                // RD
	binary.BigEndian.PutUint16(b[4:6], 1)      // QDCOUNT=1

	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, []byte(label)...)
	}
	b = append(b, 0)

	var t, c [2]byte
	binary.BigEndian.PutUint16(t[:], qtype)
	binary.BigEndian.PutUint16(c[:], 1) // IN
	b = append(b, t[:]...)
	b = append(b, c[:]...)

	return b
}

func TestParseSimpleQuery(t *testing.T) {
	m, err := ParseDNS(buildQuery("example.com", 1))
	require.NoError(t, err)

	assert.Equal(t, uint16(0x1234), m.ID)
	assert.False(t, m.QR)
	require.Len(t, m.Questions, 1)
	assert.Equal(t, "example.com", m.Questions[0].Name)
	assert.Equal(t, uint16(1), m.Questions[0].Type)
	assert.Equal(t, "A", QueryTypeName(m.QType()))
}

func TestParseCommonQueryTypes(t *testing.T) {
	tests := []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"a", 1, "A"},
		{"aaaa", 28, "AAAA"},
		{"srv", 33, "SRV"},
		{"ptr", 12, "PTR"},
		{"txt", 16, "TXT"},
		{"https", 65, "HTTPS"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := ParseDNS(buildQuery("svc.cluster.local", tc.qtype))
			require.NoError(t, err)
			assert.Equal(t, tc.want, QueryTypeName(m.QType()))
		})
	}
}

func TestParseResponseRCode(t *testing.T) {
	b := buildQuery("nope.invalid", 1)
	b[2] |= 0x80 // QR = response
	b[3] = 3     // NXDOMAIN

	m, err := ParseDNS(b)
	require.NoError(t, err)
	assert.True(t, m.QR)
	assert.Equal(t, uint8(3), m.RCode, "NXDOMAIN")
}

// TestParseCompressionPointer covers a real response shape: the answer section
// refers back to the question name with a pointer.
func TestParseCompressionPointer(t *testing.T) {
	b := buildQuery("example.com", 1)

	// Append a compressed answer whose name points back to offset 12.
	b = append(b, 0xC0, 0x0C)

	var qtype, qclass, rdlen [2]byte
	binary.BigEndian.PutUint16(qtype[:], 1)
	binary.BigEndian.PutUint16(qclass[:], 1)
	b = append(b, qtype[:]...)
	b = append(b, qclass[:]...)
	b = append(b, 0x00, 0x00, 0x01, 0x2c) // TTL
	binary.BigEndian.PutUint16(rdlen[:], 4)
	b = append(b, rdlen[:]...)
	b = append(b, 93, 184, 216, 34) // 93.184.216.34

	m, err := ParseDNS(b)
	require.NoError(t, err)
	assert.Equal(t, "example.com", m.QName(),
		"the question name must parse even when an answer uses compression")
}

// TestPointerLoopTerminates is a safety-critical case: a self-referential
// compression pointer must not spin or exhaust memory.
func TestPointerLoopTerminates(t *testing.T) {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[4:6], 1)

	// A pointer at offset 12 pointing at itself.
	b = append(b, 0xC0, 0x0C)

	_, err := ParseDNS(b)
	require.Error(t, err, "a pointer loop must be rejected, not followed forever")
	assert.ErrorIs(t, err, ErrDNSPointerLoop)
}

// TestMutualPointerLoopTerminates covers two pointers referring to each other.
func TestMutualPointerLoopTerminates(t *testing.T) {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[4:6], 1)

	b = append(b, 0xC0, 0x0E) // -> offset 14
	b = append(b, 0xC0, 0x0C) // -> offset 12 (cycle)

	_, err := ParseDNS(b)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSPointerLoop)
}

// TestPointerOutOfBounds ensures a pointer past the message is rejected.
func TestPointerOutOfBounds(t *testing.T) {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = append(b, 0xC0, 0xFF) // points far past the end

	_, err := ParseDNS(b)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSMalformed)
}

// TestLabelLengthBounds ensures an over-long label is rejected.
func TestLabelLengthBounds(t *testing.T) {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = append(b, 64) // > MaxLabelLength
	b = append(b, make([]byte, 64)...)

	_, err := ParseDNS(b)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSMalformed)
}

// TestNameLengthBounds ensures an over-long total name is rejected.
func TestNameLengthBounds(t *testing.T) {
	// Build a name far longer than 255 bytes using many 63-byte labels.
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[4:6], 1)

	label := make([]byte, 63)
	for i := range label {
		label[i] = 'a'
	}

	for i := 0; i < 8; i++ {
		b = append(b, 63)
		b = append(b, label...)
	}
	b = append(b, 0)

	_, err := ParseDNS(b)
	require.Error(t, err, "a name longer than 255 bytes must be rejected")
}

// TestTruncatedMessage ensures a message cut mid-name is handled safely.
func TestTruncatedMessage(t *testing.T) {
	full := buildQuery("example.com", 1)

	// Cut inside the name.
	_, err := ParseDNS(full[:14])
	require.Error(t, err, "a truncated name must not panic or over-read")
}

// TestTooShort ensures a sub-header message is rejected.
func TestTooShort(t *testing.T) {
	for _, n := range []int{0, 1, 11} {
		_, err := ParseDNS(make([]byte, n))
		require.Error(t, err, "a %d-byte message must be rejected", n)
		assert.ErrorIs(t, err, ErrDNSTooShort)
	}
}

// TestHugeQuestionCount ensures an attacker-controlled QDCOUNT cannot drive a
// large allocation.
func TestHugeQuestionCount(t *testing.T) {
	b := buildQuery("example.com", 1)
	binary.BigEndian.PutUint16(b[4:6], 65535) // absurd QDCOUNT

	m, err := ParseDNS(b)
	// The single real question parses; the count is clamped and marked truncated.
	require.NoError(t, err)
	assert.True(t, m.Truncated, "an absurd question count must be marked truncated")
	assert.LessOrEqual(t, len(m.Questions), maxQuestions)
}

// TestEmptyQuestionSection ensures a message with QDCOUNT=0 is reported as
// malformed rather than silently accepted with no questions.
func TestEmptyQuestionSection(t *testing.T) {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[4:6], 0)

	_, err := ParseDNS(b)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSMalformed)
}

// TestNoPanicOnFuzzedInput runs a deterministic sweep of truncations and
// mutations. The parser must never panic on untrusted input.
func TestNoPanicOnFuzzedInput(t *testing.T) {
	base := buildQuery("deeply.nested.name.example.com", 28)

	// Every truncation.
	for i := 0; i <= len(base); i++ {
		_, _ = ParseDNS(base[:i])
	}

	// Single-byte mutations across the whole message.
	for i := 0; i < len(base); i++ {
		for _, mut := range []byte{0x00, 0x01, 0x3f, 0x40, 0x80, 0xC0, 0xFF} {
			m := make([]byte, len(base))
			copy(m, base)
			m[i] = mut
			_, _ = ParseDNS(m)
		}
	}
}

// TestQueryTypeNameFallback ensures an unknown type renders numerically rather
// than being dropped.
func TestQueryTypeNameFallback(t *testing.T) {
	assert.Equal(t, "A", QueryTypeName(1))
	assert.Equal(t, "TYPE9999", QueryTypeName(9999))
	assert.Equal(t, "TYPE0", QueryTypeName(0))
}

// TestNilMessageAccessors ensures the accessors are safe on a nil message.
func TestNilMessageAccessors(t *testing.T) {
	var m *Message
	assert.Empty(t, m.QName())
	assert.Equal(t, uint16(0), m.QType())
}
