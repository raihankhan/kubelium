// SPDX-License-Identifier: Apache-2.0

// Package network parses network-layer observations.
package network

import (
	"errors"
	"fmt"
	"strings"
)

// DNS parsing limits.
//
// These bound the work a single malformed or hostile packet can cause. A DNS
// message arrives from an untrusted source, so every field is validated before
// it is trusted.
const (
	// MaxNameLength is the maximum length of a DNS name in presentation form.
	MaxNameLength = 255
	// MaxLabelLength is the maximum length of a single label.
	MaxLabelLength = 63
	// MaxPointerHops bounds compression-pointer following. A pointer loop must
	// terminate rather than spin.
	MaxPointerHops = 8
	// dnsHeaderLen is the fixed size of a DNS message header.
	dnsHeaderLen = 12
	// maxQuestions is a sanity bound on the question count.
	maxQuestions = 16
)

// Errors returned by the DNS parser.
var (
	// ErrDNSTooShort means the message is shorter than a DNS header.
	ErrDNSTooShort = errors.New("dns message shorter than header")
	// ErrDNSMalformed means a field was out of range or otherwise invalid.
	ErrDNSMalformed = errors.New("malformed dns message")
	// ErrDNSPointerLoop means compression pointers did not terminate.
	ErrDNSPointerLoop = errors.New("dns compression pointer loop")
)

// Question is a parsed DNS question.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// Message is the parsed subset of a DNS message the sensor exports.
//
// Only parsed metadata is retained. The raw packet bytes are discarded after
// parsing and never exported (PLAN.md §24: no arbitrary payload capture).
type Message struct {
	// ID is the transaction identifier.
	ID uint16
	// QR is true for a response, false for a query.
	QR bool
	// OpCode is the DNS opcode.
	OpCode uint8
	// RCode is the response code; meaningful only for responses.
	RCode uint8
	// Questions are the parsed questions, bounded by maxQuestions.
	Questions []Question
	// Truncated reports that parsing stopped early for a bounded reason.
	Truncated bool
}

// Common DNS query types, for readable output.
var queryTypeNames = map[uint16]string{
	1:   "A",
	2:   "NS",
	5:   "CNAME",
	6:   "SOA",
	12:  "PTR",
	15:  "MX",
	16:  "TXT",
	28:  "AAAA",
	33:  "SRV",
	35:  "NAPTR",
	43:  "DS",
	48:  "DNSKEY",
	65:  "HTTPS",
	255: "ANY",
}

// QueryTypeName renders a query type, falling back to the numeric form.
func QueryTypeName(t uint16) string {
	if n, ok := queryTypeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

// ParseDNS parses a bounded DNS message.
//
// The input is UNTRUSTED: it came from a packet. Every offset is bounds-checked
// and every length is validated, so a truncated, malformed or hostile message
// yields an error rather than a panic or an over-read.
func ParseDNS(b []byte) (*Message, error) {
	if len(b) < dnsHeaderLen {
		return nil, ErrDNSTooShort
	}

	m := &Message{
		ID:     uint16(b[0])<<8 | uint16(b[1]),
		QR:     b[2]&0x80 != 0,
		OpCode: (b[2] >> 3) & 0x0f,
		RCode:  b[3] & 0x0f,
	}

	qdCount := int(uint16(b[4])<<8 | uint16(b[5]))

	// A question count far beyond what the message can hold is malformed. This
	// bound prevents a huge allocation driven by an attacker-controlled field.
	if qdCount > maxQuestions {
		m.Truncated = true
		qdCount = maxQuestions
	}

	off := dnsHeaderLen

	// parseErr preserves WHY parsing stopped, so a caller can distinguish a
	// compression-pointer loop from generic truncation. Swallowing it and
	// returning a generic error would lose the most useful diagnostic.
	var parseErr error

	for i := 0; i < qdCount; i++ {
		name, next, err := readName(b, off)
		if err != nil {
			// A question that cannot be parsed ends parsing, but what was
			// already read is still valid and useful.
			m.Truncated = true
			parseErr = err
			break
		}

		if next+4 > len(b) {
			m.Truncated = true
			parseErr = ErrDNSMalformed
			break
		}

		q := Question{
			Name:  name,
			Type:  uint16(b[next])<<8 | uint16(b[next+1]),
			Class: uint16(b[next+2])<<8 | uint16(b[next+3]),
		}

		m.Questions = append(m.Questions, q)
		off = next + 4
	}

	if len(m.Questions) == 0 {
		if parseErr != nil {
			return m, parseErr
		}
		return m, ErrDNSMalformed
	}

	// At least one question parsed, so the message is usable. A later question
	// that failed is reflected in Truncated, not as an error: partial metadata
	// is better than none, and the caller can see it was bounded.
	return m, nil
}

// readName reads a possibly-compressed DNS name.
//
// Compression pointers are followed with a hop bound so a self-referential or
// cyclic pointer terminates instead of spinning. Every offset is checked against
// the message length, and every label length is validated.
func readName(b []byte, off int) (string, int, error) {
	if off < 0 || off >= len(b) {
		return "", 0, ErrDNSMalformed
	}

	var (
		sb       strings.Builder
		hops     int
		cur      = off
		nextOff  = -1
		totalLen int
	)

	for {
		if cur < 0 || cur >= len(b) {
			return "", 0, ErrDNSMalformed
		}

		l := int(b[cur])

		// A compression pointer: the top two bits are set.
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(b) {
				return "", 0, ErrDNSMalformed
			}

			ptr := (l&0x3f)<<8 | int(b[cur+1])
			if ptr >= len(b) {
				return "", 0, ErrDNSMalformed
			}

			// The offset after the pointer is only meaningful the FIRST time a
			// pointer is followed; subsequent hops must not overwrite it.
			if nextOff < 0 {
				nextOff = cur + 2
			}

			hops++
			if hops > MaxPointerHops {
				return "", 0, ErrDNSPointerLoop
			}

			cur = ptr
			continue
		}

		// The reserved label types (0x40, 0x80) are not valid in a question.
		if l&0xC0 != 0 {
			return "", 0, ErrDNSMalformed
		}

		// End of name.
		if l == 0 {
			if nextOff < 0 {
				nextOff = cur + 1
			}
			return sb.String(), nextOff, nil
		}

		if l > MaxLabelLength {
			return "", 0, ErrDNSMalformed
		}

		if cur+1+l > len(b) {
			return "", 0, ErrDNSMalformed
		}

		totalLen += l + 1
		if totalLen > MaxNameLength {
			return "", 0, ErrDNSMalformed
		}

		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(b[cur+1 : cur+1+l])

		cur += 1 + l
	}
}

// QName returns the first question's name, or an empty string.
func (m *Message) QName() string {
	if m == nil || len(m.Questions) == 0 {
		return ""
	}
	return m.Questions[0].Name
}

// QType returns the first question's type.
func (m *Message) QType() uint16 {
	if m == nil || len(m.Questions) == 0 {
		return 0
	}
	return m.Questions[0].Type
}
