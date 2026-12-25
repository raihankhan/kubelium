// SPDX-License-Identifier: Apache-2.0

package events

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// EventSize is sizeof(struct kubelium_event) in bpf/events.h.
//
// MEASURED, not assumed: verified identical on linux/arm64 and linux/amd64 by
// compiling an offset dump with gcc on both architectures. Guarded by
// _Static_assert on the C side and TestEventSize here.
const EventSize = 272

// Field offsets within struct kubelium_event.
//
// These are MEASURED from the compiled struct with offsetof(), not derived by
// hand. An earlier version computed dns_payload_len as 84 by arithmetic; the
// real offset is 82, and the error made every DNS payload read as empty while
// the kernel was writing it correctly. TestFieldOffsetsMatchABI pins every
// offset below against offsetof(), so a hand-arithmetic slip cannot recur.
//
// The decoder reads by explicit offset with encoding/binary rather than by
// unsafe struct casting, so a layout change fails loudly in a test instead of
// silently misreading fields.
const (
	offKtimeNS       = 0
	offCookie        = 8
	offCgroupID      = 16
	offStartBoottime = 24
	offEventType     = 32
	offPID           = 36
	offTGID          = 40
	offPPID          = 44
	offUID           = 48
	offGID           = 52
	offNetnsInum     = 56
	offOldState      = 60
	offNewState      = 64
	offRetval        = 68
	offFlags         = 72
	offFamily        = 76
	offSport         = 78
	offDport         = 80
	offDNSPayloadLen = 82
	offProtocol      = 88
	offSaddr         = 92
	offDaddr         = 108
	offData          = 124

	// Offsets within the type-specific union.
	offDataComm     = offData
	offDataFilename = offData + commLen
	offDataDNSRaw   = offData + commLen

	commLen     = 16
	filenameLen = 128
	dnsRawLen   = 128
	dataLen     = 144
)

// ErrShortRecord indicates a ring-buffer record shorter than the ABI size.
//
// A short record means the kernel and userspace disagree about the ABI, which
// is a bug to be surfaced, not a condition to be tolerated.
var ErrShortRecord = errors.New("kernel event shorter than ABI size")

// DecodeError describes why a record was rejected.
type DecodeError struct {
	Reason string
	Field  string
}

func (e *DecodeError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("decode kernel event: %s (field %s)", e.Reason, e.Field)
	}
	return "decode kernel event: " + e.Reason
}

// Decoder decodes ring-buffer records into KernelEvent values.
//
// It tracks how many records were rejected so the agent can report malformed
// input rather than silently dropping it (PLAN.md §23).
type Decoder struct {
	// Rejected counts records that failed to decode.
	Rejected uint64
	// UnknownType counts records whose event_type is not recognised. These are
	// a signal that the kernel object is newer than this userspace.
	UnknownType uint64
}

// NewDecoder returns a ready decoder.
func NewDecoder() *Decoder { return &Decoder{} }

// Decode parses one ring-buffer record.
//
// The record is treated as untrusted: the length is checked first, every read
// is a fixed-size read at a fixed offset, and strings are NUL-truncated within
// their declared bounds.
func (d *Decoder) Decode(raw []byte) (*KernelEvent, error) {
	if len(raw) < EventSize {
		d.Rejected++
		return nil, &DecodeError{
			Reason: fmt.Sprintf("got %d bytes, want %d", len(raw), EventSize),
		}
	}

	le := binary.LittleEndian

	e := &KernelEvent{
		KtimeNS:   le.Uint64(raw[offKtimeNS : offKtimeNS+8]),
		Cookie:    le.Uint64(raw[offCookie : offCookie+8]),
		CgroupID:  le.Uint64(raw[offCgroupID : offCgroupID+8]),
		StartBoot: le.Uint64(raw[offStartBoottime : offStartBoottime+8]),

		PID:       le.Uint32(raw[offPID : offPID+4]),
		TGID:      le.Uint32(raw[offTGID : offTGID+4]),
		PPID:      le.Uint32(raw[offPPID : offPPID+4]),
		UID:       le.Uint32(raw[offUID : offUID+4]),
		GID:       le.Uint32(raw[offGID : offGID+4]),
		NetnsInum: le.Uint32(raw[offNetnsInum : offNetnsInum+4]),
		OldState:  TCPState(le.Uint32(raw[offOldState : offOldState+4])),
		NewState:  TCPState(le.Uint32(raw[offNewState : offNewState+4])),
		Retval:    int32(le.Uint32(raw[offRetval : offRetval+4])),
		Flags:     le.Uint32(raw[offFlags : offFlags+4]),

		Tuple: NetworkTuple{
			Family:   le.Uint16(raw[offFamily : offFamily+2]),
			Protocol: raw[offProtocol],
			Source: Endpoint{
				Port: le.Uint16(raw[offSport : offSport+2]),
			},
			Dest: Endpoint{
				Port: le.Uint16(raw[offDport : offDport+2]),
			},
		},
	}

	e.Type = EventType(le.Uint32(raw[offEventType : offEventType+4]))
	if !e.Type.Valid() {
		// An unrecognised type is counted and rejected. Decoding the union for
		// an unknown type would be guesswork, and the payload would be
		// meaningless.
		d.Rejected++
		d.UnknownType++
		return nil, &DecodeError{
			Reason: fmt.Sprintf("unknown event type %d", uint32(e.Type)),
			Field:  "event_type",
		}
	}

	// Addresses are stored in network byte order in a 16-byte field; IPv4 uses
	// the first 4 bytes.
	//
	// Whether an endpoint is populated is decided by the KUBELIUM_FLAG_HAS_*
	// flags, NOT by testing for zero bytes. The two cases must stay distinct:
	//
	//   - At fentry/tcp_v4_connect the source is genuinely unknown (the sock
	//     fields are empty and the source port is unassigned — §2.3), so the
	//     kernel does not set FlagHasSrc and the source endpoint stays empty.
	//   - A destination of 0.0.0.0 or :: is a REAL observation, verified with a
	//     test program connecting to 0.0.0.0:19991. FlagHasDest is set and the
	//     address must be preserved, not discarded as "missing".
	//
	// Sniffing for all-zero bytes would conflate these and silently drop real
	// unspecified-address destinations.
	switch e.Tuple.Family {
	case AFInet:
		if e.Flags&FlagHasSrc != 0 {
			e.Tuple.Source.IP = net.IP(append([]byte(nil), raw[offSaddr:offSaddr+4]...))
		}
		if e.Flags&FlagHasDest != 0 {
			e.Tuple.Dest.IP = net.IP(append([]byte(nil), raw[offDaddr:offDaddr+4]...))
		}
	case AFInet6:
		if e.Flags&FlagHasSrc != 0 {
			e.Tuple.Source.IP = net.IP(append([]byte(nil), raw[offSaddr:offSaddr+16]...))
		}
		if e.Flags&FlagHasDest != 0 {
			e.Tuple.Dest.IP = net.IP(append([]byte(nil), raw[offDaddr:offDaddr+16]...))
		}
	default:
		// An unknown family carries no usable address. The event is still
		// useful for its identity fields, so it is not rejected.
	}

	// Only decode the union member that matches the event type. Reading the
	// wrong member would interpret unrelated bytes as a string.
	switch e.Type {
	case EventProcExec, EventProcExit, EventProcFork:
		e.Comm = cString(raw[offDataComm : offDataComm+commLen])
		e.Filename = cString(raw[offDataFilename : offDataFilename+filenameLen])

	case EventDNS:
		e.Comm = cString(raw[offDataComm : offDataComm+commLen])

		n := int(le.Uint16(raw[offDNSPayloadLen : offDNSPayloadLen+2]))
		if n > dnsRawLen {
			n = dnsRawLen
		}
		if n > 0 {
			// Copy rather than alias the ring-buffer record: the reader may
			// reuse the underlying buffer.
			e.DNSPayload = append([]byte(nil), raw[offDataDNSRaw:offDataDNSRaw+n]...)
		}

	default:
		// Network events may still carry a comm field written by the kernel.
		e.Comm = cString(raw[offDataComm : offDataComm+commLen])
	}

	return e, nil
}

// cString extracts a NUL-terminated string from a fixed-size field.
//
// The field is bounded, so an unterminated value is truncated at the field
// boundary rather than read past it. The result is still untrusted input and
// must be treated as such by callers.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
