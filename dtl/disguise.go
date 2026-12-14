package dtl

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Region is a byte range of a template that may be replaced with random data.
type Region struct {
	Offset int
	Length int
}

// Disguise defines the outer protocol framing of DTL packets. Implementations
// must produce structurally valid packets of the mimicked protocol so a DPI
// engine classifies the flow as that protocol rather than "unknown".
type Disguise interface {
	Name() string
	// DefaultPortRange is the destination port range the real protocol uses.
	DefaultPortRange() (uint16, uint16)
	// HeaderLen returns the outer framing size for the given form.
	HeaderLen(init bool) int
	// MinSessionInitSize is the smallest datagram allowed for the first packet
	// of a flow (for example, QUIC Initial must be at least 1200 bytes).
	MinSessionInitSize() int
	// BuildSessionInit builds the outer framing for the first packet of a flow.
	BuildSessionInit(r io.Reader, total int) ([]byte, error)
	// WrapData builds the outer framing for a continuation packet.
	WrapData(r io.Reader, total int) ([]byte, error)
	// UnwrapData returns the outer framing length of pkt, if plausible.
	UnwrapData(pkt []byte) (outerLen int, ok bool)
	// BuildProbeReply answers an active probe with a plausible response.
	BuildProbeReply(probe []byte) []byte
}

func readRandom(r io.Reader, dst []byte) error {
	_, err := io.ReadFull(r, dst)
	return err
}

// quicVarint encodes v as a 2-byte QUIC variable-length integer.
func quicVarint(v uint16) [2]byte {
	return [2]byte{byte(v>>8) | 0x40, byte(v)}
}

// parseQuicVarint decodes 1, 2, 4 or 8 byte QUIC varints.
func parseQuicVarint(b []byte) (val uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] >> 6 {
	case 0:
		return uint64(b[0] & 0x3f), 1, true
	case 1:
		if len(b) < 2 {
			return 0, 0, false
		}
		return uint64(binary.BigEndian.Uint16(b)) & 0x3fff, 2, true
	case 2:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(binary.BigEndian.Uint32(b)) & 0x3fffffff, 4, true
	default:
		if len(b) < 8 {
			return 0, 0, false
		}
		return binary.BigEndian.Uint64(b) & 0x3fffffffffffffff, 8, true
	}
}

// --- QUIC -------------------------------------------------------------------

const (
	quicVersion1       = 0x00000001
	quicInitFixedLen   = 1 + 4 + 1 + 8 + 1 + 4 + 1 // first byte, version, DCID, SCID, token length
	quicInitHeaderLen  = quicInitFixedLen + 2 + 4  // + length varint + packet number
	quicShortHeaderLen = 1 + 8 + 4                 // first byte, DCID, packet number
	quicMinInitial     = 1200
)

type quicDisguise struct{}

func (quicDisguise) Name() string                       { return "quic" }
func (quicDisguise) DefaultPortRange() (uint16, uint16) { return 443, 443 }
func (quicDisguise) HeaderLen(init bool) int {
	if init {
		return quicInitHeaderLen
	}
	return quicShortHeaderLen
}
func (quicDisguise) MinSessionInitSize() int { return quicMinInitial }

// BuildSessionInit builds a QUIC v1 Long Header Initial packet:
// first byte, version, DCID, SCID, token length 0, Length, packet number.
func (quicDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	h := make([]byte, quicInitHeaderLen)
	h[0] = 0xc3 // long header, fixed bit, Initial, 4-byte packet number
	binary.BigEndian.PutUint32(h[1:5], quicVersion1)
	h[5] = 8
	if err := readRandom(r, h[6:14]); err != nil {
		return nil, err
	}
	h[14] = 4
	if err := readRandom(r, h[15:19]); err != nil {
		return nil, err
	}
	h[19] = 0 // token length
	// Length covers packet number and payload: everything after the field.
	length := total - (quicInitFixedLen + 2)
	if length < 4 || length > 0x3fff {
		return nil, fmt.Errorf("dtl: quic init length %d out of range", length)
	}
	v := quicVarint(uint16(length))
	h[20], h[21] = v[0], v[1]
	if err := readRandom(r, h[22:26]); err != nil {
		return nil, err
	}
	return h, nil
}

// WrapData builds a QUIC Short Header packet prefix.
func (quicDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	h := make([]byte, quicShortHeaderLen)
	h[0] = 0x43 // short header, fixed bit, 4-byte packet number
	if err := readRandom(r, h[1:9]); err != nil {
		return nil, err
	}
	if err := readRandom(r, h[9:13]); err != nil {
		return nil, err
	}
	return h, nil
}

func (quicDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < 1 {
		return 0, false
	}
	if pkt[0]&0x80 == 0 { // short header
		if len(pkt) < quicShortHeaderLen {
			return 0, false
		}
		return quicShortHeaderLen, true
	}
	// Long header.
	if len(pkt) < 6 || binary.BigEndian.Uint32(pkt[1:5]) != quicVersion1 {
		return 0, false
	}
	off := 5
	dcidLen := int(pkt[off])
	off++
	if len(pkt) < off+dcidLen+1 {
		return 0, false
	}
	off += dcidLen
	scidLen := int(pkt[off])
	off++
	if len(pkt) < off+scidLen+1 {
		return 0, false
	}
	off += scidLen
	tokenLen, n, ok := parseQuicVarint(pkt[off:])
	if !ok {
		return 0, false
	}
	off += n + int(tokenLen)
	if off > len(pkt) {
		return 0, false
	}
	length, n, ok := parseQuicVarint(pkt[off:])
	if !ok {
		return 0, false
	}
	off += n
	if int(length) > len(pkt)-off {
		return 0, false
	}
	pnLen := int(pkt[0]&0x03) + 1
	if off+pnLen > len(pkt) {
		return 0, false
	}
	return off + pnLen, true
}

func (quicDisguise) BuildProbeReply(probe []byte) []byte {
	// QUIC Version Negotiation packet.
	h := make([]byte, 1+4+1+8+1+4+4)
	h[0] = 0x80
	// version 0
	h[5] = 8
	if len(probe) >= 14 {
		copy(h[6:14], probe[6:14])
	}
	h[14] = 4
	if len(probe) >= 19 {
		copy(h[15:19], probe[15:19])
	}
	binary.BigEndian.PutUint32(h[19:23], quicVersion1)
	return h
}

// --- STUN -------------------------------------------------------------------

const stunHeaderLen = 20

type stunDisguise struct{}

func (stunDisguise) Name() string                       { return "stun" }
func (stunDisguise) DefaultPortRange() (uint16, uint16) { return 3478, 3478 }
func (stunDisguise) HeaderLen(bool) int                 { return stunHeaderLen }
func (stunDisguise) MinSessionInitSize() int            { return stunHeaderLen }

// BuildSessionInit builds a STUN Binding Request with an exact Message Length.
func (stunDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	return buildSTUNMessage(r, total, 0x0001)
}

// WrapData keeps the same well-formed STUN framing for continuation packets.
func (stunDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	return buildSTUNMessage(r, total, 0x0001)
}

func buildSTUNMessage(r io.Reader, total int, msgType uint16) ([]byte, error) {
	h := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(h[0:2], msgType)
	length := total - stunHeaderLen
	if length < 0 || length > 0xffff {
		return nil, fmt.Errorf("dtl: stun length %d out of range", length)
	}
	binary.BigEndian.PutUint16(h[2:4], uint16(length))
	binary.BigEndian.PutUint32(h[4:8], 0x2112a442)
	if err := readRandom(r, h[8:20]); err != nil {
		return nil, err
	}
	return h, nil
}

func (stunDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < stunHeaderLen {
		return 0, false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != 0x2112a442 {
		return 0, false
	}
	if pkt[0]&0xc0 != 0 {
		return 0, false
	}
	length := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderLen+length > len(pkt) {
		return 0, false
	}
	return stunHeaderLen, true
}

func (stunDisguise) BuildProbeReply(probe []byte) []byte {
	h := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(h[0:2], 0x0111) // Binding Error Response
	binary.BigEndian.PutUint32(h[4:8], 0x2112a442)
	if len(probe) >= 20 {
		copy(h[8:20], probe[8:20])
	}
	return h
}

// --- DNS --------------------------------------------------------------------

const dnsHeaderLen = 12 + 1 + 6 + 0 + 1 + 4 // header, label len, label, root, qtype, qclass

type dnsDisguise struct{}

func (dnsDisguise) Name() string                       { return "dns" }
func (dnsDisguise) DefaultPortRange() (uint16, uint16) { return 53, 53 }
func (dnsDisguise) HeaderLen(bool) int                 { return dnsHeaderLen }
func (dnsDisguise) MinSessionInitSize() int            { return dnsHeaderLen }

func (dnsDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	return dnsQuery(r)
}

func (dnsDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	return dnsQuery(r)
}

func dnsQuery(r io.Reader) ([]byte, error) {
	h := make([]byte, dnsHeaderLen)
	if err := readRandom(r, h[0:2]); err != nil { // transaction ID
		return nil, err
	}
	binary.BigEndian.PutUint16(h[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(h[4:6], 1)      // QDCOUNT
	h[12] = 6                                  // label length
	if err := readRandom(r, h[13:19]); err != nil {
		return nil, err
	}
	h[19] = 0                               // root label
	binary.BigEndian.PutUint16(h[20:22], 1) // A
	binary.BigEndian.PutUint16(h[22:24], 1) // IN
	return h, nil
}

func (dnsDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < dnsHeaderLen {
		return 0, false
	}
	if pkt[12] == 0 || pkt[12] > 63 || pkt[19] != 0 {
		return 0, false
	}
	return dnsHeaderLen, true
}

func (dnsDisguise) BuildProbeReply(probe []byte) []byte {
	h := make([]byte, dnsHeaderLen)
	copy(h[0:2], probe[0:2])
	binary.BigEndian.PutUint16(h[2:4], 0x8180) // standard response
	binary.BigEndian.PutUint16(h[4:6], 1)
	h[12] = 6
	if len(probe) >= 19 {
		copy(h[13:19], probe[13:19])
	}
	binary.BigEndian.PutUint16(h[20:22], 1)
	binary.BigEndian.PutUint16(h[22:24], 1)
	return h
}

// --- generic templates ------------------------------------------------------

// lengthField patches a length field of a template to the total packet size.
type lengthField struct {
	offset int
	size   int
	base   int // value = total - base
}

// templateDisguise is a fixed-size header with mutable regions and an optional
// length field. It is enough for protocols whose DPI signature lives in the
// first bytes.
type templateDisguise struct {
	name        string
	header      []byte
	mutable     []Region
	length      *lengthField
	probeReply  []byte
	portLo      uint16
	portHi      uint16
	minInitSize int
}

func (d *templateDisguise) Name() string { return d.name }
func (d *templateDisguise) DefaultPortRange() (uint16, uint16) {
	return d.portLo, d.portHi
}
func (d *templateDisguise) HeaderLen(bool) int { return len(d.header) }
func (d *templateDisguise) MinSessionInitSize() int {
	if d.minInitSize > 0 {
		return d.minInitSize
	}
	return len(d.header)
}
func (d *templateDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	return d.build(r, total)
}
func (d *templateDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	return d.build(r, total)
}
func (d *templateDisguise) build(r io.Reader, total int) ([]byte, error) {
	h := append([]byte(nil), d.header...)
	for _, region := range d.mutable {
		if err := readRandom(r, h[region.Offset:region.Offset+region.Length]); err != nil {
			return nil, err
		}
	}
	if d.length != nil {
		v := total - d.length.base
		if v < 0 || (d.length.size == 2 && v > 0xffff) {
			return nil, fmt.Errorf("dtl: %s length %d out of range", d.name, v)
		}
		switch d.length.size {
		case 2:
			binary.BigEndian.PutUint16(h[d.length.offset:], uint16(v))
		case 1:
			h[d.length.offset] = byte(v)
		default:
			return nil, fmt.Errorf("dtl: unsupported length field size %d", d.length.size)
		}
	}
	return h, nil
}
func (d *templateDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < len(d.header) {
		return 0, false
	}
	if d.length != nil {
		var v int
		switch d.length.size {
		case 2:
			v = int(binary.BigEndian.Uint16(pkt[d.length.offset:]))
		case 1:
			v = int(pkt[d.length.offset])
		}
		if v+d.length.base > len(pkt) {
			return 0, false
		}
	}
	return len(d.header), true
}
func (d *templateDisguise) BuildProbeReply(probe []byte) []byte {
	reply := append([]byte(nil), d.probeReply...)
	if len(reply) == 0 {
		return nil
	}
	// Echo up to 4 identifying bytes from the probe.
	if len(probe) >= 4 && len(reply) >= 4 {
		copy(reply[0:4], probe[0:4])
	}
	return reply
}
