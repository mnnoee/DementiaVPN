package dtl

import (
	"encoding/binary"
	"fmt"
	"io"
)

// PortMode describes how a disguise interacts with the hopping port pool.
type PortMode int

const (
	// PortModeAny is used by protocols DPI recognizes regardless of port
	// (QUIC, STUN, RTP, SIP): they may use the wide hopping pool.
	PortModeAny PortMode = iota
	// PortModeCanonical is used by port-gated protocols (DNS, NTP, SNMP...):
	// packets must be sent to the canonical destination port and hopping
	// happens by changing the local source port only.
	PortModeCanonical
)

// Disguise defines the outer protocol framing of DTL packets. Implementations
// must produce structurally valid packets of the mimicked protocol so a DPI
// engine classifies the flow as that protocol rather than "unknown".
type Disguise interface {
	Name() string
	// DefaultPortRange is the destination port range the real protocol uses.
	DefaultPortRange() (uint16, uint16)
	// PortMode tells the bind whether the disguise may use arbitrary ports.
	PortMode() PortMode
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

// sizeAligner is implemented by disguises whose header lengths require a
// specific datagram alignment (for example STUN messages are 4-byte aligned).
type sizeAligner interface {
	AlignSize(total int) int
}

// sessionInitCapper limits the size of the first packet of a flow, for
// disguises that only get recognized in a compact form.
type sessionInitCapper interface {
	MaxSessionInitSize() int
}

// packetSizeLimiter reports the largest outer packet a disguise can carry
// without looking absurd (for example UDP DNS with EDNS0 tops out at 1232
// bytes). Disguises without a limit accept MaxUDPPayload.
type packetSizeLimiter interface {
	MaxPacketSize() int
}

// maxDisguisePacket returns the outer size limit of d.
func maxDisguisePacket(d Disguise) int {
	if l, ok := d.(packetSizeLimiter); ok {
		if m := l.MaxPacketSize(); m > 0 {
			return m
		}
	}
	return MaxUDPPayload
}

// filterDisguisesBySize drops disguises that cannot carry packets up to
// maxPacket. Sending a 1400-byte payload inside a DNS query or NTP packet
// produced nDPI 6.1 risk flags ("Non-Printable/Invalid Chars Detected",
// "Malformed Packet") and is unrealistic to any observer.
func filterDisguisesBySize(disguises []Disguise, maxPacket int) []Disguise {
	out := make([]Disguise, 0, len(disguises))
	for _, d := range disguises {
		if maxDisguisePacket(d) >= maxPacket {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return disguises
	}
	return out
}

// Region is a byte range of a template that may be replaced with random data.
type Region struct {
	Offset int
	Length int
}

func readRandom(r io.Reader, dst []byte) error {
	_, err := io.ReadFull(r, dst)
	return err
}

// readLowPopcount fills dst with pseudo-random bytes derived by ANDing two
// independent random bytes: each bit is set with probability 1/4 (mean 2 bits
// per byte), comfortably below the GFW Ex1 threshold (<= 3.4).
func readLowPopcount(r io.Reader, dst []byte) error {
	if len(dst) == 0 {
		return nil
	}
	raw := make([]byte, len(dst))
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	for i := range dst {
		dst[i] = raw[i] & raw[(i+1)%len(raw)]
	}
	return nil
}

// readAlphaNum fills dst with a random lowercase alphanumeric string, as used
// by protocol fields that must stay printable (communities, hostnames).
func readAlphaNum(r io.Reader, dst []byte) error {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	raw := make([]byte, len(dst))
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	for i, v := range raw {
		dst[i] = alphabet[int(v)%len(alphabet)]
	}
	return nil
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

// PortModeCanonical: nDPI and other DPI flag QUIC on a non-443 port
// ("Known Proto on Non Std Port"), so QUIC always leaves from port 443.
func (quicDisguise) PortMode() PortMode { return PortModeCanonical }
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

const (
	stunHeaderLen  = 20
	stunAttrHdrLen = 4
	// stunOuterLen covers the header plus one attribute header. The DTL
	// payload travels as the attribute value, so the message stays RFC-valid.
	stunOuterLen = stunHeaderLen + stunAttrHdrLen
	// 0xc001 is comprehension-optional and unknown: peers must ignore it.
	stunCarrierAttr = 0xc001
)

type stunDisguise struct{}

func (stunDisguise) Name() string                       { return "stun" }
func (stunDisguise) DefaultPortRange() (uint16, uint16) { return 3478, 3478 }
func (stunDisguise) PortMode() PortMode                 { return PortModeAny }
func (stunDisguise) HeaderLen(bool) int                 { return stunOuterLen }
func (stunDisguise) MinSessionInitSize() int            { return stunOuterLen + HeaderSize }

// AlignSize keeps Message Length a multiple of four, as RFC 8489 requires.
func (stunDisguise) AlignSize(total int) int { return (total + 3) &^ 3 }

func (stunDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	return buildSTUNMessage(r, total)
}

// WrapData keeps the same well-formed STUN framing for continuation packets.
func (stunDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	return buildSTUNMessage(r, total)
}

func buildSTUNMessage(r io.Reader, total int) ([]byte, error) {
	if total < stunOuterLen {
		return nil, fmt.Errorf("dtl: stun packet %d too short", total)
	}
	h := make([]byte, stunOuterLen)
	binary.BigEndian.PutUint16(h[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(h[2:4], uint16(total-stunHeaderLen))
	binary.BigEndian.PutUint32(h[4:8], 0x2112a442)
	if err := readRandom(r, h[8:20]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(h[20:22], stunCarrierAttr)
	binary.BigEndian.PutUint16(h[22:24], uint16(total-stunOuterLen))
	return h, nil
}

func (stunDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < stunOuterLen {
		return 0, false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != 0x2112a442 {
		return 0, false
	}
	if pkt[0]&0xc0 != 0 {
		return 0, false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderLen+msgLen > len(pkt) {
		return 0, false
	}
	attrLen := int(binary.BigEndian.Uint16(pkt[22:24]))
	if stunOuterLen+attrLen > len(pkt) {
		return 0, false
	}
	return stunOuterLen, true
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

// --- DTLS -------------------------------------------------------------------

// DTLS 1.2/1.3 disguise (RFC 6347 / RFC 9147). The first datagram carries a
// complete DTLS ClientHello record with a low-popcount random field (GFW Ex1);
// continuation datagrams use a DTLS 1.2 application-data record (0x17 0xfe
// 0xfd). nDPI recognizes the record layer on any UDP port, so PortModeAny.
const (
	dtlsRecordHeaderLen = 13
	dtlsHandshakeHdrLen = 12
	dtlsClientHelloLen  = 112 // 13 record + 12 handshake + 87 ClientHello
	dtlsInitOuterLen    = 125 // ClientHello record + 13-byte AppData record header
	dtlsDataOuterLen    = 15  // 13-byte record header + 2 random content bytes
)

type dtlsDisguise struct{}

func (dtlsDisguise) Name() string                       { return "dtls" }
func (dtlsDisguise) DefaultPortRange() (uint16, uint16) { return 1024, 65535 }
func (dtlsDisguise) PortMode() PortMode                 { return PortModeAny }
func (dtlsDisguise) HeaderLen(init bool) int {
	if init {
		return dtlsInitOuterLen
	}
	return dtlsDataOuterLen
}
func (dtlsDisguise) MinSessionInitSize() int { return dtlsInitOuterLen + HeaderSize }

// BuildSessionInit emits a complete DTLS 1.2 ClientHello record (or a DTLS
// 1.3-capable ClientHello via supported_versions), with valid DTLS record
// and handshake framing. All bytes fit a low GFW popcount budget.
func (dtlsDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	if total < dtlsInitOuterLen {
		return nil, fmt.Errorf("dtl: dtls init %d too short", total)
	}
	// Extensions: supported_groups(10), ec_point_formats(11),
	// signature_algorithms(13), supported_versions(43).
	var exts []byte
	// supported_groups: x25519, secp256r1
	exts = append(exts, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17)
	// ec_point_formats: uncompressed
	exts = append(exts, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00)
	// signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
	// rsa_pkcs1_sha256
	exts = append(exts, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01)
	// supported_versions: DTLS 1.3 + DTLS 1.2 (RFC 9147).
	exts = append(exts, 0x00, 0x2b, 0x00, 0x05, 0x04, 0xfe, 0xfc, 0xfe, 0xfd)
	// Note: keep exact extension total (add 3 bytes if needed below).
	bodyLen := 2 + 32 + 1 + 1 + 2 + 8 + 1 + 1 + 2 + len(exts)
	if dtlsClientHelloLen != dtlsRecordHeaderLen+dtlsHandshakeHdrLen+bodyLen {
		return nil, fmt.Errorf("dtl: internal dtls length mismatch: %d != %d", dtlsClientHelloLen, dtlsRecordHeaderLen+dtlsHandshakeHdrLen+bodyLen)
	}
	rec := make([]byte, dtlsClientHelloLen)
	// Record layer: Handshake, DTLS 1.2 legacy record version.
	rec[0], rec[1], rec[2] = 0x16, 0xfe, 0xfd
	// epoch=0, sequence=0
	blockLen := dtlsHandshakeHdrLen + bodyLen
	binary.BigEndian.PutUint16(rec[11:13], uint16(blockLen))
	// Handshake header at offset 13.
	rec[13] = 0x01 // ClientHello
	rec[14] = byte(bodyLen >> 16)
	rec[15] = byte(bodyLen >> 8)
	rec[16] = byte(bodyLen)
	// message_seq=0, fragment_offset=0, fragment_length=bodyLen
	rec[22] = byte(bodyLen >> 16)
	rec[23] = byte(bodyLen >> 8)
	rec[24] = byte(bodyLen)
	off := 25
	// legacy_version DTLS 1.2; supported_versions advertises 1.3 too.
	rec[off], rec[off+1] = 0xfe, 0xfd
	off += 2
	if err := readLowPopcount(r, rec[off:off+32]); err != nil {
		return nil, err
	}
	off += 32
	rec[off] = 0 // session_id_len
	off++
	rec[off] = 0 // cookie_len (DTLS ClientHello)
	off++
	const cipherLen = 8
	binary.BigEndian.PutUint16(rec[off:off+2], cipherLen)
	off += 2
	copy(rec[off:off+8], []byte{0xc0, 0x2f, 0xc0, 0x30, 0xcc, 0xa8, 0xcc, 0xa9})
	off += 8
	rec[off] = 1 // compression_methods_len
	off++
	rec[off] = 0 // null compression
	off++
	binary.BigEndian.PutUint16(rec[off:off+2], uint16(len(exts)))
	off += 2
	copy(rec[off:], exts)
	off += len(exts)
	if off != dtlsClientHelloLen {
		return nil, fmt.Errorf("dtl: internal dtls offset %d != %d", off, dtlsClientHelloLen)
	}
	// Append a DTLS Application Data record header covering the remaining
	// packet bytes (DTL header + payload + padding). nDPI validates every
	// byte of a UDP payload as DTLS records, so this keeps the whole
	// datagram well-formed and recognized as DTLS on any port.
	out := make([]byte, dtlsInitOuterLen)
	copy(out, rec)
	out[dtlsClientHelloLen] = 0x17
	out[dtlsClientHelloLen+1], out[dtlsClientHelloLen+2] = 0xfe, 0xfd
	out[dtlsClientHelloLen+3], out[dtlsClientHelloLen+4] = 0x00, 0x01
	binary.BigEndian.PutUint16(out[dtlsClientHelloLen+11:dtlsClientHelloLen+13], uint16(total-dtlsInitOuterLen))
	return out, nil
}

// WrapData builds a DTLS 1.2 Application Data record header.
func (dtlsDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	if total < dtlsDataOuterLen {
		return nil, fmt.Errorf("dtl: dtls packet %d too short", total)
	}
	h := make([]byte, dtlsDataOuterLen)
	h[0] = 0x17 // Application Data
	h[1], h[2] = 0xfe, 0xfd
	// epoch 1, sequence + 2 content prefix bytes are random
	h[3], h[4] = 0x00, 0x01
	if err := readRandom(r, h[5:11]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(h[11:13], uint16(total-dtlsRecordHeaderLen))
	if err := readRandom(r, h[13:15]); err != nil {
		return nil, err
	}
	return h, nil
}

func (dtlsDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < dtlsRecordHeaderLen {
		return 0, false
	}
	if pkt[0] != 0x16 && pkt[0] != 0x17 && pkt[0] != 0x14 && pkt[0] != 0x15 {
		return 0, false
	}
	if !(pkt[1] == 0xfe && (pkt[2] == 0xff || pkt[2] == 0xfd || pkt[2] == 0xfc)) {
		return 0, false
	}
	ln := int(binary.BigEndian.Uint16(pkt[11:13]))
	if ln == 0 || ln > len(pkt)-dtlsRecordHeaderLen {
		return 0, false
	}
	if pkt[0] == 0x16 {
		if len(pkt) < dtlsInitOuterLen {
			return 0, false
		}
		return dtlsInitOuterLen, true
	}
	if len(pkt) < dtlsDataOuterLen {
		return 0, false
	}
	return dtlsDataOuterLen, true
}

// BuildProbeReply returns a valid DTLS HelloVerifyRequest (handshake type 3)
// with a cookie derived from the probe; a real DTLS server answers an initial
// ClientHello with exactly this flight.
func (dtlsDisguise) BuildProbeReply(probe []byte) []byte {
	body := make([]byte, 2+1+8)
	body[0], body[1] = 0xfe, 0xfd
	body[2] = 8
	copy(body[3:], []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07})
	if len(probe) >= 8 {
		copy(body[3:], probe[len(probe)-8:])
	}
	blockLen := dtlsHandshakeHdrLen + len(body)
	h := make([]byte, dtlsRecordHeaderLen+blockLen)
	h[0], h[1], h[2] = 0x16, 0xfe, 0xfd
	binary.BigEndian.PutUint16(h[11:13], uint16(blockLen))
	h[13] = 0x03 // HelloVerifyRequest
	h[14] = byte((len(body)) >> 16)
	h[15] = byte((len(body)) >> 8)
	h[16] = byte(len(body))
	h[22] = byte((len(body)) >> 16)
	h[23] = byte((len(body)) >> 8)
	h[24] = byte(len(body))
	copy(h[25:], body)
	return h
}

// --- DNS --------------------------------------------------------------------

// DNS layout: 12-byte header, one question with a 10-byte label, and an EDNS0
// OPT record whose private option carries the DTL payload:
//
//	header | qname | qtype | qclass | OPT RR | option code | option length
const (
	dnsHdrLen       = 12
	dnsLabelLen     = 10
	dnsQuestionLen  = 1 + dnsLabelLen + 1 + 4
	dnsOptFixedLen  = 2 + 2 + 2 + 4 + 2 // name ptr, type, class, ttl, rdlength
	dnsOptionHdrLen = 2 + 2
	dnsOuterLen     = dnsHdrLen + dnsQuestionLen + dnsOptFixedLen + dnsOptionHdrLen
	dnsCarrierOpt   = 65001
)

type dnsDisguise struct{}

func (dnsDisguise) Name() string                       { return "dns" }
func (dnsDisguise) DefaultPortRange() (uint16, uint16) { return 53, 53 }
func (dnsDisguise) PortMode() PortMode                 { return PortModeCanonical }
func (dnsDisguise) HeaderLen(bool) int                 { return dnsOuterLen }
func (dnsDisguise) MaxPacketSize() int                 { return 1232 } // EDNS0 UDP payload
func (dnsDisguise) MinSessionInitSize() int            { return dnsOuterLen + HeaderSize }

func (dnsDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	return dnsQuery(r, total)
}

func (dnsDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	return dnsQuery(r, total)
}

func dnsQuery(r io.Reader, total int) ([]byte, error) {
	if total < dnsOuterLen {
		return nil, fmt.Errorf("dtl: dns packet %d too short", total)
	}
	h := make([]byte, dnsOuterLen)
	if err := readRandom(r, h[0:2]); err != nil { // transaction ID
		return nil, err
	}
	binary.BigEndian.PutUint16(h[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(h[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(h[10:12], 1)    // ARCOUNT (OPT)
	h[12] = dnsLabelLen
	if err := readAlphaNum(r, h[13:13+dnsLabelLen]); err != nil {
		return nil, err
	}
	h[13+dnsLabelLen] = 0 // root label
	qtypeAt := 14 + dnsLabelLen
	binary.BigEndian.PutUint16(h[qtypeAt:qtypeAt+2], 1)   // A
	binary.BigEndian.PutUint16(h[qtypeAt+2:qtypeAt+4], 1) // IN

	optAt := qtypeAt + 4
	h[optAt], h[optAt+1] = 0xc0, 0x0c                    // name pointer to the question
	binary.BigEndian.PutUint16(h[optAt+2:optAt+4], 41)   // OPT
	binary.BigEndian.PutUint16(h[optAt+4:optAt+6], 1232) // requestor UDP payload
	// TTL stays zero (extended RCODE, version, flags).
	optionLen := total - dnsOuterLen
	binary.BigEndian.PutUint16(h[optAt+10:optAt+12], uint16(4+optionLen)) // RDLENGTH
	binary.BigEndian.PutUint16(h[optAt+12:optAt+14], dnsCarrierOpt)
	binary.BigEndian.PutUint16(h[optAt+14:optAt+16], uint16(optionLen))
	return h, nil
}

func (dnsDisguise) UnwrapData(pkt []byte) (int, bool) {
	if len(pkt) < dnsOuterLen {
		return 0, false
	}
	if pkt[12] == 0 || pkt[12] > 63 || pkt[13+dnsLabelLen] != 0 {
		return 0, false
	}
	optAt := 14 + dnsLabelLen + 4
	if pkt[optAt] != 0xc0 || pkt[optAt+1] != 0x0c {
		return 0, false
	}
	if binary.BigEndian.Uint16(pkt[optAt+2:optAt+4]) != 41 {
		return 0, false
	}
	rdlen := int(binary.BigEndian.Uint16(pkt[optAt+10 : optAt+12]))
	optLen := int(binary.BigEndian.Uint16(pkt[optAt+14 : optAt+16]))
	if rdlen < 4 || dnsOuterLen+optLen > len(pkt) {
		return 0, false
	}
	return dnsOuterLen, true
}

func (dnsDisguise) BuildProbeReply(probe []byte) []byte {
	// FORMERR response: the server could not parse the probe. Valid and empty.
	h := make([]byte, dnsHdrLen)
	if len(probe) >= 2 {
		copy(h[0:2], probe[0:2])
	}
	binary.BigEndian.PutUint16(h[2:4], 0x8181) // QR, RD, RA, RCODE=FORMERR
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
	portMode    PortMode
	minInitSize int
	maxPacket   int
}

func (d *templateDisguise) Name() string { return d.name }
func (d *templateDisguise) MaxPacketSize() int {
	if d.maxPacket > 0 {
		return d.maxPacket
	}
	return MaxUDPPayload
}
func (d *templateDisguise) PortMode() PortMode {
	return d.portMode
}
func (d *templateDisguise) DefaultPortRange() (uint16, uint16) {
	if d.portLo == 0 && d.portHi == 0 {
		return 1024, 65535
	}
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
	if len(d.probeReply) == 0 {
		return nil
	}
	return append([]byte(nil), d.probeReply...)
}

// --- SNMP -------------------------------------------------------------------

// SNMP v2c GetResponse carrying the DTL payload as an OCTET STRING value:
//
//	SEQUENCE { version, community, Response { reqid, err, idx,
//	  SEQUENCE { SEQUENCE { OID sysDescr.0, OCTET STRING <DTL payload> } } } }
//
// All BER lengths use the long two-byte form, keeping offsets fixed.
const snmpOuterLen = 55

type snmpDisguise struct{}

var snmpSysDescrOID = []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}

func (snmpDisguise) Name() string                       { return "snmp" }
func (snmpDisguise) DefaultPortRange() (uint16, uint16) { return 161, 161 }
func (snmpDisguise) PortMode() PortMode                 { return PortModeCanonical }
func (snmpDisguise) HeaderLen(bool) int                 { return snmpOuterLen }
func (snmpDisguise) MinSessionInitSize() int            { return snmpOuterLen + HeaderSize }

// MaxSessionInitSize keeps the session init short enough for short-form BER
// lengths, which is the only form nDPI recognizes.
func (snmpDisguise) MaxSessionInitSize() int { return 129 }

func (snmpDisguise) build(r io.Reader, total int) ([]byte, error) {
	if total <= 129 {
		return snmpShort(r, total)
	}
	if total < snmpOuterLen+1 {
		return nil, fmt.Errorf("dtl: snmp packet %d too short", total)
	}
	h := make([]byte, snmpOuterLen)
	valueLen := total - snmpOuterLen
	varbindContent := 10 + 4 + valueLen // OID TLV + OCTET STRING TLV
	varbindsContent := 4 + varbindContent
	pduContent := 16 + varbindsContent
	msgContent := 17 + pduContent

	h[0], h[1] = 0x30, 0x82
	binary.BigEndian.PutUint16(h[2:4], uint16(msgContent))
	h[4], h[5], h[6] = 0x02, 0x01, 0x01 // version v2c
	h[7], h[8] = 0x04, 0x08             // community
	if err := readAlphaNum(r, h[9:17]); err != nil {
		return nil, err
	}
	h[17], h[18] = 0xa2, 0x82 // GetResponse
	binary.BigEndian.PutUint16(h[19:21], uint16(pduContent))
	h[21], h[22] = 0x02, 0x04 // request-id
	if err := readRandom(r, h[23:27]); err != nil {
		return nil, err
	}
	h[27], h[28], h[29] = 0x02, 0x01, 0x00 // error-status
	h[30], h[31], h[32] = 0x02, 0x01, 0x00 // error-index
	h[33], h[34] = 0x30, 0x82              // varbind list
	binary.BigEndian.PutUint16(h[35:37], uint16(varbindsContent))
	h[37], h[38] = 0x30, 0x82 // varbind
	binary.BigEndian.PutUint16(h[39:41], uint16(varbindContent))
	h[41], h[42] = 0x06, 0x08 // OID
	copy(h[43:51], snmpSysDescrOID)
	h[51], h[52] = 0x04, 0x82 // OCTET STRING value
	binary.BigEndian.PutUint16(h[53:55], uint16(valueLen))
	return h, nil
}

func (d snmpDisguise) BuildSessionInit(r io.Reader, total int) ([]byte, error) {
	return d.build(r, total)
}

func (d snmpDisguise) WrapData(r io.Reader, total int) ([]byte, error) {
	return d.build(r, total)
}

func (snmpDisguise) UnwrapData(pkt []byte) (int, bool) {
	// Short form: nDPI's SNMP detector requires payload[1]+2 == packet length.
	if len(pkt) >= 45 && pkt[0] == 0x30 && int(pkt[1]) == len(pkt)-2 && pkt[43] == 0x04 {
		return 45, true
	}
	if len(pkt) < snmpOuterLen || pkt[0] != 0x30 || pkt[51] != 0x04 || pkt[52] != 0x82 {
		return 0, false
	}
	if int(binary.BigEndian.Uint16(pkt[53:55])) > len(pkt)-snmpOuterLen {
		return 0, false
	}
	return snmpOuterLen, true
}

// snmpShort builds the same message with short-form BER lengths for small
// packets (the session init). nDPI only recognizes this form.
const snmpShortOuterLen = 45

func snmpShort(r io.Reader, total int) ([]byte, error) {
	valueLen := total - snmpShortOuterLen
	if valueLen < 0 || valueLen > 127 {
		return nil, fmt.Errorf("dtl: snmp short value length %d out of range", valueLen)
	}
	h := make([]byte, snmpShortOuterLen)
	varbindContent := 10 + 2 + valueLen
	varbindsContent := 2 + varbindContent
	pduContent := 14 + varbindsContent
	msgContent := 15 + pduContent

	h[0], h[1] = 0x30, byte(msgContent)
	h[2], h[3], h[4] = 0x02, 0x01, 0x01 // version v2c
	h[5], h[6] = 0x04, 0x08             // community
	if err := readAlphaNum(r, h[7:15]); err != nil {
		return nil, err
	}
	h[15], h[16] = 0xa2, byte(pduContent) // GetResponse
	h[17], h[18] = 0x02, 0x04             // request-id
	if err := readRandom(r, h[19:23]); err != nil {
		return nil, err
	}
	h[23], h[24], h[25] = 0x02, 0x01, 0x00
	h[26], h[27], h[28] = 0x02, 0x01, 0x00
	h[29], h[30] = 0x30, byte(varbindsContent)
	h[31], h[32] = 0x30, byte(varbindContent)
	h[33], h[34] = 0x06, 0x08
	copy(h[35:43], snmpSysDescrOID)
	h[43], h[44] = 0x04, byte(valueLen)
	return h, nil
}

func (snmpDisguise) BuildProbeReply(probe []byte) []byte {
	// A complete, empty v2c Response.
	return []byte{
		0x30, 0x18, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
		0xa2, 0x0b, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
	}
}
