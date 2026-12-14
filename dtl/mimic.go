package dtl

import (
	"fmt"
	"io"
)

// MimicProtocol identifies the legitimate protocol a template imitates.
type MimicProtocol string

const (
	MimicQUIC MimicProtocol = "quic"
	MimicSTUN MimicProtocol = "stun"
	MimicDNS  MimicProtocol = "dns"
)

// Outer header length bounds from the protocol specification.
const (
	MinOuterHeader = 8
	MaxOuterHeader = 24
)

// Region is a byte range of a template that may be replaced with random data.
type Region struct {
	Offset int
	Length int
}

// MimicTemplate is one entry of the mimic profile database: a real protocol
// header with a mutable region plus a plausible reply for active probes.
type MimicTemplate struct {
	Name       string
	Protocol   MimicProtocol
	Header     []byte
	Mutable    []Region
	ProbeReply []byte
}

// Validate checks that the template fits the wire format constraints.
func (t *MimicTemplate) Validate() error {
	if len(t.Header) < MinOuterHeader || len(t.Header) > MaxOuterHeader {
		return fmt.Errorf("dtl: template %q header length %d outside [%d, %d]", t.Name, len(t.Header), MinOuterHeader, MaxOuterHeader)
	}
	for _, r := range t.Mutable {
		if r.Offset < 0 || r.Length < 0 || r.Offset+r.Length > len(t.Header) {
			return fmt.Errorf("dtl: template %q has invalid mutable region %+v", t.Name, r)
		}
	}
	return nil
}

// Build returns a fresh outer header: the template with every mutable region
// filled from r.
func (t *MimicTemplate) Build(r io.Reader) ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	h := append([]byte(nil), t.Header...)
	for _, region := range t.Mutable {
		if _, err := io.ReadFull(r, h[region.Offset:region.Offset+region.Length]); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// BuildProbeReply returns the cover-service reply for an unauthenticated
// packet, patching protocol identifiers from the probe where applicable.
func (t *MimicTemplate) BuildProbeReply(probe []byte) []byte {
	reply := append([]byte(nil), t.ProbeReply...)
	switch t.Protocol {
	case MimicSTUN:
		// Echo the 12-byte transaction ID so the reply matches the request.
		if len(probe) >= 20 && len(reply) >= 20 {
			copy(reply[8:20], probe[8:20])
		}
	case MimicDNS:
		// Echo the 2-byte transaction ID.
		if len(probe) >= 2 && len(reply) >= 2 {
			copy(reply[0:2], probe[0:2])
		}
	}
	return reply
}

// DefaultTemplates returns the built-in mimic profiles. Every template has at
// least 12 mutable bytes so the header nonce keeps ~96 bits of entropy.
func DefaultTemplates() []MimicTemplate {
	return []MimicTemplate{
		stunTemplate(),
		quicTemplate(),
		dnsTemplate(),
	}
}

func stunTemplate() MimicTemplate {
	header := []byte{
		0x00, 0x01, // Binding Request
		0x00, 0x00, // length
		0x21, 0x12, 0xa4, 0x42, // magic cookie
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // transaction ID (mutable)
	}
	reply := []byte{
		0x01, 0x11, // Binding Error Response
		0x00, 0x00, // length
		0x21, 0x12, 0xa4, 0x42,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // transaction ID, patched from the probe
	}
	return MimicTemplate{
		Name:       "stun-binding",
		Protocol:   MimicSTUN,
		Header:     header,
		Mutable:    []Region{{Offset: 8, Length: 12}},
		ProbeReply: reply,
	}
}

func quicTemplate() MimicTemplate {
	// QUIC long header (Initial-like): first byte, version, DCID, SCID.
	header := []byte{
		0xc0,                   // long header, fixed bit, Initial
		0x00, 0x00, 0x00, 0x01, // version 1
		0x08,                   // DCID length
		0, 0, 0, 0, 0, 0, 0, 0, // DCID (mutable)
		0x04,       // SCID length
		0, 0, 0, 0, // SCID (mutable)
	}
	// Version Negotiation: long header with version zero and echoed IDs.
	reply := []byte{
		0x80,
		0x00, 0x00, 0x00, 0x00,
		0x08,
		0, 0, 0, 0, 0, 0, 0, 0,
		0x04,
		0, 0, 0, 0,
	}
	return MimicTemplate{
		Name:       "quic-initial",
		Protocol:   MimicQUIC,
		Header:     header,
		Mutable:    []Region{{Offset: 6, Length: 8}, {Offset: 15, Length: 4}},
		ProbeReply: reply,
	}
}

func dnsTemplate() MimicTemplate {
	// DNS query header plus the first 12 bytes of a random question name.
	header := []byte{
		0, 0, // transaction ID (mutable)
		0x01, 0x00, // standard query, recursion desired
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR counts
		0x0b,                            // label length 11
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // label bytes (mutable)
	}
	reply := []byte{
		0, 0, // transaction ID, patched from the probe
		0x81, 0x80, // standard response, recursion available
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	return MimicTemplate{
		Name:       "dns-query",
		Protocol:   MimicDNS,
		Header:     header,
		Mutable:    []Region{{Offset: 0, Length: 2}, {Offset: 13, Length: 11}},
		ProbeReply: reply,
	}
}

// RandomOuterHeader builds a header from a random template. It is a
// convenience helper for callers that do not need a specific profile.
func RandomOuterHeader(templates []MimicTemplate, r io.Reader) ([]byte, error) {
	if len(templates) == 0 {
		return nil, fmt.Errorf("dtl: no mimic templates configured")
	}
	var idx [1]byte
	if _, err := io.ReadFull(r, idx[:]); err != nil {
		return nil, err
	}
	return templates[int(idx[0])%len(templates)].Build(r)
}
