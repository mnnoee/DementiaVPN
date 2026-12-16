package device

import (
	"bytes"
	"encoding/binary"
)

// flowLaneForPacket returns a deterministic, direction-symmetric hash of the
// inner IP packet's 5-tuple. Sorting the two endpoint tuples makes the client
// request and the server reply (with reversed src/dst) hash to the same lane.
// Control/non-IP or malformed packets return 0.
func flowLaneForPacket(pkt []byte) uint32 {
	if len(pkt) < 20 {
		return 0
	}
	var proto byte
	var a, b []byte
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return 0
		}
		proto = pkt[9]
		var sport, dport uint16
		if (proto == 6 || proto == 17) && len(pkt) >= ihl+4 {
			sport = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
			dport = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		}
		ka := make([]byte, 6)
		kb := make([]byte, 6)
		copy(ka[0:4], pkt[12:16])
		copy(kb[0:4], pkt[16:20])
		binary.BigEndian.PutUint16(ka[4:6], sport)
		binary.BigEndian.PutUint16(kb[4:6], dport)
		a, b = ka, kb
	case 6:
		if len(pkt) < 40 {
			return 0
		}
		proto = pkt[6]
		var sport, dport uint16
		if (proto == 6 || proto == 17) && len(pkt) >= 44 {
			sport = binary.BigEndian.Uint16(pkt[40:42])
			dport = binary.BigEndian.Uint16(pkt[42:44])
		}
		ka := make([]byte, 18)
		kb := make([]byte, 18)
		copy(ka[0:16], pkt[8:24])
		copy(kb[0:16], pkt[24:40])
		binary.BigEndian.PutUint16(ka[16:18], sport)
		binary.BigEndian.PutUint16(kb[16:18], dport)
		a, b = ka, kb
	default:
		return 0
	}
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	h := uint32(2166136261)
	add := func(bs []byte) {
		for _, c := range bs {
			h ^= uint32(c)
			h *= 16777619
		}
	}
	add(a)
	add(b)
	add([]byte{proto})
	if h == 0 {
		return 1
	}
	return h
}
