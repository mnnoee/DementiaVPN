package device

import (
	"encoding/binary"
	"testing"
)

func ipv4Flow(proto byte, src, dst [4]byte, sport, dport uint16) []byte {
	ihl := 20
	if proto == 6 || proto == 17 {
		ihl = 24
	}
	b := make([]byte, ihl)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(ihl))
	b[9] = proto
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	if ihl == 24 {
		binary.BigEndian.PutUint16(b[20:22], sport)
		binary.BigEndian.PutUint16(b[22:24], dport)
	}
	return b
}

func TestFlowLaneForPacketSymmetricIPv4(t *testing.T) {
	src := [4]byte{10, 200, 0, 2}
	dst := [4]byte{10, 30, 2, 20}
	for _, proto := range []byte{6, 17} {
		fwd := ipv4Flow(proto, src, dst, 41000, 443)
		rev := ipv4Flow(proto, dst, src, 443, 41000)
		if a, b := flowLaneForPacket(fwd), flowLaneForPacket(rev); a == 0 || a != b {
			t.Fatalf("proto %d: forward lane %d != reverse lane %d", proto, a, b)
		}
		other := ipv4Flow(proto, src, dst, 41001, 443)
		if a, b := flowLaneForPacket(fwd), flowLaneForPacket(other); a == b {
			t.Fatalf("proto %d: different port collided on lane %d", proto, a)
		}
	}
	otherDst := ipv4Flow(6, src, [4]byte{10, 30, 2, 21}, 41000, 443)
	if flowLaneForPacket(ipv4Flow(6, src, dst, 41000, 443)) == flowLaneForPacket(otherDst) {
		t.Fatal("different destination IP collided")
	}
}

func TestFlowLaneForPacketIPv6AndMalformed(t *testing.T) {
	src := make([]byte, 16)
	dst := make([]byte, 16)
	src[15] = 2
	dst[15] = 20
	build := func(a, b []byte, sp, dp uint16) []byte {
		p := make([]byte, 44)
		p[0] = 0x60
		p[6] = 17
		copy(p[8:24], a)
		copy(p[24:40], b)
		binary.BigEndian.PutUint16(p[40:42], sp)
		binary.BigEndian.PutUint16(p[42:44], dp)
		return p
	}
	fwd := build(src, dst, 5000, 443)
	rev := build(dst, src, 443, 5000)
	if a, b := flowLaneForPacket(fwd), flowLaneForPacket(rev); a == 0 || a != b {
		t.Fatalf("IPv6 forward %d != reverse %d", a, b)
	}
	if flowLaneForPacket(nil) != 0 || flowLaneForPacket(make([]byte, 10)) != 0 {
		t.Fatal("malformed packet did not return lane 0")
	}
	bad := make([]byte, 20)
	bad[0] = 0x45 // IHL says 20 but truncated header version? valid v4; use bad IHL
	bad[0] = 0x40
	if flowLaneForPacket(bad) != 0 {
		t.Fatal("invalid IHL did not return 0")
	}
}
