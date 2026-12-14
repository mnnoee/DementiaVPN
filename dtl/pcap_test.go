package dtl

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"os"
	"testing"
	"time"
)

// TestGenerateDisguisePcap writes a PCAP with one UDP flow per disguise so
// that an external DPI engine can classify each protocol framing.
//
//	DTL_PCAP_OUT=/path/disguises.pcap go test ./dtl -run TestGenerateDisguisePcap
func TestGenerateDisguisePcap(t *testing.T) {
	out := os.Getenv("DTL_PCAP_OUT")
	if out == "" {
		t.Skip("set DTL_PCAP_OUT to write the disguise pcap")
	}
	var pcap []byte
	// PCAP global header, Ethernet link type.
	pcap = append(pcap, 0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00)

	rng := rand.New(rand.NewSource(1))
	randBytes := func(n int) []byte {
		b := make([]byte, n)
		rng.Read(b)
		return b
	}
	for i, d := range Zoo() {
		sport := uint16(40000 + i)
		dport, _ := d.DefaultPortRange()
		if dport == 0 {
			dport = uint16(5000 + i*10)
		}
		flow(&pcap, d, sport, dport, randBytes)
	}
	if err := os.WriteFile(out, pcap, 0o644); err != nil {
		t.Fatal(err)
	}
}

func flow(pcap *[]byte, d Disguise, sport, dport uint16, randBytes func(int) []byte) {
	srcIP := [4]byte{10, 0, 0, 1}
	dstIP := [4]byte{10, 0, 0, 2}
	ts := time.Now()

	appendPacket := func(payload []byte) {
		eth := make([]byte, 14)
		copy(eth[0:6], []byte{0x02, 0, 0, 0, 0, 2})
		copy(eth[6:12], []byte{0x02, 0, 0, 0, 0, 1})
		eth[12], eth[13] = 0x08, 0x00

		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(payload)))
		ip[8] = 64
		ip[9] = 17 // UDP
		copy(ip[12:16], srcIP[:])
		copy(ip[16:20], dstIP[:])
		binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))

		udp := make([]byte, 8)
		binary.BigEndian.PutUint16(udp[0:2], sport)
		binary.BigEndian.PutUint16(udp[2:4], dport)
		binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))

		frame := append(append(append(eth, ip...), udp...), payload...)
		var rec [16]byte
		binary.LittleEndian.PutUint32(rec[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(rec[4:8], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(frame)))
		*pcap = append(*pcap, rec[:]...)
		*pcap = append(*pcap, frame...)
		ts = ts.Add(10 * time.Millisecond)
	}

	total := d.MinSessionInitSize()
	initH, err := d.BuildSessionInit(bytes.NewReader(randBytes(1024)), total)
	if err != nil {
		return
	}
	initPkt := append(initH, randBytes(total-len(initH))...)
	appendPacket(initPkt)

	for i := 0; i < 3; i++ {
		const size = 200
		h, err := d.WrapData(bytes.NewReader(randBytes(1024)), size)
		if err != nil {
			return
		}
		appendPacket(append(h, randBytes(size-len(h))...))
	}
}

func ipChecksum(ip []byte) uint16 {
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
