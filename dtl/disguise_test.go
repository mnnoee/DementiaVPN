package dtl

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestZooDisguises(t *testing.T) {
	for _, d := range Zoo() {
		t.Run(d.Name(), func(t *testing.T) {
			for _, init := range []bool{false, true} {
				total := d.MinSessionInitSize()
				if total < d.HeaderLen(init)+HeaderSize {
					total = d.HeaderLen(init) + HeaderSize + 64
				}
				var h []byte
				var err error
				if init {
					h, err = d.BuildSessionInit(bytes.NewReader(fixedBytes(512, 0x11)), total)
				} else {
					h, err = d.WrapData(bytes.NewReader(fixedBytes(512, 0x11)), total)
				}
				if err != nil {
					t.Fatalf("init=%v: %v", init, err)
				}
				if len(h) > d.HeaderLen(init) {
					t.Fatalf("init=%v: header %d bytes, HeaderLen says %d", init, len(h), d.HeaderLen(init))
				}
				extra := total - len(h)
				if extra < 0 {
					extra = 0
				}
				outer, ok := d.UnwrapData(append(append([]byte{}, h...), make([]byte, extra)...))
				if !ok || outer != len(h) {
					t.Fatalf("init=%v: unwrap = %d, %v; want %d, true (hdr %x)", init, outer, ok, len(h), h)
				}
				if lo, hi := d.DefaultPortRange(); lo > hi {
					t.Fatalf("invalid port range %d-%d", lo, hi)
				}
			}
			// At least 8 bytes must differ between two builds, otherwise the
			// header nonce has too little entropy.
			h1, _ := d.WrapData(bytes.NewReader(fixedBytes(512, 0x22)), d.HeaderLen(false)+HeaderSize)
			h2, _ := d.WrapData(bytes.NewReader(fixedBytes(512, 0x33)), d.HeaderLen(false)+HeaderSize)
			diff := 0
			for i := range h1 {
				if h1[i] != h2[i] {
					diff++
				}
			}
			if diff < 8 {
				t.Fatalf("only %d varying header bytes, need at least 8", diff)
			}
			reply := d.BuildProbeReply([]byte{0x01, 0x02, 0x03, 0x04, 0x05})
			if len(reply) == 0 {
				t.Fatal("empty probe reply")
			}
		})
	}
}

func fixedBytes(n int, v byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

func TestQUICInitialStructure(t *testing.T) {
	d := quicDisguise{}
	const total = 1200
	h, err := d.BuildSessionInit(bytes.NewReader(fixedBytes(64, 0x5a)), total)
	if err != nil {
		t.Fatal(err)
	}
	if h[0] != 0xc3 {
		t.Fatalf("first byte %#x, want 0xc3", h[0])
	}
	if v := binary.BigEndian.Uint32(h[1:5]); v != 1 {
		t.Fatalf("version %#x, want 1", v)
	}
	if h[5] != 8 || h[14] != 4 {
		t.Fatalf("unexpected CID lengths %d/%d", h[5], h[14])
	}
	length, n, ok := parseQuicVarint(h[20:])
	if !ok || n != 2 {
		t.Fatal("length is not a 2-byte varint")
	}
	if int(length) != total-(20+2) {
		t.Fatalf("length %d, want %d", length, total-22)
	}
	if outer, ok := d.UnwrapData(append(h, make([]byte, total-len(h))...)); !ok || outer != len(h) {
		t.Fatalf("unwrap = %d, %v", outer, ok)
	}
}

func TestSTUNMessageLength(t *testing.T) {
	d := stunDisguise{}
	const total = 300
	h, err := d.BuildSessionInit(bytes.NewReader(fixedBytes(64, 0x77)), total)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(h[4:8]) != 0x2112a442 {
		t.Fatal("bad magic cookie")
	}
	if got := int(binary.BigEndian.Uint16(h[2:4])); got != total-stunHeaderLen {
		t.Fatalf("message length %d, want %d", got, total-stunHeaderLen)
	}
}

func TestProtocolPools(t *testing.T) {
	pools := DefaultPools()
	for name, pool := range pools {
		if len(pool) == 0 {
			t.Fatalf("pool %q is empty", name)
		}
	}
	strict := PoolByName("strict")
	if len(strict) != 4 {
		t.Fatalf("strict pool has %d entries, want 4", len(strict))
	}
	if got := PoolByName("nope"); len(got) != len(strict) {
		t.Fatal("unknown pool did not fall back to strict")
	}
	if len(PoolByName("full_chaos")) != len(Zoo()) {
		t.Fatal("full_chaos does not contain the whole zoo")
	}
}

func TestTemplateLengthField(t *testing.T) {
	d := radiusDisguise()
	h, err := d.BuildSessionInit(bytes.NewReader(fixedBytes(64, 0x01)), 400)
	if err != nil {
		t.Fatal(err)
	}
	if got := int(binary.BigEndian.Uint16(h[2:4])); got != 400 {
		t.Fatalf("radius length field %d, want 400", got)
	}
	if _, ok := d.UnwrapData(append(h, make([]byte, 400-len(h))...)); !ok {
		t.Fatal("radius header rejected")
	}
}

// TestDNSQNamePrintable: the DNS QNAME label must be a valid hostname label.
// Random bytes made nDPI 6.1 flag "Non-Printable/Invalid Chars Detected" and
// "Malformed Packet" on every DNS-disguised flow.
func TestDNSQNamePrintable(t *testing.T) {
	d := dnsDisguise{}
	h, err := d.WrapData(bytes.NewReader(fixedBytes(512, 0xaa)), dnsOuterLen+HeaderSize+64)
	if err != nil {
		t.Fatal(err)
	}
	if int(h[12]) != dnsLabelLen {
		t.Fatalf("label length = %d, want %d", h[12], dnsLabelLen)
	}
	for i := 13; i < 13+dnsLabelLen; i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			t.Fatalf("QNAME byte %d = %#x is not alphanumeric", i, c)
		}
	}
	if h[13+dnsLabelLen] != 0 {
		t.Fatalf("QNAME not terminated: %#x", h[13+dnsLabelLen])
	}
}

func TestFilterDisguisesBySize(t *testing.T) {
	pool := []Disguise{dnsDisguise{}, ntpDisguise(), coapDisguise(), stunDisguise{}}
	got := filterDisguisesBySize(pool, MaxUDPPayload)
	if len(got) != 1 || got[0].Name() != "stun" {
		names := make([]string, len(got))
		for i, d := range got {
			names[i] = d.Name()
		}
		t.Fatalf("at %d bytes kept %v, want [stun]", MaxUDPPayload, names)
	}
	got = filterDisguisesBySize(pool, 1000)
	if len(got) != 3 {
		t.Fatalf("at 1000 bytes kept %d, want dns+coap+stun", len(got))
	}
	// A pool where nothing fits falls back to the original list.
	if got := filterDisguisesBySize([]Disguise{ntpDisguise()}, 1472); len(got) != 1 {
		t.Fatalf("fallback pool = %d disguises, want 1", len(got))
	}
}

func TestStrictPoolSkipsSmallDisguises(t *testing.T) {
	b := NewBind(testSecret(), BindConfig{})
	defer b.Close()
	for _, d := range b.disguises {
		if d.Name() == "dns" || d.Name() == "ntp" {
			t.Fatalf("strict data plane kept %s at full packet size", d.Name())
		}
	}
	if len(b.disguises) != 2 {
		t.Fatalf("strict data plane has %d disguises, want quic+stun", len(b.disguises))
	}
}

func TestDTLSDisguiseStructure(t *testing.T) {
	d := dtlsDisguise{}
	if d.PortMode() != PortModeAny {
		t.Fatal("DTLS must use PortModeAny")
	}
	r := bytes.NewReader(fixedBytes(512, 0x3c))
	h, err := d.BuildSessionInit(r, d.MinSessionInitSize())
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != dtlsInitOuterLen || h[0] != 0x16 || h[1] != 0xfe || h[2] != 0xfd {
		t.Fatalf("bad DTLS init record header %x", h[:13])
	}
	if got := int(binary.BigEndian.Uint16(h[11:13])); got != dtlsHandshakeHdrLen+87 {
		t.Fatalf("ClientHello record len = %d", got)
	}
	if h[13] != 0x01 || h[112] != 0x17 || h[113] != 0xfe || h[114] != 0xfd {
		t.Fatalf("bad DTLS handshake/app-data framing %x", h[108:125])
	}
	if got := int(binary.BigEndian.Uint16(h[123:125])); got != d.MinSessionInitSize()-dtlsInitOuterLen {
		t.Fatalf("second DTLS record length = %d", got)
	}
	full := append(append([]byte{}, h...), make([]byte, d.MinSessionInitSize()-len(h))...)
	if outer, ok := d.UnwrapData(full); !ok || outer != dtlsInitOuterLen {
		t.Fatalf("UnwrapData init = %d,%v", outer, ok)
	}
	bits := 0
	for _, b := range h {
		bits += bitsSet8(b)
	}
	if bits*10 > 34*len(h) {
		t.Fatalf("DTLS init ClientHello popcount %d/%d = %.3f > 3.4", bits, len(h), float64(bits)/float64(len(h)))
	}
	w, err := d.WrapData(bytes.NewReader(fixedBytes(512, 0x55)), 300)
	if err != nil {
		t.Fatal(err)
	}
	if w[0] != 0x17 || w[1] != 0xfe || w[2] != 0xfd {
		t.Fatalf("bad DTLS app data header %x", w[:13])
	}
	if got := int(binary.BigEndian.Uint16(w[11:13])); got != 300-dtlsRecordHeaderLen {
		t.Fatalf("app data record length = %d", got)
	}
	full = append(append([]byte{}, w...), make([]byte, 300-len(w))...)
	if outer, ok := d.UnwrapData(full); !ok || outer != dtlsDataOuterLen {
		t.Fatalf("UnwrapData app = %d,%v", outer, ok)
	}
	reply := d.BuildProbeReply(h)
	if len(reply) < 25 || reply[0] != 0x16 || reply[13] != 0x03 {
		t.Fatalf("bad DTLS probe reply %x", reply)
	}
	foundGM, foundChaos := false, false
	for _, x := range DefaultPools()["gaming_media"] {
		if x.Name() == "dtls" {
			foundGM = true
		}
	}
	for _, x := range DefaultPools()["full_chaos"] {
		if x.Name() == "dtls" {
			foundChaos = true
		}
	}
	if !foundGM || !foundChaos {
		t.Fatalf("dtls missing from pools: gaming_media=%v full_chaos=%v", foundGM, foundChaos)
	}
}
