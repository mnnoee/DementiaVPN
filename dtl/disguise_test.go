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
