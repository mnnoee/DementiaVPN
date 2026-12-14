package dtl

import (
	"bytes"
	"testing"
)

func testHeaderKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

func TestHeaderRoundTrip(t *testing.T) {
	key := testHeaderKey(1)
	outer := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	cases := []HeaderFields{
		{EpochOffset: 0, Flags: FlagData, RealPayloadLen: 148, NonceSeq: 0},
		{EpochOffset: -1, Flags: FlagDecoy, RealPayloadLen: 0, NonceSeq: 1},
		{EpochOffset: 1, Flags: FlagSwitch, RealPayloadLen: 65535, NonceSeq: 1 << 63},
	}
	for _, fields := range cases {
		hdr := SealHeader(&key, outer, fields)
		got, ok := OpenHeader(&key, outer, hdr[:])
		if !ok {
			t.Fatalf("header failed to open: %+v", fields)
		}
		if got != fields {
			t.Fatalf("round trip mismatch: got %+v want %+v", got, fields)
		}
	}
}

func TestHeaderDifferentOuterHeaders(t *testing.T) {
	key := testHeaderKey(2)
	a := bytes.Repeat([]byte{0x11}, 20)
	b := append([]byte(nil), a...)
	b[19] ^= 0xff
	fields := HeaderFields{Flags: FlagData, RealPayloadLen: 42, NonceSeq: 7}
	hdr := SealHeader(&key, a, fields)

	if _, ok := OpenHeader(&key, b, hdr[:]); ok {
		t.Fatal("header opened with a different outer header")
	}
	if _, ok := OpenHeader(&key, a, hdr[:]); !ok {
		t.Fatal("header failed with the original outer header")
	}
}

func TestHeaderTamper(t *testing.T) {
	key := testHeaderKey(3)
	outer := bytes.Repeat([]byte{0x22}, 15)
	hdr := SealHeader(&key, outer, HeaderFields{Flags: FlagData, RealPayloadLen: 10, NonceSeq: 99})

	for i := range hdr {
		mutated := hdr
		mutated[i] ^= 0x01
		if _, ok := OpenHeader(&key, outer, mutated[:]); ok {
			t.Fatalf("tampered header byte %d accepted", i)
		}
	}
}

func TestHeaderWrongKey(t *testing.T) {
	outer := bytes.Repeat([]byte{0x33}, 12)
	hdr := SealHeader(ptrKey(testHeaderKey(4)), outer, HeaderFields{Flags: FlagData, NonceSeq: 1})
	if _, ok := OpenHeader(ptrKey(testHeaderKey(5)), outer, hdr[:]); ok {
		t.Fatal("header opened with a wrong key")
	}
}

func ptrKey(k [32]byte) *[32]byte { return &k }

func TestHeaderShort(t *testing.T) {
	key := testHeaderKey(6)
	if _, ok := OpenHeader(&key, []byte{1, 2, 3}, []byte{1, 2, 3}); ok {
		t.Fatal("short header accepted")
	}
}
