package dtl

import (
	"bufio"
	"bytes"
	"testing"
)

// FuzzUnwrapData feeds hostile bytes to every disguise header parser and to
// the confabulation responder. Invariants: no panic, a reported outer header
// length is inside the input.
func FuzzUnwrapData(f *testing.F) {
	zoo := PoolByName("full_chaos")
	for _, d := range zoo {
		f.Add([]byte(d.Name()))
	}
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add(make([]byte, 1500))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, d := range zoo {
			if n, ok := d.UnwrapData(data); ok && (n < 0 || n > len(data)) {
				t.Fatalf("%s: header length %d outside %d bytes", d.Name(), n, len(data))
			}
			_ = d.BuildProbeReply(data)
		}
	})
}

// FuzzHeaderRoundTrip checks SealHeader/OpenHeader stay consistent and never
// panic on arbitrary outer headers.
func FuzzHeaderRoundTrip(f *testing.F) {
	f.Add([]byte("mimic-header"), uint8(1), uint8(1), uint16(10), uint64(1))
	f.Add([]byte{}, uint8(0), uint8(0), uint16(0), uint64(0))
	f.Fuzz(func(t *testing.T, outer []byte, epoch, flags uint8, plen uint16, seq uint64) {
		if len(outer) > 64 {
			outer = outer[:64]
		}
		// OpenHeader only accepts fields that Valid() allows.
		validFlags := []uint8{FlagData, FlagDecoy, FlagSwitch, FlagTimeSyncReq, FlagTimeSyncResp, FlagFragment}
		fields := HeaderFields{
			EpochOffset:    int8(epoch%3) - 1,
			Flags:          validFlags[int(flags)%len(validFlags)],
			RealPayloadLen: plen,
			NonceSeq:       seq,
		}
		var key [32]byte
		copy(key[:], bytes.Repeat([]byte{7}, 32))
		hdr := SealHeader(&key, outer, fields)
		got, ok := OpenHeader(&key, outer, hdr[:])
		if !ok {
			t.Fatal("round trip failed")
		}
		if got != fields {
			t.Fatalf("header fields changed: %+v != %+v", got, fields)
		}
	})
}

// FuzzParseClientHello checks the cleartext TLS parser used before the
// fallback decision.
func FuzzParseClientHello(f *testing.F) {
	f.Add([]byte{22, 3, 1, 0, 5, 1, 0, 0, 1, 0})
	f.Add([]byte{22, 3, 1, 0, 0})
	f.Add(make([]byte, 600))
	f.Fuzz(func(t *testing.T, data []byte) {
		info, ok := parseClientHello(data)
		if ok && len(info.sessionID) > 32 {
			t.Fatalf("session id of %d bytes", len(info.sessionID))
		}
	})
}

// FuzzReadDTLFrame checks the stream framing, including padding frames.
func FuzzReadDTLFrame(f *testing.F) {
	f.Add(appendDTLFrame(nil, []byte("x")))
	f.Add(appendPaddingFrame(nil, 100))
	f.Add(append(appendDTLFrame(nil, []byte("a")), appendPaddingFrame(nil, 3)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bufio.NewReader(bytes.NewReader(data))
		for i := 0; i < 8; i++ {
			p, err := readDTLFrame(r)
			if err != nil {
				break
			}
			if p != nil && len(p) == 0 {
				t.Fatal("non-nil empty payload")
			}
		}
	})
}

// FuzzDecodeTimeSync checks the VRTC payload decoder.
func FuzzDecodeTimeSync(f *testing.F) {
	f.Add(make([]byte, 24))
	f.Add(EncodeTimeSync(1, 2, 3))
	f.Fuzz(func(t *testing.T, data []byte) {
		t1, t2, t3, ok := DecodeTimeSync(data)
		if ok && len(data) < timeSyncPayloadSize {
			t.Fatalf("accepted %d bytes", len(data))
		}
		if ok {
			_ = EncodeTimeSync(t1, t2, t3)
		}
	})
}
