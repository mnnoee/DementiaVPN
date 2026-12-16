package dtl

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFragmentHeaderRoundTripAndValidation(t *testing.T) {
	h := fragmentHeader{MsgID: 0x1122334455667788, OrigLen: 1312, Offset: 1195, Index: 1, Total: 2}
	raw := encodeFragmentHeader(h)
	if len(raw) != FragmentHeaderSize {
		t.Fatalf("header size = %d, want %d", len(raw), FragmentHeaderSize)
	}
	full := append(raw, bytes.Repeat([]byte{0xaa}, 117)...)
	got, ok := decodeFragmentHeader(full)
	if !ok || got != h {
		t.Fatalf("decode = %+v ok=%v, want %+v", got, ok, h)
	}

	bad := [][]byte{
		raw[:FragmentHeaderSize-1],
		func() []byte { b := append([]byte(nil), full...); binary.BigEndian.PutUint16(b[8:10], 0); return b }(),
		func() []byte { b := append([]byte(nil), full...); b[13] = 1; return b }(),
		func() []byte { b := append([]byte(nil), full...); b[12] = 2; return b }(),
		func() []byte { b := append([]byte(nil), full...); binary.BigEndian.PutUint16(b[10:12], 1300); return b }(),
		append(append([]byte(nil), raw...), nil...),
	}
	for i, b := range bad {
		if _, ok := decodeFragmentHeader(b); ok {
			t.Fatalf("malformed case %d accepted", i)
		}
	}
}

func TestFragmentSealBoundsAndReassemblyOutOfOrder(t *testing.T) {
	cfg := testBindConfig()
	a := NewBind(testSecret(), cfg)
	b := NewBind(testSecret(), cfg)
	keys := a.cache.currentKeys(a.now())
	payload := bytes.Repeat([]byte{0x5a, 0xa5}, 656) // 1312 B
	pkts, _, err := a.sealDataPayloads(keys, payload, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkts) < 2 {
		t.Fatalf("payload sealed into %d packets, want >=2 fragments", len(pkts))
	}
	for i, pkt := range pkts {
		if len(pkt) > DefaultFragmentPacketSize {
			t.Fatalf("fragment %d is %d bytes, above cap %d", i, len(pkt), DefaultFragmentPacketSize)
		}
	}
	peer := netip.MustParseAddrPort("198.51.100.1:51820")
	var got []byte
	// Deliver in reverse order: reassembly must not assume in-order arrival.
	for i := len(pkts) - 1; i >= 0; i-- {
		inner, _, ok := b.openPacket(pkts[i], peer)
		if !ok {
			t.Fatalf("fragment %d rejected", i)
		}
		if i == 0 {
			got = inner
		} else if len(inner) != 0 {
			t.Fatalf("fragment %d completed early with %d bytes", i, len(inner))
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled %d bytes, want %d", len(got), len(payload))
	}
	// Replaying a fragment must be rejected by the DTL replay filter.
	if inner, _, ok := b.openPacket(pkts[0], peer); ok && len(inner) != 0 {
		t.Fatal("replayed fragment was accepted")
	}
}

func TestFragmentIncompleteDiscardedAndBounded(t *testing.T) {
	cfg := testBindConfig()
	a := NewBind(testSecret(), cfg)
	keys := a.cache.currentKeys(a.now())
	payload := bytes.Repeat([]byte{0x11}, 1312)
	pkts, _, err := a.sealDataPayloads(keys, payload, true)
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("198.51.100.2:51820")
	// Drop the second fragment: the first is buffered and returns no payload.
	if inner, _, ok := a.openPacket(pkts[0], peer); !ok || len(inner) != 0 {
		t.Fatalf("incomplete fragment result ok=%v len=%d", ok, len(inner))
	}
	a.fragMu.Lock()
	n := len(a.frags)
	a.fragMu.Unlock()
	if n == 0 {
		t.Fatal("expected a pending reassembly group")
	}
	a.resetFragments()
	a.fragMu.Lock()
	n = len(a.frags)
	a.fragMu.Unlock()
	if n != 0 {
		t.Fatalf("reset left %d groups", n)
	}

	// Conflicting metadata for the same message id must drop the group.
	raw := encodeFragmentHeader(fragmentHeader{MsgID: 9, OrigLen: 1312, Offset: 0, Index: 0, Total: 2})
	raw = append(raw, make([]byte, 600)...)
	if got := a.reassembleFragment(peer, raw); got != nil {
		t.Fatal("single fragment completed")
	}
	bad := encodeFragmentHeader(fragmentHeader{MsgID: 9, OrigLen: 1200, Offset: 600, Index: 1, Total: 2})
	bad = append(bad, make([]byte, 600)...)
	if got := a.reassembleFragment(peer, bad); got != nil {
		t.Fatal("conflicting group completed")
	}
}

func TestBindSendFragmentsUnderOuterCap(t *testing.T) {
	a := NewBind(testSecret(), testBindConfig())
	b := NewBind(testSecret(), testBindConfig())
	openTestBind(t, a)
	portB := openTestBind(t, b)
	// Do not run b.receive: read raw datagrams from b's socket to inspect the
	// outer packet sizes, then unwrap through openPacket.
	payload := bytes.Repeat([]byte{0x77}, 1312)
	if err := a.Send([][]byte{payload}, endpointFor(t, b, portB)); err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("127.0.0.1:51820")
	var got []byte
	for i := 0; i < 8; i++ {
		raw := readRaw(t, b, 2*time.Second)
		if raw == nil {
			t.Fatal("timed out waiting for raw fragments")
		}
		if len(raw) > DefaultFragmentPacketSize {
			t.Fatalf("outer datagram %d exceeds cap %d", len(raw), DefaultFragmentPacketSize)
		}
		inner, _, ok := b.openPacket(raw, peer)
		if !ok {
			t.Fatalf("outer datagram %d failed authentication", i)
		}
		if len(inner) > 0 {
			got = inner
			break
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled %d bytes, want %d", len(got), len(payload))
	}
}

func TestFragmentDisabledAllowsLargeOuter(t *testing.T) {
	cfg := testBindConfig()
	cfg.FragmentMaxPacketSize = -1
	a := NewBind(testSecret(), cfg)
	keys := a.cache.currentKeys(a.now())
	payload := bytes.Repeat([]byte{0x33}, 1312)
	pkts, _, err := a.sealDataPayloads(keys, payload, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkts) != 1 {
		t.Fatalf("disabled fragmentation produced %d packets", len(pkts))
	}
	if len(pkts[0]) <= DefaultFragmentPacketSize {
		t.Fatalf("expected legacy packet above %d, got %d", DefaultFragmentPacketSize, len(pkts[0]))
	}
}

func TestFragmentConfigTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl]
fragment_max_packet_size = 1180
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := BindConfigFromTOML(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FragmentMaxPacketSize != 1180 {
		t.Fatalf("fragment max = %d, want 1180", cfg.FragmentMaxPacketSize)
	}
	b := NewBind(testSecret(), cfg)
	if b.cfg.FragmentMaxPacketSize != 1180 {
		t.Fatalf("bind fragment max = %d, want 1180", b.cfg.FragmentMaxPacketSize)
	}
	def := NewBind(testSecret(), testBindConfig())
	if def.cfg.FragmentMaxPacketSize != DefaultFragmentPacketSize {
		t.Fatalf("default fragment max = %d, want %d", def.cfg.FragmentMaxPacketSize, DefaultFragmentPacketSize)
	}
}
