package dtl

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dementia/conn"
)

type recordCarrier struct {
	mu   sync.Mutex
	pkts [][]byte
}

func (c *recordCarrier) Open(port uint16) (uint16, error) { return port, nil }
func (c *recordCarrier) Close() error                     { return nil }
func (c *recordCarrier) SetMark(uint32) error             { return nil }
func (c *recordCarrier) SendTo(pkt []byte, addr netip.AddrPort) error {
	c.mu.Lock()
	c.pkts = append(c.pkts, append([]byte(nil), pkt...))
	c.mu.Unlock()
	return nil
}
func (c *recordCarrier) Receive([][]byte, []int, []conn.Endpoint) (int, error) {
	return 0, nil
}
func (c *recordCarrier) Rotate() error   { return nil }
func (c *recordCarrier) Prepare() error  { return nil }
func (c *recordCarrier) Activate() error { return nil }
func (c *recordCarrier) BatchSize() int  { return 1 }
func (c *recordCarrier) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pkts)
}
func (c *recordCarrier) snapshot() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.pkts))
	for i := range c.pkts {
		out[i] = append([]byte(nil), c.pkts[i]...)
	}
	return out
}

func newParanoidBind(t *testing.T, carrier Carrier, ps int) *Bind {
	t.Helper()
	cfg := testBindConfig()
	cfg.Carrier = carrier
	cfg.Paranoid = ParanoidConfig{
		Enabled:    true,
		Interval:   time.Hour,
		PacketSize: ps,
	}
	b := NewBind(testSecret(), cfg)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func TestParanoidConstantSizeAndReassembly(t *testing.T) {
	rec := &recordCarrier{}
	b := newParanoidBind(t, rec, 200)
	ep, err := b.ParseEndpoint("198.51.100.2:443")
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0x42}, 500)
	if err := b.Send([][]byte{payload}, ep); err != nil {
		t.Fatal(err)
	}
	if rec.len() != 0 {
		t.Fatalf("paranoid Send emitted %d packets immediately, want 0", rec.len())
	}

	rx := NewBind(testSecret(), testBindConfig())
	peer := netip.MustParseAddrPort("198.51.100.1:443")
	var got []byte
	ticks := 0
	for got == nil && ticks < 12 {
		b.slotMu.Lock()
		b.paranoidTickLocked()
		b.slotMu.Unlock()
		ticks++
		if rec.len() < ticks {
			t.Fatalf("tick %d did not emit a packet", ticks)
		}
		pkt := rec.snapshot()[ticks-1]
		if len(pkt) != 200 {
			t.Fatalf("tick %d emitted %d bytes, want constant 200", ticks, len(pkt))
		}
		inner, _, ok := rx.openPacket(pkt, peer)
		if !ok {
			t.Fatalf("tick %d packet failed authentication", ticks)
		}
		if len(inner) > 0 {
			got = inner
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled %d bytes, want %d", len(got), len(payload))
	}
	if ticks < 5 {
		t.Fatalf("expected init + 4 fragments, only %d ticks", ticks)
	}
	// Idle: the next tick must still emit a constant-size decoy.
	b.slotMu.Lock()
	b.paranoidTickLocked()
	b.slotMu.Unlock()
	last := rec.snapshot()[rec.len()-1]
	if len(last) != 200 {
		t.Fatalf("idle decoy size = %d, want 200", len(last))
	}
	if inner, _, ok := rx.openPacket(last, peer); !ok || len(inner) != 0 {
		t.Fatalf("idle packet ok=%v len=%d, want authenticated decoy", ok, len(inner))
	}
}

func TestParanoidQueueBoundedDropsOldest(t *testing.T) {
	rec := &recordCarrier{}
	cfg := testBindConfig()
	cfg.Carrier = rec
	cfg.Paranoid = ParanoidConfig{
		Enabled:    true,
		Interval:   time.Hour,
		PacketSize: 200,
		MaxQueue:   2,
		MaxQueueB:  4096,
	}
	b := NewBind(testSecret(), cfg)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	ep, _ := b.ParseEndpoint("198.51.100.3:443")
	p1 := bytes.Repeat([]byte{1}, 100)
	p2 := bytes.Repeat([]byte{2}, 100)
	p3 := bytes.Repeat([]byte{3}, 100)
	for _, p := range [][]byte{p1, p2, p3} {
		if err := b.Send([][]byte{p}, ep); err != nil {
			t.Fatal(err)
		}
	}
	b.slotMu.Lock()
	defer b.slotMu.Unlock()
	if len(b.paranoidQueue) != 2 {
		t.Fatalf("queue len = %d, want 2", len(b.paranoidQueue))
	}
	if !bytes.Equal(b.paranoidQueue[0], p2) || !bytes.Equal(b.paranoidQueue[1], p3) {
		t.Fatal("oldest payload was not dropped")
	}
}

func TestParanoidBackgroundEmitsConstantly(t *testing.T) {
	rec := &recordCarrier{}
	cfg := testBindConfig()
	cfg.Carrier = rec
	cfg.Paranoid = ParanoidConfig{
		Enabled:    true,
		Interval:   3 * time.Millisecond,
		PacketSize: 200,
	}
	b := NewBind(testSecret(), cfg)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	ep, _ := b.ParseEndpoint("198.51.100.4:443")
	if err := b.Send([][]byte{[]byte("hello")}, ep); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for rec.len() < 6 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	pkts := rec.snapshot()
	if len(pkts) < 6 {
		t.Fatalf("background emitted only %d packets, want >=6", len(pkts))
	}
	for i, p := range pkts {
		if len(p) != 200 {
			t.Fatalf("packet %d size = %d, want 200", i, len(p))
		}
	}
}

func TestParanoidConfigTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.paranoid]
enabled = true
interval_ms = 25
packet_size = 180
max_queue_packets = 64
max_queue_bytes = 65536
jitter_ms = 0.5
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := BindConfigFromTOML(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Paranoid.Enabled || cfg.Paranoid.Interval != 25*time.Millisecond ||
		cfg.Paranoid.Jitter != 500*time.Microsecond ||
		cfg.Paranoid.PacketSize != 180 || cfg.Paranoid.MaxQueue != 64 ||
		cfg.Paranoid.MaxQueueB != 65536 {
		t.Fatalf("unexpected paranoid config: %+v", cfg.Paranoid)
	}
	b := NewBind(testSecret(), cfg)
	if b.cfg.Paranoid.PacketSize != 180 || b.cfg.Paranoid.Interval != 25*time.Millisecond {
		t.Fatalf("normalized paranoid config: %+v", b.cfg.Paranoid)
	}
	bad := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.paranoid]
enabled = true
packet_size = 32
`
	badPath := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BindConfigFromTOML(badPath); err == nil {
		t.Fatal("paranoid packet_size below 64 accepted")
	}
}

func TestParanoidSuppressesReverseCover(t *testing.T) {
	cfg := testBindConfig()
	cfg.Paranoid = ParanoidConfig{Enabled: true, Interval: time.Hour, PacketSize: 172}
	cfg.ReverseCoverDelay = 5 * time.Millisecond
	cfg.MultiIP = MultiIPConfig{Enabled: true, Role: "server"}
	b := NewBind(testSecret(), cfg)
	addr := netip.MustParseAddrPort("198.51.100.9:40000")
	b.scheduleCoverDecoy(coverKey{addr: addr, local: netip.MustParseAddr("10.30.2.10")})
	b.coverMu.Lock()
	n := len(b.coverSeen)
	b.coverMu.Unlock()
	if n != 0 {
		t.Fatalf("paranoid mode scheduled %d reverse-cover decoys", n)
	}
}

func TestParanoidJitterBounds(t *testing.T) {
	cfg := testBindConfig()
	cfg.Paranoid = ParanoidConfig{Enabled: true, Interval: 20 * time.Millisecond, Jitter: 500 * time.Microsecond, PacketSize: 172}
	b := NewBind(testSecret(), cfg)
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d := b.paranoidNextInterval()
		if d < 19500*time.Microsecond || d > 20500*time.Microsecond {
			t.Fatalf("jittered interval %v outside [19.5,20.5]ms", d)
		}
		seen[d] = true
	}
	if len(seen) < 20 {
		t.Fatalf("jitter produced only %d distinct intervals", len(seen))
	}
}

func TestParanoidVBRAndVADFragmentReassembly(t *testing.T) {
	rec := &recordCarrier{}
	samples := []int{110, 132, 165, 220}
	cfg := testBindConfig()
	cfg.Carrier = rec
	cfg.Paranoid = ParanoidConfig{
		Enabled:       true,
		Interval:      20 * time.Millisecond,
		Jitter:        500 * time.Microsecond,
		SizeSamples:   samples,
		VADEnabled:    true,
		TalkMean:      100 * time.Millisecond,
		SilenceMean:   200 * time.Millisecond,
		DTXInterval:   200 * time.Millisecond,
		DTXPacketSize: 64,
	}
	tx := NewBind(testSecret(), cfg)
	rx := NewBind(testSecret(), testBindConfig())
	if _, _, err := tx.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Close() })

	ep, _ := tx.ParseEndpoint("198.51.100.8:5004")
	orig := make([]byte, 1400)
	for i := range orig {
		orig[i] = byte((i*37 + 13) & 0xff)
	}
	if err := tx.Send([][]byte{orig}, ep); err != nil {
		t.Fatal(err)
	}

	allowed := map[int]bool{64: true, 110: true, 132: true, 165: true, 220: true}
	seenSizes := map[int]int{}
	sawTalkStep := false
	sawDTXStep := false
	for i := 0; i < 400; i++ {
		tx.slotMu.Lock()
		step := tx.paranoidTickLocked()
		tx.slotMu.Unlock()
		if step >= 19*time.Millisecond && step <= 21*time.Millisecond {
			sawTalkStep = true
		}
		if step >= 199*time.Millisecond && step <= 201*time.Millisecond {
			sawDTXStep = true
		}
	}
	if !sawTalkStep || !sawDTXStep {
		t.Fatalf("expected both talk and DTX steps, got talk=%v dtx=%v", sawTalkStep, sawDTXStep)
	}

	pkts := rec.snapshot()
	if len(pkts) < 100 {
		t.Fatalf("too few packets emitted: %d", len(pkts))
	}
	var got []byte
	src := netip.MustParseAddrPort("198.51.100.9:50000")
	for i, p := range pkts {
		if !allowed[len(p)] {
			t.Fatalf("packet %d unexpected size %d", i, len(p))
		}
		seenSizes[len(p)]++
		out, _, ok := rx.openPacket(p, src)
		if !ok {
			t.Fatalf("packet %d failed auth", i)
		}
		if len(out) > 0 {
			got = append([]byte(nil), out...)
		}
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("reassembled payload mismatch: got %d bytes, want %d", len(got), len(orig))
	}
	if len(seenSizes) < 4 {
		t.Fatalf("expected VBR + DTX size variety, saw only %v", seenSizes)
	}
}

func TestParanoidVBRVADConfigTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vbr.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.paranoid]
enabled = true
interval_ms = 20
jitter_ms = 0.5
size_samples = [110, 125, 140, 180]
vad_enabled = true
talk_mean_ms = 1200
silence_mean_ms = 800
dtx_interval_ms = 200
dtx_packet_size = 64
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := BindConfigFromTOML(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Paranoid.VADEnabled || len(cfg.Paranoid.SizeSamples) != 4 ||
		cfg.Paranoid.TalkMean != 1200*time.Millisecond ||
		cfg.Paranoid.SilenceMean != 800*time.Millisecond ||
		cfg.Paranoid.DTXInterval != 200*time.Millisecond ||
		cfg.Paranoid.DTXPacketSize != 64 {
		t.Fatalf("unexpected VBR/VAD config: %+v", cfg.Paranoid)
	}
}
