package dtl

import (
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

func newBenchBind() *Bind {
	return NewBind(testSecret(), BindConfig{
		Carrier:              noopCarrier{},
		ProtocolPool:         "strict",
		PortHopping:          true,
		MaxRotationsPerEpoch: 1 << 30,
		VolumeProfile:        VolumeProfileConfig{Mode: "unlimited"},
	})
}

func BenchmarkWrap(b *testing.B) {
	bind := newBenchBind()
	keys := bind.cache.currentKeys(bind.now())
	payload := make([]byte, 1280)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt, err := bind.seal(keys, uint64(i+1), FlagData, payload, false)
		if err != nil {
			b.Fatal(err)
		}
		if len(pkt) == 0 {
			b.Fatal("empty packet")
		}
	}
}

func BenchmarkUnwrap(b *testing.B) {
	sender := newBenchBind()
	receiver := newBenchBind()
	keys := sender.cache.currentKeys(sender.now())
	payload := make([]byte, 1280)
	peer := netip.MustParseAddrPort("198.51.100.1:443")

	// Pre-build a pool of sealed packets with monotonic nonces so each iteration
	// exercises the full openPacket + replay check path without sealing cost.
	const poolSize = 4096
	pkts := make([][]byte, poolSize)
	for i := 0; i < poolSize; i++ {
		pkt, err := sender.seal(keys, uint64(i+1), FlagData, payload, false)
		if err != nil {
			b.Fatal(err)
		}
		pkts[i] = pkt
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx := i % poolSize
		if idx == 0 && i > 0 {
			b.StopTimer()
			receiver.replayMu.Lock()
			clear(receiver.replay)
			receiver.replayMu.Unlock()
			b.StartTimer()
		}
		inner, _, ok := receiver.openPacket(pkts[idx], peer)
		if !ok || len(inner) != len(payload) {
			b.Fatalf("openPacket failed at %d", i)
		}
	}
}

func BenchmarkWrapUnwrapRoundTrip(b *testing.B) {
	sender := newBenchBind()
	receiver := newBenchBind()
	keys := sender.cache.currentKeys(sender.now())
	payload := make([]byte, 1280)
	peer := netip.MustParseAddrPort("198.51.100.2:443")

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt, err := sender.seal(keys, uint64(i+1), FlagData, payload, false)
		if err != nil {
			b.Fatal(err)
		}
		inner, _, ok := receiver.openPacket(pkt, peer)
		if !ok || len(inner) != len(payload) {
			b.Fatalf("round-trip failed at %d", i)
		}
	}
}

func BenchmarkDisguiseWrapUnwrap(b *testing.B) {
	d := PoolByName("strict")[0]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hdr, err := d.WrapData(rand.Reader, 1320)
		if err != nil {
			b.Fatal(err)
		}
		if n, ok := d.UnwrapData(hdr); !ok || n == 0 {
			b.Fatal("UnwrapData failed")
		}
	}
}

func BenchmarkRotateAndSwitch(b *testing.B) {
	bind := newBenchBind()
	keys := bind.cache.currentKeys(bind.now())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !bind.rotateAndSwitch(keys) {
			b.Fatal("rotateAndSwitch returned false")
		}
	}
}

func BenchmarkVolumeShaperDelay(b *testing.B) {
	shaper := newVolumeShaperSeeded(7)
	prof := &TrafficProfile{
		Name:           "voice_call",
		SizeQuantiles:  []int{96, 160, 320},
		IATQuantilesMS: []float64{2.0, 5.0, 12.0, 25.0, 45.0},
		MaxPacketSize:  MaxUDPPayload,
	}
	now := time.Unix(1_700_000_000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = shaper.Delay(prof, now)
		now = now.Add(time.Millisecond)
	}
}
