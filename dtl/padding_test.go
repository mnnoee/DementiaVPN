package dtl

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestPaddedSizeBounds(t *testing.T) {
	p := DefaultTrafficProfile()
	rng := rand.New(rand.NewSource(1))
	for current := 0; current <= MaxUDPPayload; current += 7 {
		target := p.PaddedSize(rng, current)
		if target < current {
			t.Fatalf("padding shrank packet from %d to %d", current, target)
		}
		if target > MaxUDPPayload {
			t.Fatalf("padding grew packet to %d, above %d", target, MaxUDPPayload)
		}
	}
}

func TestPaddedSizeProfileLimit(t *testing.T) {
	p := &TrafficProfile{
		SizeQuantiles: []int{100, 200, 5000},
		MaxPacketSize: 300,
	}
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 1000; i++ {
		target := p.PaddedSize(rng, 50)
		if target > 300 {
			t.Fatalf("target %d exceeds profile max 300", target)
		}
	}
}

func TestFillPaddingFragments(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	dst := make([]byte, 100)
	fragments := [][]byte{[]byte("abcdef"), []byte("0123456789")}
	FillPadding(dst, fragments, rng)
	for i, b := range dst {
		if b == 0 {
			t.Fatalf("byte %d left empty", i)
		}
	}
}

func TestFillPaddingNoFragments(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	dst := make([]byte, 32)
	FillPadding(dst, [][]byte{{}, nil}, rng)
	if bytes.Equal(dst, make([]byte, 32)) {
		t.Fatal("random fallback left the buffer zeroed")
	}
}

func TestInitPacketGFWPopcountExemption(t *testing.T) {
	cfg := testBindConfig()
	cfg.Disguises = []Disguise{quicDisguise{}, stunDisguise{}, dtlsDisguise{}, dnsDisguise{}, ntpDisguise()}
	b := NewBind(testSecret(), cfg)
	keys := b.cache.currentKeys(b.now())
	for idx := range cfg.Disguises {
		b.activeDisguise.Store(uint32(idx))
		b.slotDisguise.Store(uint32(idx))
		for n := 0; n < 100; n++ {
			pkt, err := b.seal(keys, uint64(n+1), FlagDecoy, nil, true)
			if err != nil {
				t.Fatalf("disguise %d: seal init: %v", idx, err)
			}
			bits := 0
			for _, by := range pkt {
				bits += bitsSet8(by)
			}
			if bits*10 > 34*len(pkt) {
				t.Fatalf("disguise %d: init packet popcount %d/%d = %.3f > 3.4",
					idx, bits, len(pkt), float64(bits)/float64(len(pkt)))
			}
			if _, ok := cfg.Disguises[idx].(sizeAligner); ok && len(pkt)%4 != 0 {
				t.Fatalf("disguise %d: init packet outer len %d not aligned to 4", idx, len(pkt))
			}
		}
	}
}

func TestSamplePaddedSizeHistogram(t *testing.T) {
	p := &TrafficProfile{
		SizeHistogram: [][2]int{{48, 1}, {1200, 1}},
		MaxPacketSize: MaxUDPPayload,
	}
	rng := rand.New(rand.NewSource(5))
	small, large := 0, 0
	for i := 0; i < 1000; i++ {
		target := p.SamplePaddedSize(rng, 40)
		if target != 48 && target != 1200 {
			t.Fatalf("unexpected sampled target %d", target)
		}
		if target == 48 {
			small++
		} else {
			large++
		}
	}
	if small < 400 || large < 400 {
		t.Fatalf("histogram not sampled proportionally: small=%d large=%d", small, large)
	}
	if got := p.SamplePaddedSize(rng, 1400); got != 1400 {
		t.Fatalf("sampling shrank packet: %d", got)
	}
}

func TestCompactDecoyPackets(t *testing.T) {
	cfg := testBindConfig()
	cfg.Profile = &TrafficProfile{
		Name:          "bulk",
		SizeQuantiles: []int{1200, 1448},
		SizeHistogram: [][2]int{{128, 1}, {1200, 8}, {1448, 11}},
		MaxPacketSize: MaxUDPPayload,
	}
	cfg.Disguises = []Disguise{quicDisguise{}, stunDisguise{}, dtlsDisguise{}, dnsDisguise{}, ntpDisguise()}
	b := NewBind(testSecret(), cfg)
	keys := b.cache.currentKeys(b.now())
	for idx := range b.disguises {
		b.activeDisguise.Store(uint32(idx))
		b.slotDisguise.Store(uint32(idx))
		baseLen := b.disguises[idx].HeaderLen(false) + HeaderSize
		for n := 0; n < 50; n++ {
			pkt, err := b.seal(keys, uint64(n+1), FlagDecoy, nil, false)
			if err != nil {
				t.Fatalf("disguise %d: seal decoy: %v", idx, err)
			}
			if baseLen <= 52 {
				if len(pkt) < baseLen || len(pkt) > 52 {
					t.Fatalf("disguise %d: compact decoy outer len %d outside %d..52", idx, len(pkt), baseLen)
				}
			} else if len(pkt) != baseLen {
				t.Fatalf("disguise %d: compact decoy outer len %d != base %d", idx, len(pkt), baseLen)
			}
			if _, ok := b.disguises[idx].(sizeAligner); ok && len(pkt)%4 != 0 {
				t.Fatalf("disguise %d: compact decoy outer len %d not aligned to 4", idx, len(pkt))
			}
		}
	}
}

func TestHistogramProfileFromFile(t *testing.T) {
	cfg := &BindConfig{}
	profiles := map[string]FileProfile{
		"quic": {
			SizeQuantiles: map[string]float64{"p10": 64, "p50": 1200},
			SizeHistogram: [][2]int{{48, 2}, {1200, 8}, {2000, 1}},
		},
	}
	applyProfiles(cfg, profiles, "quic", false)
	if cfg.Profile == nil || len(cfg.Profile.SizeHistogram) == 0 {
		t.Fatalf("histogram not loaded: %+v", cfg.Profile)
	}
	last := cfg.Profile.SizeHistogram[len(cfg.Profile.SizeHistogram)-1]
	if last[0] != MaxUDPPayload {
		t.Fatalf("histogram size not capped: %v", last)
	}
}
