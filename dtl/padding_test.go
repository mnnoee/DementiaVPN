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
