package dtl

import (
	"math/rand"
)

// MaxUDPPayload is the largest UDP payload that still fits a 1500-byte MTU
// IPv4 packet (1500 - 20 IP - 8 UDP). Larger payloads fragment, which is an
// instant DPI red flag.
const MaxUDPPayload = 1472

// TrafficProfile describes the target packet size and inter-arrival time (IAT)
// distributions that padding and stealth shaping try to reproduce.
type TrafficProfile struct {
	Name           string
	SizeQuantiles  []int
	IATQuantilesMS []float64
	MaxPacketSize  int
}

// DefaultTrafficProfile approximates a voice call: small packets dominate,
// with occasional large ones.
func DefaultTrafficProfile() *TrafficProfile {
	return &TrafficProfile{
		Name:          "voice_call",
		SizeQuantiles: []int{64, 96, 128, 160, 200, 320, 540, 800, 1180, 1320},
		MaxPacketSize: MaxUDPPayload,
	}
}

// PaddedSize returns the total packet size to aim for, given the current
// unfragmented size (outer header + DTL header + payload). It never returns a
// value smaller than current and never exceeds the profile limit or
// MaxUDPPayload.
func (p *TrafficProfile) PaddedSize(rng *rand.Rand, current int) int {
	limit := MaxUDPPayload
	if p != nil && p.MaxPacketSize > 0 && p.MaxPacketSize < limit {
		limit = p.MaxPacketSize
	}
	if current >= limit {
		return current
	}
	if p == nil || len(p.SizeQuantiles) == 0 {
		return current
	}
	target := p.SizeQuantiles[rng.Intn(len(p.SizeQuantiles))]
	if target > limit {
		target = limit
	}
	if target < current {
		return current
	}
	return target
}

// FillPadding fills dst with fragments of real packets to look like protocol
// residue instead of white noise. Empty fragments are skipped; if no usable
// fragment exists, pseudo-random bytes are used.
func FillPadding(dst []byte, fragments [][]byte, rng *rand.Rand) {
	if len(dst) == 0 {
		return
	}
	var usable [][]byte
	for _, f := range fragments {
		if len(f) > 0 {
			usable = append(usable, f)
		}
	}
	if len(usable) == 0 {
		rng.Read(dst)
		return
	}
	for off := 0; off < len(dst); {
		f := usable[rng.Intn(len(usable))]
		off += copy(dst[off:], f)
	}
}
