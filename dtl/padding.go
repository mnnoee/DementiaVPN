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
	// SizeHistogram is an optional empirical size histogram ([size, count]
	// pairs) extracted from real benign UDP traffic. When present, padding
	// samples target sizes directly from it instead of a coarse quantile list.
	SizeHistogram [][2]int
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

// SamplePaddedSize returns a target size >= current drawn from the profile's
// empirical benign size histogram when available, falling back to PaddedSize.
// Sampling an exact real histogram avoids a deterministic high floor and gives
// rare small packets (ACK/STUN/RTP) the same probability they have in benign
// traffic.
func (p *TrafficProfile) SamplePaddedSize(rng *rand.Rand, current int) int {
	if p == nil {
		return current
	}
	limit := MaxUDPPayload
	if p.MaxPacketSize > 0 && p.MaxPacketSize < limit {
		limit = p.MaxPacketSize
	}
	if current >= limit {
		return current
	}
	if len(p.SizeHistogram) == 0 {
		return p.PaddedSize(rng, current)
	}
	total := 0
	for _, bin := range p.SizeHistogram {
		if bin[0] > 0 && bin[1] > 0 {
			total += bin[1]
		}
	}
	if total <= 0 {
		return p.PaddedSize(rng, current)
	}
	pick := rng.Intn(total)
	target := current
	for _, bin := range p.SizeHistogram {
		if bin[0] <= 0 || bin[1] <= 0 {
			continue
		}
		pick -= bin[1]
		if pick < 0 {
			target = bin[0]
			break
		}
	}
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

// FillLowPopcountPadding fills dst with pseudo-random bytes whose bits are
// biased towards zero so the packet's average popcount stays at or below the
// GFW's USENIX'23 Ex1 exemption threshold (<= 3.4 set bits per byte). The
// padding region is not authenticated or parsed by the receiver; biasing it
// only affects the first (session-init) packet so the encrypted-traffic
// detector exempts the connection. The rest of the flow keeps the normal
// confabulation fragments.
func FillLowPopcountPadding(dst []byte, rng *rand.Rand) {
	if len(dst) == 0 {
		return
	}
	const bitNumerator = 35 // 35% ones => mean 2.8 bits per byte
	for i := range dst {
		var b byte
		for bit := 0; bit < 8; bit++ {
			if rng.Intn(100) < bitNumerator {
				b |= 1 << bit
			}
		}
		dst[i] = b
	}
}

// ClampPopcountForExemption clears set bits in the padding tail until the
// whole packet satisfies popcount(bytes)/len <= 3.4 (10*popcount <= 34*len).
// The header/payload prefix before padStart is never modified.
func ClampPopcountForExemption(pkt []byte, padStart int) {
	if len(pkt) == 0 || padStart >= len(pkt) {
		return
	}
	totalBits := 0
	for _, b := range pkt {
		totalBits += bitsSet8(b)
	}
	maxBits := (34 * len(pkt)) / 10
	for i := len(pkt) - 1; i >= padStart && totalBits > maxBits; i-- {
		for pkt[i] != 0 && totalBits > maxBits {
			pkt[i] &= pkt[i] - 1 // clear the lowest set bit
			totalBits--
		}
	}
}

func bitsSet8(b byte) int {
	n := 0
	for b != 0 {
		b &= b - 1
		n++
	}
	return n
}
