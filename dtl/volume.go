package dtl

import (
	"math"
	"sort"
	"sync"
	"time"
)

// VolumeProfileConfig controls whether the padding profile follows the
// current send volume. The zero value means stealth.
type VolumeProfileConfig struct {
	// Mode is "stealth" (default) or "unlimited".
	Mode string
}

// Unlimited reports whether a single flat profile is used regardless of rate.
func (c VolumeProfileConfig) Unlimited() bool { return c.Mode == "unlimited" }

// Volume thresholds, in bytes per second of outer traffic.
const (
	volumeLowRate  = 128 * 1024
	volumeHighRate = 2 * 1024 * 1024
)

// rateMeter is an EWMA of bytes per second with a one-second time constant.
type rateMeter struct {
	mu   sync.Mutex
	rate float64
	last time.Time
}

// note feeds one sent packet of n bytes at time now.
func (m *rateMeter) note(n int, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last.IsZero() {
		m.last = now
		m.rate = float64(n)
		return
	}
	dt := now.Sub(m.last).Seconds()
	if dt <= 0 {
		return
	}
	m.last = now
	inst := float64(n) / dt
	alpha := 1 - math.Exp(-dt)
	m.rate += alpha * (inst - m.rate)
}

// snapshot returns the current rate estimate.
func (m *rateMeter) snapshot() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rate
}

// medianSize is the median quantile of a profile, used to order profiles
// from call-like to bulk-like.
func medianSize(p *TrafficProfile) float64 {
	if p == nil || len(p.SizeQuantiles) == 0 {
		return 0
	}
	q := append([]int(nil), p.SizeQuantiles...)
	sort.Ints(q)
	return float64(q[len(q)/2])
}

// sortProfilesBySize orders profiles from smallest to largest median.
func sortProfilesBySize(ps []*TrafficProfile) {
	sort.SliceStable(ps, func(i, j int) bool { return medianSize(ps[i]) < medianSize(ps[j]) })
}

// profileForRate picks the profile matching the current volume: small
// call-like sizes at low rate, medium for streaming, the largest for bulk.
func profileForRate(profiles []*TrafficProfile, rate float64, fallback *TrafficProfile) *TrafficProfile {
	if len(profiles) == 0 {
		return fallback
	}
	switch {
	case rate < volumeLowRate:
		return profiles[0]
	case rate < volumeHighRate:
		return profiles[len(profiles)/2]
	default:
		return profiles[len(profiles)-1]
	}
}
