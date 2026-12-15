package dtl

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	mrand "math/rand"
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

const (
	// VAD/DTX-like envelope modulation windows so stealth pacing breathes
	// organically instead of producing a flat constant-rate ceiling.
	shaperPhaseMin     = 80 * time.Millisecond
	shaperPhaseMax     = 380 * time.Millisecond
	shaperMaxLookahead = 200 * time.Millisecond
	shaperMaxWait      = 250 * time.Millisecond
)

// volumeShaper applies soft envelope pacing in stealth mode using the active
// profile's IAT quantiles modulated by randomized VAD/DTX-like phases and
// per-packet jitter. Unlimited mode leaves shaper nil for zero overhead.
type volumeShaper struct {
	mu            sync.Mutex
	rng           *mrand.Rand
	nextAllowed   time.Time
	phaseActive   bool
	phaseUntil    time.Time
	envelopeScale float64

	// Burst+pause state for empirical benign profiles: mimic a QUIC
	// congestion-window burst followed by a short DRX/ACK pause instead of a
	// flat per-packet rate limiter.
	burstInit bool
	burstLeft int
	lastCall  time.Time
}

func newVolumeShaper() *volumeShaper {
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	return newVolumeShaperSeeded(int64(binary.BigEndian.Uint64(seed[:])))
}

func newVolumeShaperSeeded(seed int64) *volumeShaper {
	return &volumeShaper{
		rng:           mrand.New(mrand.NewSource(seed)),
		phaseActive:   true,
		envelopeScale: 1.0,
	}
}

// Delay returns how long the caller should wait before sending the next packet
// at time now so the flow follows prof.IATQuantilesMS with natural jitter and
// VAD/DTX-like envelope variation. Sparse traffic that already arrives slower
// than the target IAT gets zero delay.
func (s *volumeShaper) Delay(prof *TrafficProfile, now time.Time) time.Duration {
	if s == nil || prof == nil || len(prof.IATQuantilesMS) == 0 {
		return 0
	}
	// Profiles generated from empirical benign captures contain inter-flow
	// user gaps (tens of ms) in their IAT quantiles; per-packet sleeps from
	// those values collapse an active WireGuard data/ACK burst. Use a
	// burst+pause envelope instead (QUIC cwnd-like bursts with short pauses).
	if len(prof.SizeHistogram) > 0 {
		return s.burstPauseDelay(now)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.phaseUntil.IsZero() || !now.Before(s.phaseUntil) {
		// Alternate between active talkspurt/burst phases and quieter DTX-like
		// intervals so the throughput envelope has organic variance.
		s.phaseActive = s.rng.Float64() < 0.65
		span := int64(shaperPhaseMax - shaperPhaseMin)
		s.phaseUntil = now.Add(shaperPhaseMin + time.Duration(s.rng.Int63n(span)))
		if s.phaseActive {
			s.envelopeScale = 0.45 + s.rng.Float64()*0.55
		} else {
			s.envelopeScale = 0.90 + s.rng.Float64()*0.80
		}
	}

	baseMS := s.sampleIATMS(prof.IATQuantilesMS)
	// Per-packet multiplicative jitter (±30%) eliminates periodic spikes.
	jitter := 0.70 + s.rng.Float64()*0.60
	iat := time.Duration(baseMS * s.envelopeScale * jitter * float64(time.Millisecond))
	if iat < 0 {
		iat = 0
	}
	// Empirical benign profiles include sparse user/flow gaps (e.g. STUN
	// request spacing ~50 ms); applying those as per-packet delay would
	// throttle an active WireGuard burst into a death spiral. Cap empirical
	// per-packet pacing at 5 ms and let the transport carry bursts.
	if len(prof.SizeHistogram) > 0 && iat > 5*time.Millisecond {
		iat = 5 * time.Millisecond
	}
	if iat > shaperMaxWait {
		iat = shaperMaxWait
	}

	if s.nextAllowed.IsZero() || !now.Before(s.nextAllowed) {
		s.nextAllowed = now.Add(iat)
		return 0
	}
	wait := s.nextAllowed.Sub(now)
	next := s.nextAllowed.Add(iat)
	maxNext := now.Add(shaperMaxLookahead)
	if next.After(maxNext) {
		next = maxNext
	}
	s.nextAllowed = next
	if wait > shaperMaxWait {
		wait = shaperMaxWait
	}
	return wait
}

// sampleBurstLen draws a lognormal burst length (packets) clamped to 3..48.
func (s *volumeShaper) sampleBurstLen() int {
	v := math.Exp(math.Log(12.0) + 0.5*s.rng.NormFloat64())
	if v < 3 {
		return 3
	}
	if v > 48 {
		return 48
	}
	return int(v)
}

// samplePause draws a lognormal pause clamped to 0.3..15 ms so a 20 ms RTP
// stream keeps max gap well below 50 ms.
func (s *volumeShaper) samplePause() time.Duration {
	ms := math.Exp(math.Log(0.25) + 1.6*s.rng.NormFloat64())
	if ms < 0.3 {
		ms = 0.3
	}
	if ms > 15.0 {
		ms = 15.0
	}
	return time.Duration(ms * float64(time.Millisecond))
}

func (s *volumeShaper) burstPauseDelay(now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.burstInit {
		s.burstInit = true
		s.burstLeft = s.sampleBurstLen() - 1
		s.lastCall = now
		return 0
	}
	// Sparse/interactive traffic (>=15 ms since the previous packet) is not
	// paused; its natural cadence already provides the envelope.
	if !s.lastCall.IsZero() && now.Sub(s.lastCall) > 15*time.Millisecond {
		s.lastCall = now
		s.burstLeft = s.sampleBurstLen() - 1
		return 0
	}
	s.lastCall = now
	if s.burstLeft > 0 {
		s.burstLeft--
		return 0
	}
	s.burstLeft = s.sampleBurstLen() - 1
	return s.samplePause()
}

// sampleIATMS draws a continuous IAT sample in milliseconds by linearly
// interpolating between adjacent quantiles. Active phases bias toward the
// lower quantiles; quiet phases span the full profile range.
func (s *volumeShaper) sampleIATMS(q []float64) float64 {
	if len(q) == 1 {
		return q[0]
	}
	hi := len(q) - 1
	if s.phaseActive && hi > 1 {
		hi = (len(q) + 1) / 2
		if hi >= len(q) {
			hi = len(q) - 1
		}
	}
	idx := s.rng.Intn(hi)
	frac := s.rng.Float64()
	return q[idx] + frac*(q[idx+1]-q[idx])
}
