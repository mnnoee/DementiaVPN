package dtl

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	mrand "math/rand"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PortRange is an inclusive range of UDP ports.
type PortRange struct {
	Lo uint16
	Hi uint16
}

// PortSpec is a set of UDP ports described as a comma-separated list of single
// ports and ranges, for example "443,1024-2048,20000-30000".
type PortSpec struct {
	ranges []PortRange
	count  int
}

// ParsePortSpec parses "443", "1024-2048" or a comma-separated mixture.
func ParsePortSpec(s string) (*PortSpec, error) {
	spec := &PortSpec{}
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		lo, hi := tok, tok
		if i := strings.IndexByte(tok, '-'); i >= 0 {
			lo, hi = strings.TrimSpace(tok[:i]), strings.TrimSpace(tok[i+1:])
		}
		l, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || l == 0 {
			return nil, fmt.Errorf("dtl: bad port %q", tok)
		}
		h, err := strconv.ParseUint(hi, 10, 16)
		if err != nil || h < l {
			return nil, fmt.Errorf("dtl: bad port range %q", tok)
		}
		spec.ranges = append(spec.ranges, PortRange{Lo: uint16(l), Hi: uint16(h)})
		spec.count += int(h-l) + 1
	}
	if spec.count == 0 {
		return nil, fmt.Errorf("dtl: empty port spec")
	}
	return spec, nil
}

// Count is the total number of ports.
func (p *PortSpec) Count() int { return p.count }

// At returns the i-th port (the index is taken modulo the count).
func (p *PortSpec) At(i int) uint16 {
	i %= p.count
	if i < 0 {
		i += p.count
	}
	for _, r := range p.ranges {
		n := int(r.Hi-r.Lo) + 1
		if i < n {
			return r.Lo + uint16(i)
		}
		i -= n
	}
	return p.ranges[0].Lo
}

// Contains reports whether port is in the spec.
func (p *PortSpec) Contains(port uint16) bool {
	for _, r := range p.ranges {
		if port >= r.Lo && port <= r.Hi {
			return true
		}
	}
	return false
}

// Random returns a crypto-random port from the spec.
func (p *PortSpec) Random() uint16 {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return p.At(int(binary.BigEndian.Uint32(buf[:]) % uint32(p.count)))
}

// Ranges returns a copy of the ranges.
func (p *PortSpec) Ranges() []PortRange {
	return append([]PortRange(nil), p.ranges...)
}

func (p *PortSpec) String() string {
	parts := make([]string, 0, len(p.ranges))
	for _, r := range p.ranges {
		if r.Lo == r.Hi {
			parts = append(parts, strconv.Itoa(int(r.Lo)))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.Lo, r.Hi))
		}
	}
	return strings.Join(parts, ",")
}

// --- rotation schedule ------------------------------------------------------

// HoppingMode selects what triggers a port rotation.
type HoppingMode string

const (
	HoppingOff    HoppingMode = "off"
	HoppingFixed  HoppingMode = "fixed"
	HoppingRandom HoppingMode = "random"
	HoppingBytes  HoppingMode = "bytes"
	HoppingHybrid HoppingMode = "hybrid"
	HoppingEpoch  HoppingMode = "epoch"
)

// SelectionMode selects which port is used next.
type SelectionMode string

const (
	SelectRandom             SelectionMode = "random"
	SelectRoundRobin         SelectionMode = "round_robin"
	SelectEpochDeterministic SelectionMode = "epoch_deterministic"
)

// HoppingSchedule describes when and how to rotate ports.
type HoppingSchedule struct {
	Mode        HoppingMode
	Selection   SelectionMode
	Interval    time.Duration
	IntervalMin time.Duration
	IntervalMax time.Duration
	BytesMin    int
	BytesMax    int

	// Adaptive enables the FSM-driven budget policy used by the stealth profile:
	// normal mode keeps realistic long-lived flows (BytesMin/BytesMax, typically
	// 256 KiB-2 MiB, or IntervalMin/IntervalMax, 15-60 s) and quota mode shrinks
	// the byte budget to QuotaBytesMin/QuotaBytesMax when a stall is observed in
	// the 12-32 KiB range (the classic 16 KiB per-flow throttle).
	Adaptive          bool
	QuotaBytesMin     int
	QuotaBytesMax     int
	QuotaTriggerMin   int
	QuotaTriggerMax   int
	QuotaRecoverAfter int
	// HeavyTail samples normal-mode budgets/durations from a truncated
	// lognormal distribution instead of a uniform range.
	HeavyTail bool
}

// adaptiveHoppingDefaults fills the quota-side parameters of an adaptive
// schedule without touching explicit normal-mode budgets.
func adaptiveHoppingDefaults(s *HoppingSchedule) {
	if s.QuotaBytesMin <= 0 {
		s.QuotaBytesMin = 8 * 1024
	}
	if s.QuotaBytesMax <= 0 {
		s.QuotaBytesMax = 11 * 1024
	}
	if s.QuotaBytesMax < s.QuotaBytesMin {
		s.QuotaBytesMax = s.QuotaBytesMin
	}
	if s.QuotaTriggerMin <= 0 {
		s.QuotaTriggerMin = 12 * 1024
	}
	if s.QuotaTriggerMax < s.QuotaTriggerMin {
		s.QuotaTriggerMax = 32 * 1024
	}
	if s.QuotaRecoverAfter <= 0 {
		s.QuotaRecoverAfter = 4
	}
}

func parseDurationField(name, v string) (time.Duration, error) {
	if strings.TrimSpace(v) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("dtl: invalid %s %q", name, v)
	}
	return d, nil
}

// ParseHoppingSchedule validates the schedule fields. Empty fields fall back
// to Hysteria-like defaults: hybrid, random time 5-20 s, bytes 10-12 KiB.
func ParseHoppingSchedule(mode, selection, interval, intervalMin, intervalMax string, bytesMin, bytesMax int) (HoppingSchedule, error) {
	s := HoppingSchedule{
		Mode:      HoppingMode(strings.ToLower(strings.TrimSpace(mode))),
		Selection: SelectionMode(strings.ToLower(strings.TrimSpace(selection))),
		BytesMin:  bytesMin,
		BytesMax:  bytesMax,
	}
	if s.Mode == "" {
		s.Mode = HoppingHybrid
	}
	if s.Selection == "" {
		s.Selection = SelectEpochDeterministic
	}
	var err error
	if s.Interval, err = parseDurationField("interval", interval); err != nil {
		return s, err
	}
	if s.IntervalMin, err = parseDurationField("interval_min", intervalMin); err != nil {
		return s, err
	}
	if s.IntervalMax, err = parseDurationField("interval_max", intervalMax); err != nil {
		return s, err
	}
	switch s.Mode {
	case HoppingOff, HoppingFixed, HoppingRandom, HoppingBytes, HoppingHybrid, HoppingEpoch:
	default:
		return s, fmt.Errorf("dtl: unknown hopping mode %q", s.Mode)
	}
	switch s.Selection {
	case SelectRandom, SelectRoundRobin, SelectEpochDeterministic:
	default:
		return s, fmt.Errorf("dtl: unknown port selection %q", s.Selection)
	}
	if s.Interval == 0 {
		s.Interval = 10 * time.Second
	}
	if s.IntervalMin == 0 {
		s.IntervalMin = 5 * time.Second
	}
	if s.IntervalMax < s.IntervalMin {
		s.IntervalMax = 20 * time.Second
	}
	if s.IntervalMax < s.IntervalMin {
		s.IntervalMax = s.IntervalMin
	}
	if s.BytesMin <= 0 {
		s.BytesMin = 10240
	}
	if s.BytesMax < s.BytesMin {
		s.BytesMax = 12288
	}
	if s.BytesMax < s.BytesMin {
		s.BytesMax = s.BytesMin
	}
	return s, nil
}

// rotationPlanner tracks the next rotation trigger at runtime.
type rotationPlanner struct {
	mu        sync.Mutex
	sched     HoppingSchedule
	nextAt    time.Time
	nextBytes int
}

func newRotationPlanner(s HoppingSchedule) *rotationPlanner {
	p := &rotationPlanner{sched: s}
	p.reset(time.Now(), 0)
	return p
}

// setSchedule swaps the active budget schedule. The next reset() re-arms the
// trigger with the new values; existing timers are kept until then.
func (p *rotationPlanner) setSchedule(s HoppingSchedule) {
	p.mu.Lock()
	p.sched = s
	p.mu.Unlock()
}

// schedule returns a copy of the active schedule.
func (p *rotationPlanner) schedule() HoppingSchedule {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sched
}

// reset re-arms the trigger after a rotation.
func (p *rotationPlanner) reset(now time.Time, bytes int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.sched
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	seed := int64(binary.BigEndian.Uint64(rnd[:]))
	rng := mrand.New(mrand.NewSource(seed))
	v := uint32(seed)
	pickDur := func(lo, hi time.Duration) time.Duration {
		if hi <= lo {
			return lo
		}
		if s.HeavyTail {
			// Truncated lognormal: P10=lo, P90=hi, so short flows stay
			// frequent while a long tail reaches the upper bound.
			return sampleLognormalDuration(rng, lo, hi)
		}
		return lo + time.Duration(uint64(v)%uint64(hi-lo+1))
	}
	pickInt := func(lo, hi int) int {
		if hi <= lo {
			return lo
		}
		if s.HeavyTail {
			return sampleLognormalInt(rng, lo, hi)
		}
		return lo + int(v%uint32(hi-lo+1))
	}
	switch s.Mode {
	case HoppingFixed:
		p.nextAt = now.Add(s.Interval)
	case HoppingRandom, HoppingHybrid:
		p.nextAt = now.Add(pickDur(s.IntervalMin, s.IntervalMax))
	}
	switch s.Mode {
	case HoppingBytes, HoppingHybrid:
		p.nextBytes = bytes + pickInt(s.BytesMin, s.BytesMax)
	}
}

// sampleLognormalInt draws a truncated lognormal value in [lo, hi] whose
// P10/P90 match lo/hi. It is heavy-tailed toward the upper end while keeping
// a large fraction of short flows.
func sampleLognormalInt(rng *mrand.Rand, lo, hi int) int {
	if lo <= 0 {
		lo = 1
	}
	if hi <= lo {
		return lo
	}
	logLo := math.Log(float64(lo))
	logHi := math.Log(float64(hi))
	mu := (logLo + logHi) / 2
	sigma := (logHi - logLo) / (2 * 1.2815515655446004)
	v := math.Exp(mu + sigma*rng.NormFloat64())
	if v < float64(lo) {
		return lo
	}
	if v > float64(hi) {
		return hi
	}
	return int(v)
}

func sampleLognormalDuration(rng *mrand.Rand, lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	logLo := math.Log(float64(lo))
	logHi := math.Log(float64(hi))
	mu := (logLo + logHi) / 2
	sigma := (logHi - logLo) / (2 * 1.2815515655446004)
	v := math.Exp(mu + sigma*rng.NormFloat64())
	if v < float64(lo) {
		return lo
	}
	if v > float64(hi) {
		return hi
	}
	return time.Duration(v)
}

// due reports whether a rotation should happen now.
func (p *rotationPlanner) due(now time.Time, bytes int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.sched.Mode {
	case HoppingFixed, HoppingRandom:
		return !p.nextAt.IsZero() && !now.Before(p.nextAt)
	case HoppingBytes:
		return bytes >= p.nextBytes
	case HoppingHybrid:
		return (!p.nextAt.IsZero() && !now.Before(p.nextAt)) || bytes >= p.nextBytes
	default:
		return false
	}
}

// dueBytes reports whether a genuine byte-budget threshold has been crossed.
func (p *rotationPlanner) dueBytes(bytes int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.sched.Mode {
	case HoppingBytes, HoppingHybrid:
		return p.nextBytes > 0 && bytes >= p.nextBytes
	default:
		return false
	}
}

// byteThreshold returns the current byte-budget threshold, or 0 if hopping is
// not byte-triggered.
func (p *rotationPlanner) byteThreshold() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.sched.Mode {
	case HoppingBytes, HoppingHybrid:
		return p.nextBytes
	default:
		return 0
	}
}

// pickPort selects the next destination port for the given epoch.
func (b *Bind) pickPort(keys EpochKeys) uint16 {
	if b.ports == nil {
		return keys.ActivePort
	}
	switch b.cfg.Hopping.Selection {
	case SelectRoundRobin:
		i := b.portCounter.Add(1)
		return b.ports.At(int(i))
	case SelectEpochDeterministic:
		return b.ports.At(int(keys.EpochID % uint64(b.ports.Count())))
	default:
		return b.ports.Random()
	}
}
