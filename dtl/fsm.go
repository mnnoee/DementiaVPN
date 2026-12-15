package dtl

import (
	"sync"
	"time"
)

const (
	// lossSwitchThreshold is the EWMA loss above which the FSM switches.
	lossSwitchThreshold = 0.25
	// spikeMultiplier triggers a switch when the last inter-packet interval
	// is far above the average.
	spikeMultiplier = 4.0
	// minSpikeInterval avoids reacting to sub-millisecond noise.
	minSpikeInterval = 50 * time.Millisecond
)

// linkMetrics derives loss and latency degradation from the sequence numbers
// and arrival times of authenticated packets.
type linkMetrics struct {
	mu           sync.Mutex
	highest      uint64
	haveHighest  bool
	lossEWMA     float64
	intervalEWMA time.Duration
	lastInterval time.Duration
	lastRecv     time.Time
}

// noteRecv feeds one authenticated packet into the metrics. Packets below the
// highest seen sequence number are treated as reordering, not loss.
func (m *linkMetrics) noteRecv(seq uint64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.haveHighest && seq > m.highest {
		gap := float64(seq - m.highest - 1)
		if gap > 0 {
			inc := 0.125 * gap
			if inc > 1 {
				inc = 1
			}
			m.lossEWMA = 0.875*m.lossEWMA + inc
		} else {
			m.lossEWMA *= 0.875
		}
	} else {
		m.lossEWMA *= 0.875
	}
	if !m.haveHighest || seq > m.highest {
		m.highest = seq
		m.haveHighest = true
	}

	if !m.lastRecv.IsZero() {
		iv := now.Sub(m.lastRecv)
		if iv > 0 && iv < time.Minute {
			m.lastInterval = iv
			if m.intervalEWMA == 0 {
				m.intervalEWMA = iv
			} else {
				m.intervalEWMA = time.Duration(float64(m.intervalEWMA)*0.875 + float64(iv)*0.125)
			}
		}
	}
	m.lastRecv = now
}

// degraded reports whether loss or a latency spike warrants a personality
// switch.
func (m *linkMetrics) degraded() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lossEWMA > lossSwitchThreshold {
		return true
	}
	if m.intervalEWMA > 0 && m.lastInterval > minSpikeInterval &&
		float64(m.lastInterval) > spikeMultiplier*float64(m.intervalEWMA) {
		return true
	}
	return false
}

// reset clears the history after a rotation, so the next epoch starts clean.
func (m *linkMetrics) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.highest = 0
	m.haveHighest = false
	m.lossEWMA = 0
	m.intervalEWMA = 0
	m.lastInterval = 0
	m.lastRecv = time.Time{}
}

// Adaptive hopping policy ---------------------------------------------------
//
// Stealth mode starts in normal mode: flows live long enough to look like
// real QUIC/STUN sessions (default 256 KiB-2 MiB or 15-60 s per 5-tuple).
// When the FSM sees a stall after 12-32 KiB on one 5-tuple (the signature of
// a 16 KiB per-flow throttle) it enters quota mode and shrinks the byte
// budget to 8-11 KiB so rotations happen before the quota. Each successful
// quota-mode flow advances an expansion level (8-11 -> 10-13 -> 12-15 KiB ->
// normal budgets). A stall during expansion drops straight back to level 0.

const (
	adaptiveQuotaLevels = 4 // 0,1,2 quota steps; 3 = normal-budget probe
)

type adaptiveHoppingState struct {
	mu             sync.Mutex
	quota          bool
	level          int
	successes      int
	stalls         int
	transitions    int
	lastStallBytes int
	// probeBackoff / quotaStalls grow when an expansion level stalls again
	// under a persistent 16 KiB quota; they space out subsequent expansions
	// so repeated inner-TCP losses do not collapse throughput.
	probeBackoff int
	quotaStalls  int
}

// AdaptiveHoppingState is a diagnostic snapshot of the adaptive hopping FSM.
type AdaptiveHoppingState struct {
	Enabled        bool
	Mode           string
	Level          int
	BudgetMin      int
	BudgetMax      int
	Stalls         int
	Successes      int
	Transitions    int
	LastStallBytes int
}

func (b *Bind) adaptiveAvailable() bool {
	if !b.cfg.Hopping.Adaptive || b.usingTCP() {
		return false
	}
	switch b.cfg.Hopping.Mode {
	case HoppingBytes, HoppingHybrid:
		return true
	default:
		return false
	}
}

// adaptiveLevelBudgets returns the effective byte budget for the given quota
// level. Level 3 (or normal mode) is the configured normal-mode budget.
func adaptiveLevelBudgets(s HoppingSchedule, quota bool, level int) (int, int) {
	if !quota || level >= adaptiveQuotaLevels-1 {
		return s.BytesMin, s.BytesMax
	}
	add := level * 2048
	lo := s.QuotaBytesMin + add
	hi := s.QuotaBytesMax + add
	const capBytes = 15 * 1024 // stay below the 16 KiB quota while probing
	if hi > capBytes {
		hi = capBytes
	}
	if lo > hi {
		lo = hi
	}
	return lo, hi
}

// adaptiveScheduleLocked returns the active schedule while a.mu is held.
func (b *Bind) adaptiveScheduleLocked(a *adaptiveHoppingState) HoppingSchedule {
	s := b.cfg.Hopping
	lo, hi := adaptiveLevelBudgets(s, a.quota, a.level)
	s.BytesMin, s.BytesMax = lo, hi
	// Normal mode uses heavy-tailed (lognormal) flow sizes/durations; quota
	// and expansion levels keep bounded 8-15 KiB budgets for instant
	// compression under a 16 KiB per-flow throttle.
	s.HeavyTail = !a.quota && s.Adaptive
	return s
}

func (b *Bind) applyAdaptiveScheduleLocked(a *adaptiveHoppingState) {
	s := b.adaptiveScheduleLocked(a)
	b.planner.setSchedule(s)
}

// enterQuotaMode switches to quota mode (level 0) when the observed flow
// bytes fall into the 16 KiB-throttle window. It returns true when a quota
// pattern was recognized.
func (b *Bind) enterQuotaMode(bytes int) bool {
	if !b.adaptiveAvailable() {
		return false
	}
	s := b.cfg.Hopping
	if bytes < s.QuotaTriggerMin || bytes > s.QuotaTriggerMax {
		return false
	}
	b.adaptive.mu.Lock()
	if b.adaptive.quota {
		b.adaptive.quotaStalls++
		if b.adaptive.level >= adaptiveQuotaLevels-1 {
			b.adaptive.probeBackoff++
		}
	}
	b.adaptive.quota = true
	b.adaptive.level = 0
	b.adaptive.successes = 0
	b.adaptive.stalls++
	b.adaptive.lastStallBytes = bytes
	b.adaptive.transitions++
	b.applyAdaptiveScheduleLocked(&b.adaptive)
	b.adaptive.mu.Unlock()
	return true
}

// forceQuotaStall resets the adaptive FSM to quota level 0 on a stall that
// falls below the nominal 12 KiB trigger window (overhead-heavy outer flows
// or inner TCP backoff after a drop). It keeps the 8-11 KiB emergency budget
// active so the next rotation happens before the 16 KiB quota.
func (b *Bind) forceQuotaStall(bytes int) {
	if !b.adaptiveAvailable() {
		return
	}
	b.adaptive.mu.Lock()
	if b.adaptive.quota {
		b.adaptive.quotaStalls++
		if b.adaptive.level >= adaptiveQuotaLevels-1 {
			b.adaptive.probeBackoff++
		}
	}
	b.adaptive.quota = true
	b.adaptive.level = 0
	b.adaptive.successes = 0
	b.adaptive.stalls++
	b.adaptive.lastStallBytes = bytes
	b.adaptive.transitions++
	b.applyAdaptiveScheduleLocked(&b.adaptive)
	b.adaptive.mu.Unlock()
}

// noteAdaptiveSuccess records a completed (non-stall) rotation in quota mode
// and advances the expansion level after QuotaRecoverAfter successes.
func (b *Bind) noteAdaptiveSuccess() {
	if !b.adaptiveAvailable() {
		return
	}
	b.adaptive.mu.Lock()
	if !b.adaptive.quota {
		b.adaptive.mu.Unlock()
		return
	}
	b.adaptive.successes++
	need := b.cfg.Hopping.QuotaRecoverAfter
	backoff := b.adaptive.quotaStalls
	if b.adaptive.level == adaptiveQuotaLevels-2 && b.adaptive.probeBackoff > b.adaptive.quotaStalls {
		backoff = b.adaptive.probeBackoff
	}
	if backoff > 0 {
		mult := 4
		for i := 1; i < backoff && mult < 1<<20; i++ {
			mult *= 4
		}
		if mult > 1<<20 {
			mult = 1 << 20
		}
		need *= mult
	}
	if b.adaptive.successes < need {
		b.adaptive.mu.Unlock()
		return
	}
	b.adaptive.successes = 0
	b.adaptive.transitions++
	if b.adaptive.level < adaptiveQuotaLevels-1 {
		b.adaptive.level++
	} else {
		// A full normal-budget flow completed under quota mode: recover.
		b.adaptive.quota = false
		b.adaptive.level = 0
	}
	b.applyAdaptiveScheduleLocked(&b.adaptive)
	b.adaptive.mu.Unlock()
}

// adaptiveQuotaActive reports whether the adaptive FSM is currently in
// quota/expansion mode (where emergency stall rotations must stay available
// past the normal per-epoch churn cap).
func (b *Bind) adaptiveQuotaActive() bool {
	b.adaptive.mu.Lock()
	defer b.adaptive.mu.Unlock()
	return b.adaptive.quota
}

// AdaptiveHoppingState returns a diagnostic snapshot of the adaptive FSM.
func (b *Bind) AdaptiveHoppingState() AdaptiveHoppingState {
	b.adaptive.mu.Lock()
	defer b.adaptive.mu.Unlock()
	s := b.adaptiveScheduleLocked(&b.adaptive)
	st := AdaptiveHoppingState{
		Enabled:        b.adaptiveAvailable(),
		Mode:           "normal",
		Level:          b.adaptive.level,
		BudgetMin:      s.BytesMin,
		BudgetMax:      s.BytesMax,
		Stalls:         b.adaptive.stalls,
		Successes:      b.adaptive.successes,
		Transitions:    b.adaptive.transitions,
		LastStallBytes: b.adaptive.lastStallBytes,
	}
	if b.adaptive.quota {
		st.Mode = "quota"
	}
	return st
}

// maybeAdaptiveQuotaStall is called by the background watchdog. It catches a
// receive-side stall (download direction) after 12-32 KiB even when the
// client has little to send, switches to quota mode and rotates to a fresh
// source port. The next outbound packet (ACK/keepalive/handshake) carries the
// new endpoint to the server.
func (b *Bind) maybeAdaptiveQuotaStall() {
	if !b.adaptiveAvailable() {
		return
	}
	s := b.cfg.Hopping
	bytes := int(b.bytesOnPair.Load())
	inQuota := b.adaptiveQuotaActive()
	if bytes <= 0 || bytes > s.QuotaTriggerMax {
		return
	}
	if bytes < s.QuotaTriggerMin && !inQuota {
		return
	}
	lastRecv := b.recvMark.Load()
	if lastRecv == 0 {
		return
	}
	timeout := time.Duration(b.cfg.StallTimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	nowN := time.Now().UnixNano()
	if nowN-lastRecv < int64(timeout) {
		return
	}
	lastSend := b.lastSend.Load()
	lastAct := lastRecv
	if lastSend > lastAct {
		lastAct = lastSend
	}
	if nowN-lastAct > int64(10*timeout) {
		return // long-idle flow, not a throttle stall
	}
	if nowN-b.lastRotate.Load() < int64(timeout) {
		return
	}
	keys := b.cache.currentKeys(b.now())
	if b.enterQuotaMode(bytes) {
		b.rotateAndSwitch(keys)
	} else if b.adaptiveQuotaActive() {
		// Already in quota/expansion mode (including the normal-budget probe
		// level): a throttled flow may stall again below the nominal 12 KiB
		// trigger (overhead-heavy or TCP backoff). Reset expansion straight
		// to the 8-11 KiB quota budget and rotate.
		b.forceQuotaStall(bytes)
		b.rotateAndSwitch(keys)
	}
}
