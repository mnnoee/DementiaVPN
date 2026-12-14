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
