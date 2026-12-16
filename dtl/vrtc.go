package dtl

import (
	"encoding/binary"
	"math"
	"net/netip"
	"sync/atomic"
	"time"
)

// Header flags for in-band time synchronization (piggybacked on chaos packets).
const (
	FlagTimeSyncReq  uint8 = 0x04
	FlagTimeSyncResp uint8 = 0x05
)

// timeSyncPayloadSize is t1, t2, t3 as big-endian int64 UnixNano.
const timeSyncPayloadSize = 24

// EncodeTimeSync serializes the three timestamps of a time-sync payload.
func EncodeTimeSync(t1, t2, t3 int64) []byte {
	b := make([]byte, timeSyncPayloadSize)
	binary.BigEndian.PutUint64(b[0:8], uint64(t1))
	binary.BigEndian.PutUint64(b[8:16], uint64(t2))
	binary.BigEndian.PutUint64(b[16:24], uint64(t3))
	return b
}

// DecodeTimeSync parses a time-sync payload.
func DecodeTimeSync(b []byte) (t1, t2, t3 int64, ok bool) {
	if len(b) < timeSyncPayloadSize {
		return 0, 0, 0, false
	}
	return int64(binary.BigEndian.Uint64(b[0:8])),
		int64(binary.BigEndian.Uint64(b[8:16])),
		int64(binary.BigEndian.Uint64(b[16:24])), true
}

// VirtualClock is a monotonic wall clock with an adjustable drift. It never
// touches the system clock and is immune to wall-clock jumps (NTP steps, time
// zone changes): the base is the monotonic Go clock.
//
// The hot path is one atomic load and a few arithmetic operations, with no
// locks or allocations.
type VirtualClock struct {
	bootMono time.Time // read-only: monotonic base
	bootWall int64     // read-only: wall time at boot
	driftNs  atomic.Int64
}

// NewVirtualClock captures the current time as the base.
func NewVirtualClock() *VirtualClock {
	now := time.Now()
	return &VirtualClock{bootMono: now, bootWall: now.UnixNano()}
}

// NowUnixNano returns the virtual wall time.
func (c *VirtualClock) NowUnixNano() int64 {
	return c.bootWall + time.Since(c.bootMono).Nanoseconds() + c.driftNs.Load()
}

// Now returns the virtual time as a time.Time (wall fields, monotonic lost).
func (c *VirtualClock) Now() time.Time {
	return time.Unix(0, c.NowUnixNano())
}

// Drift is the current correction.
func (c *VirtualClock) Drift() time.Duration {
	return time.Duration(c.driftNs.Load())
}

// AddDrift applies a correction to the virtual clock.
func (c *VirtualClock) AddDrift(d time.Duration) {
	c.driftNs.Add(int64(d))
}

// VRTCConfig configures the in-band virtual clock synchronization.
type VRTCConfig struct {
	Enabled         bool
	SyncIntervalMin time.Duration
	SyncIntervalMax time.Duration
	RTTWindowSize   int
	MaxSlewStep     time.Duration
	NTSBootstrap    bool
	NTSServers      []string
}
type TimeSample struct {
	T1, T2, T3, T4 int64 // UnixNano: client tx, server rx, server tx, client rx
}

// RTT is the round-trip time of the exchange.
func (s TimeSample) RTT() int64 {
	return (s.T4 - s.T1) - (s.T3 - s.T2)
}

// Offset estimates how far the client clock is ahead of the server.
func (s TimeSample) Offset() int64 {
	return ((s.T2 - s.T1) + (s.T3 - s.T4)) / 2
}

// SyncController filters time samples (minimum-RTT selection, chrony style)
// and drives a VirtualClock.
type SyncController struct {
	clock   *VirtualClock
	window  []TimeSample
	size    int
	maxSlew int64
	applied int
}

// NewSyncController creates a controller. window is the number of samples
// kept (default 8), maxSlew bounds one correction after warm-up (default 50ms).
func NewSyncController(clock *VirtualClock, window int, maxSlew time.Duration) *SyncController {
	if window <= 0 {
		window = 8
	}
	if maxSlew <= 0 {
		maxSlew = 50 * time.Millisecond
	}
	return &SyncController{clock: clock, size: window, maxSlew: int64(maxSlew)}
}

// Add records a sample and applies a bounded correction. It returns the
// correction. The first three valid samples are stepped, later ones slew.
func (c *SyncController) Add(s TimeSample) time.Duration {
	rtt := s.RTT()
	if rtt <= 0 {
		return 0
	}
	c.window = append(c.window, s)
	if len(c.window) > c.size {
		c.window = c.window[1:]
	}

	minRTT := int64(math.MaxInt64)
	var best TimeSample
	for _, w := range c.window {
		if r := w.RTT(); r > 0 && r < minRTT {
			minRTT = r
			best = w
		}
	}
	// Reject queue-asymmetry outliers: the sample must be close to the
	// emptiest channel seen in the window.
	if rtt > 3*minRTT {
		return 0
	}

	correction := best.Offset()
	if c.applied >= 3 {
		if correction > c.maxSlew {
			correction = c.maxSlew
		} else if correction < -c.maxSlew {
			correction = -c.maxSlew
		}
	}
	c.clock.AddDrift(time.Duration(correction))
	c.applied++
	return time.Duration(correction)
}

// Applied is the number of corrections so far.
func (c *SyncController) Applied() int { return c.applied }

// maybeSendTimeSync emits a time-sync request when due. The request rides in
// an ordinary padded decoy packet; the response is an ordinary padded packet
// from the server.
func (b *Bind) maybeSendTimeSync() {
	if !b.cfg.VRTC.Enabled {
		return
	}
	now := b.clock.NowUnixNano()
	if now < b.nextSyncAt.Load() {
		return
	}
	ep := b.lastPeer.Load()
	if ep == nil {
		return
	}
	if err := b.sendControlLocked(ep.AddrPort, FlagTimeSyncReq, EncodeTimeSync(now, 0, 0)); err != nil {
		return
	}
	n := b.syncSamples.Add(1)
	delay := b.cfg.VRTC.SyncIntervalMin
	if n > 3 {
		if span := b.cfg.VRTC.SyncIntervalMax - b.cfg.VRTC.SyncIntervalMin; span > 0 {
			delay += time.Duration(uint64(now) % uint64(span))
		}
	} else {
		// Three quick samples at session start.
		delay = 2 * time.Second
	}
	b.nextSyncAt.Store(now + int64(delay))
}

// sendControlLocked seals and sends one control packet through the current
// slot. If the slot has not sent its session-init decoy yet, the decoy goes
// first on the same 5-tuple. Caller must hold slotMu.
func (b *Bind) sendControlLocked(addr netip.AddrPort, flags uint8, payload []byte) error {
	keys := b.cache.currentKeys(b.now())
	dst := b.sendDestination(addr, keys)
	c := b.getCarrier()
	if b.cfg.Paranoid.Enabled {
		// Keep control packets at the constant-profile size; the background
		// ticker emits the session init decoy in its own slot.
		target := b.cfg.Paranoid.PacketSize
		if d := b.currentDisguise(); maxDisguisePacket(d) > 0 && target > maxDisguisePacket(d) {
			target = maxDisguisePacket(d)
		}
		pkt, err := b.sealPacket(keys, b.seq.Add(1)-1, flags, payload, false, target, target, true)
		if err != nil {
			return err
		}
		return c.SendTo(pkt, dst)
	}
	if b.initPending.Swap(false) {
		initPkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, true)
		if err != nil {
			return err
		}
		if err := c.SendTo(initPkt, dst); err != nil {
			return err
		}
	}
	pkt, err := b.seal(keys, b.seq.Add(1)-1, flags, payload, false)
	if err != nil {
		return err
	}
	return c.SendTo(pkt, dst)
}

// sendControl seals and sends one control packet through the current slot.
func (b *Bind) sendControl(addr netip.AddrPort, flags uint8, payload []byte) error {
	b.slotMu.Lock()
	defer b.slotMu.Unlock()
	return b.sendControlLocked(addr, flags, payload)
}

// handleTimeSync serves a request or consumes a response.
func (b *Bind) handleTimeSync(addr netip.AddrPort, flags uint8, payload []byte) {
	t1, t2, t3, ok := DecodeTimeSync(payload)
	if !ok {
		return
	}
	switch flags {
	case FlagTimeSyncReq:
		now := b.clock.NowUnixNano()
		if t2 == 0 {
			t2 = now
		}
		if t3 == 0 {
			t3 = now
		}
		_ = b.sendControl(addr, FlagTimeSyncResp, EncodeTimeSync(t1, t2, t3))
	case FlagTimeSyncResp:
		b.syncCtl.Add(TimeSample{T1: t1, T2: t2, T3: t3, T4: b.clock.NowUnixNano()})
	}
}
