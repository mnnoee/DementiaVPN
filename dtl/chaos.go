package dtl

import (
	"math"
	mrand "math/rand"
	"net/netip"
	"time"
)

// startBackground launches the decoy sender (when enabled) and the stall
// watchdog that rotates ports while the peer is silent.
func (b *Bind) startBackground() {
	b.chaosMu.Lock()
	defer b.chaosMu.Unlock()
	if b.chaosDone != nil {
		return
	}
	done := make(chan struct{})
	b.chaosDone = done
	b.chaosWG.Add(1)
	go func() {
		defer b.chaosWG.Done()
		b.runBackground(done)
	}()
}

// stopBackground terminates the background loop and waits for it. It must be
// called without holding b.mu, because the loop may need it.
func (b *Bind) stopBackground() {
	b.chaosMu.Lock()
	done := b.chaosDone
	b.chaosDone = nil
	b.chaosMu.Unlock()
	if done != nil {
		close(done)
		b.chaosWG.Wait()
	}
}

// runBackground combines the lognormal decoy schedule with a stall watchdog.
func (b *Bind) runBackground(done <-chan struct{}) {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	var decoyC <-chan time.Time
	var decoyTimer *time.Timer
	if b.cfg.ChaosTraffic {
		decoyTimer = time.NewTimer(b.chaosInterval(rng))
		decoyC = decoyTimer.C
	}
	watchdog := time.NewTicker(50 * time.Millisecond)
	defer watchdog.Stop()
	for {
		select {
		case <-done:
			if decoyTimer != nil {
				decoyTimer.Stop()
			}
			return
		case <-watchdog.C:
			b.maybeRotate(b.cache.currentKeys(time.Now()))
		case <-decoyC:
			if !b.isRecentlyActive(b.chaosInterval(rng)) {
				if ep := b.lastPeer.Load(); ep != nil {
					_ = b.sendDecoy(ep)
				}
			}
			decoyTimer.Reset(b.chaosInterval(rng))
		}
	}
}

func (b *Bind) isRecentlyActive(window time.Duration) bool {
	last := b.lastSend.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) < window
}

// chaosInterval samples a lognormal inter-packet interval clamped to
// [ChaosMinMS, ChaosMaxMS].
func (b *Bind) chaosInterval(rng *mrand.Rand) time.Duration {
	minMS := float64(b.cfg.ChaosMinMS)
	maxMS := float64(b.cfg.ChaosMaxMS)
	median := math.Sqrt(minMS * maxMS)
	sigma := 0.0
	if maxMS > median {
		sigma = math.Log(maxMS/median) / 1.96
	}
	v := median * math.Exp(rng.NormFloat64()*sigma)
	if v < minMS {
		v = minMS
	}
	if v > maxMS {
		v = maxMS
	}
	return time.Duration(v * float64(time.Millisecond))
}

// sendDecoy emits one authenticated decoy packet to ep.
func (b *Bind) sendDecoy(ep *Endpoint) error {
	keys := b.cache.currentKeys(time.Now())
	dst := ep.AddrPort
	if b.cfg.PortHopping {
		dst = netip.AddrPortFrom(dst.Addr(), keys.ActivePort)
	}
	udp, err := b.sendSocket(keys.EpochID)
	if err != nil {
		return err
	}
	pkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, false)
	if err != nil {
		return err
	}
	_, err = udp.WriteToUDPAddrPort(pkt, dst)
	return err
}
