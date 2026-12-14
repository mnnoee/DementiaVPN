package dtl

import (
	"math"
	mrand "math/rand"
	"net/netip"
	"time"
)

// startChaos launches the background decoy sender when enabled.
func (b *Bind) startChaos() {
	if !b.cfg.ChaosTraffic {
		return
	}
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
		b.runChaos(done)
	}()
}

// stopChaos terminates the background sender and waits for it. It must be
// called without holding b.mu, because the goroutine may need it.
func (b *Bind) stopChaos() {
	b.chaosMu.Lock()
	done := b.chaosDone
	b.chaosDone = nil
	b.chaosMu.Unlock()
	if done != nil {
		close(done)
		b.chaosWG.Wait()
	}
}

// runChaos emits decoy packets on a lognormal schedule while the tunnel is
// idle, breaking the metronomic keepalive rhythm.
func (b *Bind) runChaos(done <-chan struct{}) {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	for {
		wait := b.chaosInterval(rng)
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-done:
			timer.Stop()
			return
		}
		if b.isRecentlyActive(wait) {
			continue
		}
		ep := b.lastPeer.Load()
		if ep == nil {
			continue
		}
		_ = b.sendDecoy(ep)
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
	pkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil)
	if err != nil {
		return err
	}
	_, err = udp.WriteToUDPAddrPort(pkt, dst)
	return err
}
