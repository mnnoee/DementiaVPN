package dtl

import (
	"sync"
	"testing"
	"time"

	"dementia/conn"
)

func TestVirtualClockMonotonic(t *testing.T) {
	c := NewVirtualClock()
	first := c.NowUnixNano()
	time.Sleep(5 * time.Millisecond)
	second := c.NowUnixNano()
	if second-first < int64(5*time.Millisecond) {
		t.Fatalf("clock did not advance: %d -> %d", first, second)
	}
	c.AddDrift(150 * time.Millisecond)
	if d := c.Drift(); d != 150*time.Millisecond {
		t.Fatalf("drift = %v", d)
	}
	if got := c.NowUnixNano(); got-second < int64(150*time.Millisecond) {
		t.Fatal("drift not applied")
	}
}

func TestVirtualClockConcurrentReads(t *testing.T) {
	c := NewVirtualClock()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10000; j++ {
				_ = c.NowUnixNano()
			}
		}()
	}
	wg.Wait()
}

func TestTimeSyncPayload(t *testing.T) {
	b := EncodeTimeSync(-1, 2, 1<<62)
	t1, t2, t3, ok := DecodeTimeSync(b)
	if !ok || t1 != -1 || t2 != 2 || t3 != 1<<62 {
		t.Fatalf("round trip: %d %d %d %v", t1, t2, t3, ok)
	}
	if _, _, _, ok := DecodeTimeSync(b[:10]); ok {
		t.Fatal("short payload accepted")
	}
}

func TestSyncAsymmetricSpike(t *testing.T) {
	clock := NewVirtualClock()
	ctl := NewSyncController(clock, 8, 50*time.Millisecond)

	// True offset 100 ms, symmetric RTT 10 ms.
	const offset = int64(100 * time.Millisecond)
	base := time.Now().UnixNano()
	var stepped int64
	for i := int64(0); i < 4; i++ {
		t1 := base + i*int64(time.Second)
		t4 := t1 + int64(10*time.Millisecond)
		t2 := t1 + int64(5*time.Millisecond) + offset
		t3 := t2 + 1
		applied := int64(ctl.Add(TimeSample{T1: t1, T2: t2, T3: t3, T4: t4}))
		if i == 0 {
			stepped = applied
		}
	}

	// One-way queueing spike: +200 ms on the server->client leg.
	t1 := base + 4*int64(time.Second)
	t4 := t1 + int64(410*time.Millisecond)
	t2 := t1 + int64(5*time.Millisecond) + offset
	t3 := t2 + 1
	before := clock.Drift()
	applied := ctl.Add(TimeSample{T1: t1, T2: t2, T3: t3, T4: t4})
	if applied != 0 {
		t.Fatalf("spike was not rejected, applied %v", applied)
	}
	if clock.Drift() != before {
		t.Fatal("clock changed on a rejected sample")
	}

	// The estimate from the clean window must stay within 20 ms of the truth.
	if stepped < offset-int64(20*time.Millisecond) || stepped > offset+int64(20*time.Millisecond) {
		t.Fatalf("offset estimate %v outside ±20 ms of %v", time.Duration(stepped), time.Duration(offset))
	}
}

func TestSyncSlewAfterWarmup(t *testing.T) {
	clock := NewVirtualClock()
	ctl := NewSyncController(clock, 8, 50*time.Millisecond)
	base := time.Now().UnixNano()
	const offset = int64(500 * time.Millisecond)
	for i := int64(0); i < 6; i++ {
		t1 := base + i*int64(time.Second)
		t4 := t1 + int64(4*time.Millisecond)
		t2 := t1 + int64(2*time.Millisecond) + offset
		t3 := t2 + 1
		applied := ctl.Add(TimeSample{T1: t1, T2: t2, T3: t3, T4: t4})
		if i < 3 && applied != time.Duration(offset) {
			t.Fatalf("step %d applied %v, want %v", i, applied, time.Duration(offset))
		}
		if i >= 3 && (applied > 50*time.Millisecond || applied < -50*time.Millisecond) {
			t.Fatalf("slew %d applied %v, above 50 ms", i, applied)
		}
	}
}

func TestSyncRejectsBadRTT(t *testing.T) {
	clock := NewVirtualClock()
	ctl := NewSyncController(clock, 8, 0)
	if got := ctl.Add(TimeSample{T1: 0, T2: 0, T3: 10, T4: 5}); got != 0 {
		t.Fatalf("negative RTT sample applied %v", got)
	}
	if ctl.Applied() != 0 {
		t.Fatal("bad sample counted")
	}
}

func TestTimeSyncExchange(t *testing.T) {
	vcfg := VRTCConfig{Enabled: true}
	cfgA := testBindConfig()
	cfgA.VRTC = vcfg
	cfgB := testBindConfig()
	cfgB.VRTC = vcfg
	a := NewBind(testSecret(), cfgA)
	b := NewBind(testSecret(), cfgB)
	openTestBind(t, a)
	portB := openTestBind(t, b)
	ep := endpointFor(t, b, portB).(*Endpoint)

	// Keep the exchange deterministic: no init decoy, no rotation.
	a.initPending.Store(false)
	b.initPending.Store(false)
	a.lastEpoch.Store(a.cache.currentKeys(a.now()).EpochID)
	a.hasEpoch.Store(true)

	t1 := a.clock.NowUnixNano()
	if err := a.sendControl(ep.AddrPort, FlagTimeSyncReq, EncodeTimeSync(t1, 0, 0)); err != nil {
		t.Fatal(err)
	}

	recv := func(bind *Bind) {
		buf := make([]byte, 2048)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		if _, err := bind.receive([][]byte{buf}, sizes, eps); err != nil {
			t.Fatal(err)
		}
	}
	recv(b) // request consumed, response sent
	recv(a) // response consumed, sample applied

	if a.syncCtl.Applied() == 0 {
		t.Fatal("time-sync sample was not applied")
	}
}
