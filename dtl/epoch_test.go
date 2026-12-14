package dtl

import (
	"bytes"
	"testing"
	"time"
)

func testEpochConfig() EpochConfig {
	return EpochConfig{
		BasePort:     20000,
		PortSpan:     2000,
		ProfileCount: 4,
	}
}

func TestEpochDurationBounds(t *testing.T) {
	e := NewEpochEngine([]byte("test-secret"), testEpochConfig())
	for id := uint64(0); id < 2000; id++ {
		d := e.durationFor(id)
		if d < MinEpochDuration || d > MaxEpochDuration {
			t.Fatalf("epoch %d duration %v outside [%v, %v]", id, d, MinEpochDuration, MaxEpochDuration)
		}
	}
}

func TestEpochAtDeterministic(t *testing.T) {
	e := NewEpochEngine([]byte("test-secret"), testEpochConfig())
	base := time.Unix(1_700_000_000, 0)
	var last uint64
	for i := 0; i < 5000; i++ {
		ts := base.Add(time.Duration(i) * 17 * time.Second)
		id := e.EpochAt(ts)
		if again := e.EpochAt(ts); again != id {
			t.Fatalf("non-deterministic epoch at %v: %d != %d", ts, id, again)
		}
		if i > 0 && id < last {
			t.Fatalf("epoch went backwards at %v: %d < %d", ts, id, last)
		}
		last = id
	}
}

func TestEpochAtContainsTime(t *testing.T) {
	e := NewEpochEngine([]byte("test-secret"), testEpochConfig())
	base := time.Unix(1_600_000_000, 0)
	maxSec := uint64(e.Config().MaxDuration / time.Second)
	slots := e.slotsPerBlock()
	for i := 0; i < 2000; i++ {
		ts := base.Add(time.Duration(i) * 31 * time.Second)
		id := e.EpochAt(ts)
		block, slot := id/slots, id%slots
		d := uint64(e.durationFor(id) / time.Second)
		start := block * maxSec
		secs := uint64(ts.Unix())
		if secs < start+slot*d || secs >= start+(slot+1)*d {
			t.Fatalf("time %d not inside epoch %d (block %d slot %d duration %ds)", secs, id, block, slot, d)
		}
	}
}

func TestEpochKeysDeterministic(t *testing.T) {
	secret := []byte("shared-master-secret")
	a := NewEpochEngine(secret, testEpochConfig())
	b := NewEpochEngine(secret, testEpochConfig())
	for id := uint64(0); id < 100; id++ {
		ka, kb := a.Keys(id), b.Keys(id)
		if ka != kb {
			t.Fatalf("epoch %d keys differ between peers", id)
		}
		if ka.ActivePort < 20000 || ka.ActivePort >= 22000 {
			t.Fatalf("epoch %d port %d outside pool", id, ka.ActivePort)
		}
		if ka.MimicProfileID >= 4 {
			t.Fatalf("epoch %d mimic profile %d outside range", id, ka.MimicProfileID)
		}
		if id > 0 {
			prev := a.Keys(id - 1)
			if prev.HeaderKey == ka.HeaderKey {
				t.Fatalf("epoch %d header key equals previous epoch", id)
			}
			if bytes.Equal(prev.PadSeed[:], ka.PadSeed[:]) {
				t.Fatalf("epoch %d pad seed equals previous epoch", id)
			}
		}
	}
}

func TestEpochKeysSecretMatters(t *testing.T) {
	a := NewEpochEngine([]byte("secret-a"), testEpochConfig())
	b := NewEpochEngine([]byte("secret-b"), testEpochConfig())
	if a.Keys(42).HeaderKey == b.Keys(42).HeaderKey {
		t.Fatal("different secrets produced the same header key")
	}
}

func TestEpochWindow(t *testing.T) {
	e := NewEpochEngine([]byte("s"), testEpochConfig())
	if w := e.Window(10); w != [3]uint64{9, 10, 11} {
		t.Fatalf("unexpected window: %v", w)
	}
	if w := e.Window(0); w != [3]uint64{0, 0, 1} {
		t.Fatalf("unexpected window at zero: %v", w)
	}
}

func TestEpochDriftOffset(t *testing.T) {
	cfg := testEpochConfig()
	base := NewEpochEngine([]byte("s"), cfg)
	cfg.DriftOffset = time.Minute
	drifted := NewEpochEngine([]byte("s"), cfg)

	differs := false
	for i := 0; i < 100; i++ {
		ts := time.Unix(1_700_000_000+int64(i*137), 0)
		if base.EpochAt(ts) != drifted.EpochAt(ts) {
			differs = true
			break
		}
	}
	if !differs {
		t.Fatal("drift offset had no effect on the epoch")
	}
}
