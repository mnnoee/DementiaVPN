package dtl

import (
	"bytes"
	"testing"
	"time"
)

func TestEpochEngineSecretLockedAndWipe(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, 32)
	engine := NewEpochEngine(secret, EpochConfig{})
	// The secret must remain usable and identical regardless of whether
	// mlock succeeded or the heap fallback was used.
	keys := engine.Keys(engine.EpochAt(time.Unix(1_700_000_000, 0)))
	if keys.HeaderKey == ([32]byte{}) {
		t.Fatal("derived an all-zero header key")
	}
	if got := engine.secret; !bytes.Equal(got, secret) {
		t.Fatalf("secret changed: %x", got)
	}
	if engine.secretBlock == nil {
		t.Fatal("expected off-heap or fallback lockedBlock to be allocated")
	}
	if engine.SecretLocked() {
		t.Log("mlock succeeded for master secret")
	} else {
		t.Log("mlock unavailable (RLIMIT_MEMLOCK?), using off-heap/heap fallback")
	}
	engine.Wipe()
	if engine.secretBlock != nil || engine.secret != nil {
		t.Fatal("Wipe did not release engine secret")
	}
}

func TestBindWipeZeroesKeys(t *testing.T) {
	cfg := testBindConfig()
	cfg.Carrier = noopCarrier{}
	b := NewBind(testSecret(), cfg)
	keys := b.cache.currentKeys(b.now())
	if keys.HeaderKey == ([32]byte{}) {
		t.Fatal("cache returned zero key")
	}
	block := b.cache.keysBlock
	b.Wipe()
	if block != nil {
		// After wipe the off-heap page must be zeroed before close.
		// Wipe calls keyCache.wipe (zeroes in place) and then engine.Wipe,
		// but does not unmap keysBlock yet (finalizer will); reading its
		// bytes is safe until close.
		if block.closed {
			return
		}
		for i, v := range block.mem {
			if v != 0 {
				t.Fatalf("cached key byte %d not zeroed after Wipe: %d", i, v)
			}
		}
	}
	if b.cache.keysPtr != nil {
		for i := range b.cache.keysPtr {
			if b.cache.keysPtr[i].HeaderKey != ([32]byte{}) {
				t.Fatalf("cached key %d not zeroed", i)
			}
		}
	}
}
