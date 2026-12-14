package dtl

import (
	"sync"
	"testing"
	"time"
)

func TestKeyCacheMatchesEngine(t *testing.T) {
	engine := NewEpochEngine([]byte("cache-secret"), testEpochConfig())
	cache := newKeyCache(engine)
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < 500; i++ {
		ts := base.Add(time.Duration(i) * 13 * time.Second)
		w, keys := cache.windowKeys(ts)
		if want := engine.Window(engine.EpochAt(ts)); w != want {
			t.Fatalf("window mismatch at %v: %v != %v", ts, w, want)
		}
		for j := range w {
			if keys[j] != engine.Keys(w[j]) {
				t.Fatalf("key mismatch at %v for epoch %d", ts, w[j])
			}
		}
		if cur := cache.currentKeys(ts); cur != engine.Keys(engine.EpochAt(ts)) {
			t.Fatalf("current key mismatch at %v", ts)
		}
	}
}

func TestKeyCacheConcurrent(t *testing.T) {
	engine := NewEpochEngine([]byte("cache-secret"), testEpochConfig())
	cache := newKeyCache(engine)
	base := time.Unix(1_700_000_000, 0)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				ts := base.Add(time.Duration((g*500+i)%10000) * time.Second)
				_, keys := cache.windowKeys(ts)
				if keys[1].EpochID != engine.EpochAt(ts) {
					t.Errorf("stale current epoch at %v", ts)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
