package dtl

import (
	"sync"
	"time"
)

// keyCache memoizes the current epoch window. HKDF is comparatively expensive
// and the window only changes once per epoch, so recomputing it per packet
// would waste CPU on the hot path.
type keyCache struct {
	engine *EpochEngine

	mu     sync.Mutex
	sec    int64
	epoch  uint64
	window [3]uint64
	keys   [3]EpochKeys
	valid  bool
}

func newKeyCache(engine *EpochEngine) *keyCache {
	return &keyCache{engine: engine}
}

// windowKeys returns the receive window identifiers and their keys for the
// epoch containing t. The current epoch is always window[1].
func (c *keyCache) windowKeys(t time.Time) ([3]uint64, [3]EpochKeys) {
	sec := t.Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sec != sec {
		c.sec = sec
		c.epoch = c.engine.EpochAt(t)
	}
	w := c.engine.Window(c.epoch)
	if !c.valid || c.window != w {
		for i := range w {
			c.keys[i] = c.engine.Keys(w[i])
		}
		c.window = w
		c.valid = true
	}
	return w, c.keys
}

// currentKeys returns the keys of the epoch containing t.
func (c *keyCache) currentKeys(t time.Time) EpochKeys {
	_, keys := c.windowKeys(t)
	return keys[1]
}
