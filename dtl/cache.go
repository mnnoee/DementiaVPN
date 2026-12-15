package dtl

import (
	"sync"
	"time"
	"unsafe"
)

// keyCache memoizes the current epoch window. HKDF is comparatively expensive
// and the window only changes once per epoch, so recomputing it per packet
// would waste CPU on the hot path.
//
// The cached EpochKeys are pointer-free; on Linux they are stored in a locked
// off-heap mmap page together with the master secret so the Go GC does not
// copy them through the heap and they are not swapped/dumped.
type keyCache struct {
	engine    *EpochEngine
	keysBlock *lockedBlock
	keysPtr   *[3]EpochKeys
	heapKeys  *[3]EpochKeys
	mu        sync.Mutex
	sec       int64
	epoch     uint64
	window    [3]uint64
	valid     bool
}

func newKeyCache(engine *EpochEngine) *keyCache {
	c := &keyCache{engine: engine}
	if block := newLockedBlock(int(unsafe.Sizeof([3]EpochKeys{})), nil); block != nil {
		ptr := (*[3]EpochKeys)(unsafe.Pointer(&block.slice(1)[0]))
		c.keysBlock = block
		c.keysPtr = ptr
	} else {
		c.heapKeys = new([3]EpochKeys)
		c.keysPtr = c.heapKeys
	}
	return c
}

// wipe zeroes cached epoch keys. The key cache must not be used afterwards.
func (c *keyCache) wipe() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keysBlock != nil {
		c.keysBlock.wipe()
	} else if c.keysPtr != nil {
		*c.keysPtr = [3]EpochKeys{}
	}
	c.valid = false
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
			c.keysPtr[i] = c.engine.Keys(w[i])
		}
		c.window = w
		c.valid = true
	}
	return w, *c.keysPtr
}

// currentKeys returns the keys of the epoch containing t.
func (c *keyCache) currentKeys(t time.Time) EpochKeys {
	_, keys := c.windowKeys(t)
	return keys[1]
}
