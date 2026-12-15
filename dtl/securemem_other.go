//go:build !linux

package dtl

import "sync"

// Fallback for non-Linux builds: plain heap bytes with explicit wiping.
// mlock/MADV_DONTDUMP are Linux-specific; the Go GC caveat remains documented
// in INSTRUCTION.md.
type lockedBlock struct {
	mu     sync.Mutex
	mem    []byte
	closed bool
}

func newLockedBlock(size int, src []byte) *lockedBlock {
	if size < len(src) {
		size = len(src)
	}
	if size <= 0 {
		size = 1
	}
	b := &lockedBlock{mem: make([]byte, size)}
	copy(b.mem[:len(src)], src)
	return b
}

func (b *lockedBlock) slice(n int) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || n < 0 || n > len(b.mem) {
		return nil
	}
	return b.mem[:n]
}

func (b *lockedBlock) wipe() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	for i := range b.mem {
		b.mem[i] = 0
	}
}

func (b *lockedBlock) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for i := range b.mem {
		b.mem[i] = 0
	}
	b.mem = nil
}

func (b *lockedBlock) isLocked() bool { return false }
