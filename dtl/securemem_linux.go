//go:build linux

package dtl

import (
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// lockedBlock is an off-heap mmap'ed buffer for key material. It attempts to
// mlock the page (so it is not swapped) and marks it MADV_DONTDUMP (so it is
// excluded from core dumps); if mlock is denied by RLIMIT_MEMLOCK it still
// keeps the data outside the Go heap and applies MADV_DONTDUMP.
type lockedBlock struct {
	mu     sync.Mutex
	mem    []byte
	locked bool
	closed bool
}

func newLockedBlock(size int, src []byte) *lockedBlock {
	if size < len(src) {
		size = len(src)
	}
	if size <= 0 {
		size = 1
	}
	page := unix.Getpagesize()
	n := (size + page - 1) / page * page
	mem, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil
	}
	if err := unix.Mlock(mem); err == nil {
		_ = unix.Madvise(mem, unix.MADV_DONTDUMP)
		b := &lockedBlock{mem: mem, locked: true}
		copy(b.mem[:len(src)], src)
		runtime.SetFinalizer(b, func(x *lockedBlock) { x.close() })
		return b
	}
	// mlock can hit a low RLIMIT_MEMLOCK in containers/unprivileged tests.
	// Keep the off-heap mmap (still not scanned/copied by the Go GC) and
	// exclude it from dumps if the kernel allows it.
	if err := unix.Madvise(mem, unix.MADV_DONTDUMP); err != nil {
		// MADV_DONTDUMP exists since Linux 3.4; if it fails, mlock also
		// failed, so avoid holding an unlocked anonymous page.
		_ = unix.Munmap(mem)
		return nil
	}
	b := &lockedBlock{mem: mem}
	copy(b.mem[:len(src)], src)
	runtime.SetFinalizer(b, func(x *lockedBlock) { x.close() })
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
	if b.locked {
		_ = unix.Munlock(b.mem)
	}
	_ = unix.Munmap(b.mem)
	b.mem = nil
}

func (b *lockedBlock) isLocked() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.locked && !b.closed
}
