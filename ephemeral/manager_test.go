package ephemeral

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeUAPI is a minimal WireGuard UAPI server that records set operations.
type fakeUAPI struct {
	path string
	ln   net.Listener

	mu      sync.Mutex
	sets    []string
	private string
}

func newFakeUAPI(t *testing.T) *fakeUAPI {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUAPI{path: path, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				var req strings.Builder
				for {
					n, err := c.Read(buf)
					if n > 0 {
						req.Write(buf[:n])
					}
					if err != nil || strings.HasSuffix(req.String(), "\n\n") {
						break
					}
				}
				f.mu.Lock()
				f.sets = append(f.sets, req.String())
				private := f.private
				f.mu.Unlock()
				if strings.HasPrefix(req.String(), "get=1") {
					_, _ = fmt.Fprintf(c, "private_key=%s\nerrno=0\n\n", private)
					return
				}
				if line := strings.TrimSuffix(strings.TrimPrefix(req.String(), "set=1\n"), "\n\n"); strings.HasPrefix(line, "private_key=") {
					f.mu.Lock()
					f.private = strings.TrimPrefix(line, "private_key=")
					f.mu.Unlock()
				}
				_, _ = c.Write([]byte("errno=0\n\n"))
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeUAPI) operations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sets...)
}

func TestManagerAllocateRelease(t *testing.T) {
	uapi := newFakeUAPI(t)
	m := NewManager(uapi.path, netip.MustParsePrefix("10.200.0.0/30"), time.Minute)
	defer m.Close()

	s1, err := m.Allocate()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := m.Allocate()
	if err != nil {
		t.Fatal(err)
	}
	if s1.Address == s2.Address {
		t.Fatalf("duplicate address %s", s1.Address)
	}
	if _, err := m.Allocate(); err != ErrPoolExhausted {
		t.Fatalf("third allocation error = %v, want ErrPoolExhausted", err)
	}
	if len(s1.PrivateKeyHex()) != 64 || len(s1.PublicKeyHex) != 64 {
		t.Fatal("unexpected key encoding")
	}

	if err := m.Release(s1.PublicKeyHex); err != nil {
		t.Fatal(err)
	}
	for i, v := range s1.privateKey {
		if v != 0 {
			t.Fatalf("private key byte %d not wiped", i)
		}
	}
	if err := m.Release(s1.PublicKeyHex); err != ErrUnknownPeer {
		t.Fatalf("second release error = %v, want ErrUnknownPeer", err)
	}

	ops := uapi.operations()
	if len(ops) != 3 {
		t.Fatalf("uapi operations = %d, want 3", len(ops))
	}
	if !strings.Contains(ops[0], "allowed_ip=10.200.0.1/32") {
		t.Fatalf("unexpected first operation: %q", ops[0])
	}
	if !strings.Contains(ops[2], "remove=true") {
		t.Fatalf("release did not send remove: %q", ops[2])
	}
}

func TestManagerExpiry(t *testing.T) {
	uapi := newFakeUAPI(t)
	m := NewManager(uapi.path, netip.MustParsePrefix("10.200.0.0/30"), 60*time.Millisecond)
	defer m.Close()

	s1, err := m.Allocate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Allocate(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Allocate(); err != ErrPoolExhausted {
		t.Fatalf("pool should be exhausted, got %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	reallocated := false
	for time.Now().Before(deadline) {
		if _, err := m.Allocate(); err == nil {
			reallocated = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !reallocated {
		t.Fatal("expired sessions were not reaped")
	}
	for i, v := range s1.privateKey {
		if v != 0 {
			t.Fatalf("expired private key byte %d not wiped", i)
		}
	}
}

func TestManagerCloseReleasesAll(t *testing.T) {
	uapi := newFakeUAPI(t)
	m := NewManager(uapi.path, netip.MustParsePrefix("10.200.0.0/24"), time.Minute)
	if _, err := m.Allocate(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Allocate(); err != ErrClosed {
		t.Fatalf("allocate after close = %v, want ErrClosed", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	ops := uapi.operations()
	last := ops[len(ops)-1]
	if !strings.Contains(last, "remove=true") {
		t.Fatalf("close did not remove the peer: %q", last)
	}
}

func TestManagerUAPIError(t *testing.T) {
	// No UAPI socket: allocation must fail cleanly.
	m := NewManager(filepath.Join(t.TempDir(), "missing.sock"), netip.MustParsePrefix("10.200.0.0/24"), time.Minute)
	defer m.Close()
	if _, err := m.Allocate(); err == nil {
		t.Fatal("allocation succeeded without a UAPI socket")
	}
}

func TestSwitchPrivateKey(t *testing.T) {
	uapi := newFakeUAPI(t)
	uapi.mu.Lock()
	uapi.private = "aaaa"
	uapi.mu.Unlock()

	restore, err := SwitchPrivateKey(uapi.path, "bbbb")
	if err != nil {
		t.Fatal(err)
	}
	uapi.mu.Lock()
	got := uapi.private
	uapi.mu.Unlock()
	if got != "bbbb" {
		t.Fatalf("private key = %q, want bbbb", got)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	uapi.mu.Lock()
	got = uapi.private
	uapi.mu.Unlock()
	if got != "aaaa" {
		t.Fatalf("restored private key = %q, want aaaa", got)
	}
}
