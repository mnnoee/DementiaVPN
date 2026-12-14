package session

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dementia/control"
)

// fakeUAPI is a minimal WireGuard UAPI socket holding one private key.
type fakeUAPI struct {
	path string

	mu  sync.Mutex
	key string
}

func newFakeUAPI(t *testing.T) *fakeUAPI {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUAPI{path: path, key: "aaaa"}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req strings.Builder
				buf := make([]byte, 4096)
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
				defer f.mu.Unlock()
				if strings.HasPrefix(req.String(), "get=1") {
					_, _ = c.Write([]byte("private_key=" + f.key + "\nerrno=0\n\n"))
					return
				}
				for _, line := range strings.Split(req.String(), "\n") {
					if strings.HasPrefix(line, "private_key=") {
						f.key = strings.TrimPrefix(line, "private_key=")
					}
				}
				_, _ = c.Write([]byte("errno=0\n\n"))
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeUAPI) current() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.key
}

type fakeAllocator struct {
	mu       sync.Mutex
	grant    control.Grant
	released string
}

func (a *fakeAllocator) Allocate() (control.Grant, error) { return a.grant, nil }
func (a *fakeAllocator) Release(publicKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.released = publicKey
	return nil
}
func (a *fakeAllocator) releasedKey() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.released
}

type fakeSetter struct {
	applied  chan netip.Addr
	restored chan struct{}
}

func (s *fakeSetter) Set(addr netip.Addr) (func() error, error) {
	s.applied <- addr
	return func() error { s.restored <- struct{}{}; return nil }, nil
}

func TestRunAppliesAndRestores(t *testing.T) {
	uapi := newFakeUAPI(t)
	alloc := &fakeAllocator{grant: control.Grant{
		PublicKey:  "pub",
		Address:    netip.MustParseAddr("10.200.0.42"),
		PrivateKey: "bbbb",
		Expires:    time.Now().Add(time.Minute),
	}}
	srv, err := control.NewServer(netip.MustParseAddrPort("127.0.0.1:0"), alloc)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	setter := &fakeSetter{applied: make(chan netip.Addr, 1), restored: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{ControlAddr: srv.Addr(), UAPIPath: uapi.path, AddrSetter: setter})
	}()

	select {
	case addr := <-setter.applied:
		if addr.String() != "10.200.0.42" {
			t.Fatalf("applied address %s", addr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session was not applied")
	}
	if got := uapi.current(); got != "bbbb" {
		t.Fatalf("private key = %q, want bbbb", got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-setter.restored:
	case <-time.After(2 * time.Second):
		t.Fatal("address was not restored")
	}
	if got := uapi.current(); got != "aaaa" {
		t.Fatalf("restored private key = %q, want aaaa", got)
	}
	if alloc.releasedKey() != "pub" {
		t.Fatalf("released %q, want pub", alloc.releasedKey())
	}
}

func TestRunCancelledBeforeGrant(t *testing.T) {
	uapi := newFakeUAPI(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Nothing listens on this address: Run must give up on ctx cancellation.
	err := Run(ctx, Config{ControlAddr: netip.MustParseAddrPort("127.0.0.1:1"), UAPIPath: uapi.path, AddrSetter: &fakeSetter{}})
	if err != nil {
		t.Fatal(err)
	}
	if got := uapi.current(); got != "aaaa" {
		t.Fatalf("private key changed without a grant: %q", got)
	}
}
