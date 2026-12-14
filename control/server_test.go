package control

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeAllocator struct {
	mu       sync.Mutex
	grants   map[string]Grant
	failNext bool
	released []string
}

func newFakeAllocator() *fakeAllocator {
	return &fakeAllocator{grants: make(map[string]Grant)}
}

func (f *fakeAllocator) Allocate() (Grant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return Grant{}, errors.New("pool exhausted")
	}
	g := Grant{
		PublicKey:  "pubkey",
		Address:    netip.MustParseAddr("10.200.0.42"),
		PrivateKey: "privkey",
		Expires:    time.Now().Add(time.Minute),
	}
	f.grants[g.PublicKey] = g
	return g, nil
}

func (f *fakeAllocator) Release(publicKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.grants[publicKey]; !ok {
		return errors.New("unknown session")
	}
	delete(f.grants, publicKey)
	f.released = append(f.released, publicKey)
	return nil
}

func startTestServer(t *testing.T, alloc Allocator) *Server {
	t.Helper()
	srv, err := NewServer(netip.MustParseAddrPort("127.0.0.1:0"), alloc)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { srv.Close() })
	return srv
}

func TestRequestAndRelease(t *testing.T) {
	alloc := newFakeAllocator()
	srv := startTestServer(t, alloc)
	cli, err := NewClient(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	grant, err := cli.RequestEphemeral(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if grant.Address.String() != "10.200.0.42" || grant.PrivateKey != "privkey" || grant.PublicKey != "pubkey" {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	if grant.Expires.IsZero() {
		t.Fatal("expiry not set")
	}
	if err := cli.Release(grant.PublicKey, time.Second); err != nil {
		t.Fatal(err)
	}
	alloc.mu.Lock()
	released := len(alloc.released)
	alloc.mu.Unlock()
	if released != 1 {
		t.Fatalf("released %d sessions, want 1", released)
	}
}

func TestServerErrorReply(t *testing.T) {
	alloc := newFakeAllocator()
	alloc.failNext = true
	srv := startTestServer(t, alloc)
	cli, err := NewClient(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if _, err := cli.RequestEphemeral(time.Second); err == nil {
		t.Fatal("expected an error reply")
	}
}

func TestUnknownRelease(t *testing.T) {
	alloc := newFakeAllocator()
	srv := startTestServer(t, alloc)
	cli, err := NewClient(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if err := cli.Release("missing", time.Second); err == nil {
		t.Fatal("releasing an unknown session succeeded")
	}
}

func TestClientTimeout(t *testing.T) {
	// Nothing listens on this address.
	cli, err := NewClient(netip.MustParseAddrPort("127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.RequestEphemeral(50 * time.Millisecond); err == nil {
		t.Fatal("request without a server succeeded")
	}
}

func TestRequestRateLimit(t *testing.T) {
	alloc := newFakeAllocator()
	srv := startTestServer(t, alloc)
	cli, err := NewClient(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	granted := 0
	for i := 0; i < 30; i++ {
		if _, err := cli.RequestEphemeral(30 * time.Millisecond); err == nil {
			granted++
		}
	}
	if granted == 0 || granted > int(requestBurst)+6 {
		t.Fatalf("granted %d of 30 rapid requests, want 1..%d", granted, int(requestBurst)+6)
	}
}
