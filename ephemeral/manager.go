// Package ephemeral manages short-lived WireGuard peers for Dementia.
//
// The server allocates a temporary key pair and an address from an internal
// pool for every session, pushes the peer into the running device over its
// UAPI socket, and removes and wipes it when the session expires.
package ephemeral

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var (
	ErrClosed        = errors.New("ephemeral: manager is closed")
	ErrPoolExhausted = errors.New("ephemeral: address pool exhausted")
	ErrUnknownPeer   = errors.New("ephemeral: unknown session")
)

// uapiRequest sends one "set" operation to a WireGuard UAPI socket.
func uapiRequest(path string, lines []string) error {
	c, err := net.Dial("unix", path)
	if err != nil {
		return fmt.Errorf("ephemeral: dial uapi: %w", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("set=1\n" + strings.Join(lines, "\n") + "\n\n")); err != nil {
		return fmt.Errorf("ephemeral: write uapi: %w", err)
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return fmt.Errorf("ephemeral: read uapi: %w", err)
	}
	if !strings.HasPrefix(resp, "errno=0") {
		return fmt.Errorf("ephemeral: uapi error: %s", strings.TrimSpace(resp))
	}
	return nil
}

// Session is one ephemeral peer. The private key belongs to the client and
// must be delivered over the authenticated control channel.
type Session struct {
	PublicKeyHex string
	Address      netip.Addr
	Created      time.Time
	Expires      time.Time

	privateKey []byte
}

// PrivateKeyHex returns the client's temporary private key as hex. Callers
// must treat it as a secret.
func (s *Session) PrivateKeyHex() string {
	return fmt.Sprintf("%x", s.privateKey)
}

// Manager allocates and reaps ephemeral peers.
type Manager struct {
	uapiPath string
	pool     netip.Prefix
	ttl      time.Duration

	mu     sync.Mutex
	used   map[netip.Addr]*Session
	closed bool

	stop chan struct{}
	wg   sync.WaitGroup
}

// NewManager starts a manager that talks to the UAPI socket at path and
// hands out addresses from pool.
func NewManager(uapiPath string, pool netip.Prefix, ttl time.Duration) *Manager {
	m := &Manager{
		uapiPath: uapiPath,
		pool:     pool.Masked(),
		ttl:      ttl,
		used:     make(map[netip.Addr]*Session),
		stop:     make(chan struct{}),
	}
	m.wg.Add(1)
	go m.reaper()
	return m
}

// Allocate creates a key pair, reserves an address and adds the peer through
// UAPI. Nothing is delivered to the client automatically.
func (m *Manager) Allocate() (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	addr, ok := m.nextAddrLocked()
	if !ok {
		return nil, ErrPoolExhausted
	}
	pubHex, priv, err := newKeypair()
	if err != nil {
		return nil, err
	}
	if err := uapiRequest(m.uapiPath, []string{
		"public_key=" + pubHex,
		"allowed_ip=" + addr.String() + "/32",
	}); err != nil {
		wipe(priv)
		return nil, err
	}
	now := time.Now()
	s := &Session{
		PublicKeyHex: pubHex,
		Address:      addr,
		Created:      now,
		Expires:      now.Add(m.ttl),
		privateKey:   priv,
	}
	m.used[addr] = s
	return s, nil
}

// Release removes the peer from the device and wipes its private key.
func (m *Manager) Release(publicKeyHex string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for addr, s := range m.used {
		if s.PublicKeyHex == publicKeyHex {
			delete(m.used, addr)
			wipe(s.privateKey)
			return uapiRequest(m.uapiPath, []string{
				"public_key=" + publicKeyHex,
				"remove=true",
			})
		}
	}
	return ErrUnknownPeer
}

// Close stops the reaper and releases every live session.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	close(m.stop)
	m.wg.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	var firstErr error
	for addr, s := range m.used {
		delete(m.used, addr)
		wipe(s.privateKey)
		if err := uapiRequest(m.uapiPath, []string{"public_key=" + s.PublicKeyHex, "remove=true"}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) reaper() {
	defer m.wg.Done()
	interval := m.ttl / 4
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	if interval > time.Minute {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.releaseExpired()
		}
	}
}

func (m *Manager) releaseExpired() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for addr, s := range m.used {
		if now.Before(s.Expires) {
			continue
		}
		delete(m.used, addr)
		wipe(s.privateKey)
		_ = uapiRequest(m.uapiPath, []string{"public_key=" + s.PublicKeyHex, "remove=true"})
	}
}

func (m *Manager) nextAddrLocked() (netip.Addr, bool) {
	first := m.pool.Addr()
	last := lastAddr(m.pool)
	for addr := first.Next(); addr.IsValid() && m.pool.Contains(addr) && addr.Compare(last) < 0; addr = addr.Next() {
		if _, taken := m.used[addr]; !taken {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// lastAddr returns the highest address of the prefix (broadcast for IPv4).
func lastAddr(p netip.Prefix) netip.Addr {
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		v := binary.BigEndian.Uint32(addr.AsSlice())
		v |= ^uint32(0) >> bits
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], v)
		return netip.AddrFrom4(out)
	}
	var out [16]byte
	copy(out[:], addr.AsSlice())
	for i := bits; i < 128; i++ {
		out[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(out)
}
