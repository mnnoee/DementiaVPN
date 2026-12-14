package control

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// MaxMessageSize bounds a control datagram.
const MaxMessageSize = 4096

// Per-source request budget: a valid tunnel peer cannot flood the pool.
const (
	requestRate  = 5.0
	requestBurst = 10.0
	maxSources   = 1024
)

type sourceBucket struct {
	tokens float64
	last   time.Time
}

// Server answers ephemeral-session requests. It is bound to the tunnel
// address and (on Linux) to the tunnel device, so requests only arrive
// through an established WireGuard session.
type Server struct {
	conn  *net.UDPConn
	alloc Allocator

	mu      sync.Mutex
	closed  bool
	buckets map[netip.Addr]*sourceBucket
}

// NewServer binds addr and creates the control server.
func NewServer(addr netip.AddrPort, alloc Allocator) (*Server, error) {
	return NewServerOnInterface(addr, "", alloc)
}

// NewServerOnInterface binds addr and pins the socket to iface
// (SO_BINDTODEVICE), so packets from outside the tunnel are not delivered.
func NewServerOnInterface(addr netip.AddrPort, iface string, alloc Allocator) (*Server, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	if iface != "" {
		if err := bindToDevice(c, iface); err != nil {
			c.Close()
			return nil, err
		}
	}
	return &Server{conn: c, alloc: alloc}, nil
}

// allow applies a per-source token bucket.
func (s *Server) allow(addr netip.Addr) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buckets == nil {
		s.buckets = make(map[netip.Addr]*sourceBucket)
	}
	b := s.buckets[addr]
	if b == nil {
		if len(s.buckets) >= maxSources {
			for a, x := range s.buckets {
				if now.Sub(x.last) > time.Minute {
					delete(s.buckets, a)
				}
			}
			if len(s.buckets) >= maxSources {
				return false
			}
		}
		b = &sourceBucket{tokens: requestBurst, last: now}
		s.buckets[addr] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * requestRate
	if b.tokens > requestBurst {
		b.tokens = requestBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Addr returns the bound address.
func (s *Server) Addr() netip.AddrPort {
	return s.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Serve processes requests until Close.
func (s *Server) Serve() error {
	buf := make([]byte, MaxMessageSize)
	for {
		n, addr, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		if !s.allow(addr.Addr()) {
			continue
		}
		msg, err := decode(buf[:n])
		if err != nil {
			continue
		}
		if reply := s.handle(msg); reply != nil {
			data, err := encode(*reply)
			if err == nil {
				_, _ = s.conn.WriteToUDPAddrPort(data, addr)
			}
		}
	}
}

func (s *Server) handle(msg Message) *Message {
	switch msg.Type {
	case TypeRequestEphemeral:
		grant, err := s.alloc.Allocate()
		if err != nil {
			return &Message{Type: TypeError, Version: ProtocolVersion, Error: err.Error()}
		}
		return &Message{
			Type:        TypeEphemeralGranted,
			Version:     ProtocolVersion,
			PublicKey:   grant.PublicKey,
			Address:     grant.Address.String(),
			PrivateKey:  grant.PrivateKey,
			ExpiresUnix: grant.Expires.Unix(),
		}
	case TypeRelease:
		if err := s.alloc.Release(msg.PublicKey); err != nil {
			return &Message{Type: TypeError, Version: ProtocolVersion, Error: err.Error()}
		}
		return &Message{Type: TypeReleased, Version: ProtocolVersion, PublicKey: msg.PublicKey}
	default:
		return &Message{Type: TypeError, Version: ProtocolVersion, Error: "unknown message type"}
	}
}

// Close stops the server and closes the socket.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.conn.Close()
}

// ErrUnexpectedReply is returned when the server answers with an unknown or
// mismatched message.
var ErrUnexpectedReply = errors.New("control: unexpected reply")
