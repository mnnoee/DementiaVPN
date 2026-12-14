package control

import (
	"errors"
	"net"
	"net/netip"
	"sync"
)

// MaxMessageSize bounds a control datagram.
const MaxMessageSize = 4096

// Server answers ephemeral-session requests. It is meant to be bound to the
// tunnel address of the server, so requests arrive through the base tunnel.
type Server struct {
	conn  *net.UDPConn
	alloc Allocator

	mu     sync.Mutex
	closed bool
}

// NewServer binds addr and creates the control server.
func NewServer(addr netip.AddrPort, alloc Allocator) (*Server, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	return &Server{conn: c, alloc: alloc}, nil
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
