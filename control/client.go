package control

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Client talks to a control Server over the tunnel.
type Client struct {
	conn   *net.UDPConn
	server netip.AddrPort
}

// NewClient creates a client that sends to server.
func NewClient(server netip.AddrPort) (*Client, error) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	return &Client{conn: c, server: server}, nil
}

// Close closes the client socket.
func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) roundTrip(msg Message, timeout time.Duration) (Message, error) {
	msg.Version = ProtocolVersion
	data, err := encode(msg)
	if err != nil {
		return Message{}, err
	}
	if err := c.conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Message{}, err
	}
	if _, err := c.conn.WriteToUDPAddrPort(data, c.server); err != nil {
		return Message{}, err
	}
	buf := make([]byte, MaxMessageSize)
	n, _, err := c.conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return Message{}, err
	}
	reply, err := decode(buf[:n])
	if err != nil {
		return Message{}, err
	}
	if reply.Type == TypeError {
		return reply, fmt.Errorf("control: server error: %s", reply.Error)
	}
	return reply, nil
}

// RequestEphemeral asks the server for a temporary key and address.
func (c *Client) RequestEphemeral(timeout time.Duration) (Grant, error) {
	reply, err := c.roundTrip(Message{Type: TypeRequestEphemeral}, timeout)
	if err != nil {
		return Grant{}, err
	}
	if reply.Type != TypeEphemeralGranted {
		return Grant{}, ErrUnexpectedReply
	}
	addr, err := netip.ParseAddr(reply.Address)
	if err != nil {
		return Grant{}, fmt.Errorf("control: bad address %q: %w", reply.Address, err)
	}
	return Grant{
		PublicKey:  reply.PublicKey,
		Address:    addr,
		PrivateKey: reply.PrivateKey,
		Expires:    time.Unix(reply.ExpiresUnix, 0),
	}, nil
}

// Release gives the ephemeral session back to the server.
func (c *Client) Release(publicKey string, timeout time.Duration) error {
	reply, err := c.roundTrip(Message{Type: TypeRelease, PublicKey: publicKey}, timeout)
	if err != nil {
		return err
	}
	if reply.Type != TypeReleased {
		return ErrUnexpectedReply
	}
	return nil
}
