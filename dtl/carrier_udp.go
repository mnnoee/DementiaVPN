package dtl

import (
	"net"
	"net/netip"
	"sync"

	"dementia/conn"
)

// inboundPacket is one datagram delivered by a socket reader.
type inboundPacket struct {
	buf  []byte
	pool *[]byte
	addr netip.AddrPort
	sock *net.UDPConn
}

// hopper owns the socket set used for source port rotation. All fields except
// the channels are guarded by UDPCarrier.mu.
type hopper struct {
	incoming   chan inboundPacket
	done       chan struct{}
	sockets    map[*net.UDPConn]uint64 // socket -> rotation generation
	current    *net.UDPConn
	generation uint64
}

func newHopper(first *net.UDPConn) *hopper {
	return &hopper{
		incoming:   make(chan inboundPacket, 128),
		done:       make(chan struct{}),
		sockets:    map[*net.UDPConn]uint64{first: 1},
		current:    first,
		generation: 1,
	}
}

// UDPCarrier implements Carrier over UDP sockets. With source port hopping
// enabled it keeps a small set of sockets and rotates the sending one.
type UDPCarrier struct {
	sourcePortHopping bool

	mu      sync.Mutex
	udp     *net.UDPConn
	hopper  *hopper
	mark    uint32
	bufPool sync.Pool
}

var _ Carrier = (*UDPCarrier)(nil)

// NewUDPCarrier creates a UDP carrier. sourcePortHopping enables local port
// rotation.
func NewUDPCarrier(sourcePortHopping bool) *UDPCarrier {
	c := &UDPCarrier{sourcePortHopping: sourcePortHopping}
	c.bufPool.New = func() any {
		buf := make([]byte, 2048)
		return &buf
	}
	return c
}

func (c *UDPCarrier) Open(port uint16) (uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.udp != nil || c.hopper != nil {
		return 0, conn.ErrBindAlreadyOpen
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return 0, err
	}
	if c.mark != 0 {
		if err := applyMark(udp, c.mark); err != nil {
			udp.Close()
			return 0, err
		}
	}
	if c.sourcePortHopping {
		h := newHopper(udp)
		c.hopper = h
		c.startReader(udp, h)
	} else {
		c.udp = udp
	}
	actual := udp.LocalAddr().(*net.UDPAddr).Port
	return uint16(actual), nil
}

func (c *UDPCarrier) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.hopper != nil {
		close(c.hopper.done)
		for sock := range c.hopper.sockets {
			sock.Close()
		}
		c.hopper = nil
	}
	if c.udp != nil {
		err = c.udp.Close()
		c.udp = nil
	}
	return err
}

func (c *UDPCarrier) SetMark(mark uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mark = mark
	if c.udp != nil {
		return applyMark(c.udp, mark)
	}
	if c.hopper != nil {
		for sock := range c.hopper.sockets {
			if err := applyMark(sock, mark); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *UDPCarrier) BatchSize() int { return 1 }

func (c *UDPCarrier) SendTo(pkt []byte, addr netip.AddrPort) error {
	c.mu.Lock()
	sock := c.udp
	if c.hopper != nil {
		sock = c.hopper.current
	}
	c.mu.Unlock()
	if sock == nil {
		return net.ErrClosed
	}
	_, err := sock.WriteToUDPAddrPort(pkt, addr)
	return err
}

// Rotate opens a fresh local socket. Old sockets are kept for one generation
// so late replies still reach the receive path.
func (c *UDPCarrier) Rotate() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hopper == nil {
		return nil
	}
	_, err := c.rotateLocked(c.hopper)
	return err
}

func (c *UDPCarrier) rotateLocked(h *hopper) (*net.UDPConn, error) {
	sock, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, err
	}
	if c.mark != 0 {
		if err := applyMark(sock, c.mark); err != nil {
			sock.Close()
			return nil, err
		}
	}
	gen := h.generation + 1
	h.generation = gen
	h.sockets[sock] = gen
	h.current = sock
	c.startReader(sock, h)
	for old, oldGen := range h.sockets {
		if old != sock && oldGen+1 < gen {
			old.Close()
			delete(h.sockets, old)
		}
	}
	return sock, nil
}

func (c *UDPCarrier) Receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	c.mu.Lock()
	udp := c.udp
	h := c.hopper
	c.mu.Unlock()
	if h != nil {
		return c.receiveHopped(h, bufs, sizes, eps)
	}
	if udp == nil {
		return 0, net.ErrClosed
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	n, addr, err := udp.ReadFromUDPAddrPort(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	eps[0] = &Endpoint{AddrPort: addr}
	return 1, nil
}

func (c *UDPCarrier) receiveHopped(h *hopper, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	select {
	case pkt := <-h.incoming:
		defer c.bufPool.Put(pkt.pool)
		n := copy(bufs[0], pkt.buf)
		sizes[0] = n
		eps[0] = &Endpoint{AddrPort: pkt.addr}
		return 1, nil
	case <-h.done:
		return 0, net.ErrClosed
	}
}

// startReader pumps datagrams from one socket into the hopper channel. The
// channel is bounded: if the device does not keep up, packets are dropped
// rather than blocking the reader.
func (c *UDPCarrier) startReader(sock *net.UDPConn, h *hopper) {
	go func() {
		for {
			bufp := c.bufPool.Get().(*[]byte)
			buf := *bufp
			n, addr, err := sock.ReadFromUDPAddrPort(buf)
			if err != nil {
				c.bufPool.Put(bufp)
				return
			}
			select {
			case h.incoming <- inboundPacket{buf: buf[:n], pool: bufp, addr: addr, sock: sock}:
			case <-h.done:
				c.bufPool.Put(bufp)
				return
			default:
				c.bufPool.Put(bufp)
			}
		}
	}()
}
