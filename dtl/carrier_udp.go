package dtl

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"dementia/conn"
)

const (
	// defaultSocketGrace is how long a rotated-out socket stays open so that
	// late replies still reach the receive path (make-before-break).
	defaultSocketGrace = 2 * time.Second
	// maxHopperSockets bounds the number of readers during a rotation storm.
	maxHopperSockets = 32
)

// inboundPacket is one datagram delivered by a socket reader.
type inboundPacket struct {
	buf  []byte
	pool *[]byte
	addr netip.AddrPort
	sock *net.UDPConn
}

// socketState tracks a socket of the rotation set.
type socketState struct {
	generation uint64
	created    time.Time
}

// hopper owns the socket set used for source port rotation. All fields except
// the channels are guarded by UDPCarrier.mu.
type hopper struct {
	incoming   chan inboundPacket
	done       chan struct{}
	sockets    map[*net.UDPConn]socketState
	current    *net.UDPConn
	generation uint64
	grace      time.Duration
}

func newHopper(first *net.UDPConn) *hopper {
	return &hopper{
		incoming:   make(chan inboundPacket, 128),
		done:       make(chan struct{}),
		sockets:    map[*net.UDPConn]socketState{first: {generation: 1, created: time.Now()}},
		current:    first,
		generation: 1,
		grace:      defaultSocketGrace,
	}
}

// UDPCarrier implements Carrier over UDP sockets. With source port hopping
// enabled it keeps a small set of sockets and rotates the sending one.
type UDPCarrier struct {
	sourcePortHopping bool
	// grace is how long rotated-out sockets stay readable.
	grace time.Duration

	mu       sync.Mutex
	udp      *net.UDPConn
	hopper   *hopper
	prepared *net.UDPConn
	mark     uint32
	bufPool  sync.Pool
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
		if c.grace > 0 {
			h.grace = c.grace
		}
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

// rotateLocked opens a new socket and retires sockets after a grace period.
// b/c.mu must be held. The old sockets stay open for h.grace so late replies
// are not lost (make-before-break).
func (c *UDPCarrier) rotateLocked(h *hopper) (*net.UDPConn, error) {
	sock, err := c.openSocketLocked(h)
	if err != nil {
		return nil, err
	}
	h.current = sock
	return sock, nil
}

// openSocketLocked opens a reader-backed socket and retires expired ones.
func (c *UDPCarrier) openSocketLocked(h *hopper) (*net.UDPConn, error) {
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
	h.generation++
	h.sockets[sock] = socketState{generation: h.generation, created: time.Now()}
	c.startReader(sock, h)

	for old, st := range h.sockets {
		if old == sock || old == c.prepared || old == h.current {
			continue
		}
		if time.Since(st.created) > h.grace {
			old.Close()
			delete(h.sockets, old)
		}
	}
	for len(h.sockets) > maxHopperSockets {
		var oldest *net.UDPConn
		var oldestAt time.Time
		for s, st := range h.sockets {
			if s == sock || s == c.prepared || s == h.current {
				continue
			}
			if oldest == nil || st.created.Before(oldestAt) {
				oldest, oldestAt = s, st.created
			}
		}
		if oldest == nil {
			break
		}
		oldest.Close()
		delete(h.sockets, oldest)
	}
	return sock, nil
}

// Prepare pre-warms the next socket without making it current.
func (c *UDPCarrier) Prepare() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hopper == nil || c.prepared != nil {
		return nil
	}
	sock, err := c.openSocketLocked(c.hopper)
	if err != nil {
		return err
	}
	c.prepared = sock
	return nil
}

// Activate switches to the pre-warmed socket, or rotates synchronously when
// nothing was prepared.
func (c *UDPCarrier) Activate() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hopper == nil {
		return nil
	}
	if c.prepared != nil {
		c.hopper.current = c.prepared
		c.prepared = nil
		return nil
	}
	_, err := c.rotateLocked(c.hopper)
	return err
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
