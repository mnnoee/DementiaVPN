package dtl

import (
	"net"
	"net/netip"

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
// the channels are guarded by Bind.mu.
type hopper struct {
	incoming chan inboundPacket
	done     chan struct{}
	sockets  map[*net.UDPConn]uint64 // socket -> epoch it was opened for
	current  *net.UDPConn
	epoch    uint64
}

func newHopper(first *net.UDPConn, epoch uint64) *hopper {
	return &hopper{
		incoming: make(chan inboundPacket, 128),
		done:     make(chan struct{}),
		sockets:  map[*net.UDPConn]uint64{first: epoch},
		current:  first,
		epoch:    epoch,
	}
}

// startReader pumps datagrams from one socket into the hopper channel. The
// channel is bounded: if the device does not keep up, packets are dropped
// rather than blocking the reader.
func (b *Bind) startReader(c *net.UDPConn, h *hopper) {
	go func() {
		for {
			bufp := b.bufPool.Get().(*[]byte)
			buf := *bufp
			n, addr, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				b.bufPool.Put(bufp)
				return
			}
			select {
			case h.incoming <- inboundPacket{buf: buf[:n], pool: bufp, addr: addr, sock: c}:
			case <-h.done:
				b.bufPool.Put(bufp)
				return
			default:
				b.bufPool.Put(bufp)
			}
		}
	}()
}

// socketForEpoch returns the sending socket for epoch, opening a fresh socket
// (and thus a fresh source port) when the epoch changes. Sockets older than
// one epoch are retired.
func (b *Bind) socketForEpoch(epoch uint64) (*net.UDPConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := b.hopper
	if h == nil {
		return nil, net.ErrClosed
	}
	if h.current != nil && h.epoch == epoch {
		return h.current, nil
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, err
	}
	if b.mark != 0 {
		if err := applyMark(c, b.mark); err != nil {
			c.Close()
			return nil, err
		}
	}
	h.sockets[c] = epoch
	h.current = c
	h.epoch = epoch
	b.startReader(c, h)
	for old, oldEpoch := range h.sockets {
		if old != c && oldEpoch+1 < epoch {
			old.Close()
			delete(h.sockets, old)
		}
	}
	return c, nil
}

// receiveHopped delivers the next authenticated datagram from any socket in
// the hopper set.
func (b *Bind) receiveHopped(h *hopper, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	select {
	case pkt := <-h.incoming:
		defer b.bufPool.Put(pkt.pool)
		sizes[0] = 0
		eps[0] = &Endpoint{AddrPort: pkt.addr}
		inner, _, ok := b.openPacket(pkt.buf, pkt.addr)
		if !ok {
			b.maybeProbeReply(pkt.sock, pkt.addr, pkt.buf)
			return 1, nil
		}
		copy(bufs[0], inner)
		sizes[0] = len(inner)
		return 1, nil
	case <-h.done:
		return 0, net.ErrClosed
	}
}
