package dtl

import (
	"errors"
	"net"
	"net/netip"
	"runtime"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"dementia/conn"
)

// batchPacketConn is implemented by *ipv4.PacketConn and *ipv6.PacketConn
// (both ReadBatch/WriteBatch use the same socket.Message alias).
type batchPacketConn interface {
	ReadBatch([]ipv6.Message, int) (int, error)
	WriteBatch([]ipv6.Message, int) (int, error)
}

type batchMsgSet struct {
	msgs []ipv6.Message
	ua   net.UDPAddr
	ip   [16]byte
}

func newBatchMsgSet() *batchMsgSet {
	set := &batchMsgSet{msgs: make([]ipv6.Message, conn.IdealBatchSize)}
	for i := range set.msgs {
		set.msgs[i].Buffers = make([][]byte, 1)
	}
	return set
}

func (c *UDPCarrier) getBatchMsgs() *batchMsgSet {
	return c.msgsPool.Get().(*batchMsgSet)
}

func (c *UDPCarrier) putBatchMsgs(set *batchMsgSet) {
	for i := range set.msgs {
		set.msgs[i].Buffers[0] = nil
		set.msgs[i].Addr = nil
		set.msgs[i].OOB = nil
		set.msgs[i].N = 0
		set.msgs[i].NN = 0
		set.msgs[i].Flags = 0
	}
	c.msgsPool.Put(set)
}

func (c *UDPCarrier) batchPC(sock *net.UDPConn) batchPacketConn {
	if v, ok := c.batchConns.Load(sock); ok {
		return v.(batchPacketConn)
	}
	var pc batchPacketConn
	if la, ok := sock.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && la.IP.To4() != nil {
		pc = ipv4.NewPacketConn(sock)
	} else {
		pc = ipv6.NewPacketConn(sock)
	}
	c.batchConns.Store(sock, pc)
	return pc
}

// batchEnabled is Linux-only; other platforms fall back to single send/recv.
func batchEnabled() bool {
	return runtime.GOOS == "linux"
}

// SendBatch writes up to IdealBatchSize datagrams to one peer with sendmmsg.
// On non-Linux it degrades to a loop of SendTo.
func (c *UDPCarrier) SendBatch(pkts [][]byte, addr netip.AddrPort) error {
	if len(pkts) == 0 {
		return nil
	}
	if !batchEnabled() || len(pkts) == 1 {
		for _, pkt := range pkts {
			if err := c.SendTo(pkt, addr); err != nil {
				return err
			}
		}
		return nil
	}
	c.mu.Lock()
	if c.multi != nil {
		m := c.multi
		c.mu.Unlock()
		src := c.multiSourceFor(addr)
		c.mu.Lock()
		sock := m.socks[src]
		if sock == nil && len(m.order) > 0 {
			sock = m.socks[m.order[0]]
		}
		c.mu.Unlock()
		if sock == nil {
			return net.ErrClosed
		}
		return c.writeBatch(sock, addr, pkts)
	}
	sock := c.udp
	if c.hopper != nil {
		sock = c.hopper.current
	}
	c.mu.Unlock()
	if sock == nil {
		return net.ErrClosed
	}
	return c.writeBatch(sock, addr, pkts)
}

func (c *UDPCarrier) writeBatch(sock *net.UDPConn, addr netip.AddrPort, pkts [][]byte) error {
	if !batchEnabled() {
		for _, pkt := range pkts {
			if _, err := sock.WriteToUDPAddrPort(pkt, addr); err != nil {
				return err
			}
		}
		return nil
	}
	pc := c.batchPC(sock)
	set := c.getBatchMsgs()
	defer c.putBatchMsgs(set)
	set.ua.Port = int(addr.Port())
	set.ua.Zone = ""
	if addr.Addr().Is4() {
		a4 := addr.Addr().As4()
		copy(set.ip[:4], a4[:])
		set.ua.IP = set.ip[:4]
	} else {
		a16 := addr.Addr().As16()
		copy(set.ip[:], a16[:])
		set.ua.IP = set.ip[:]
	}
	for start := 0; start < len(pkts); {
		chunk := pkts[start:]
		if len(chunk) > len(set.msgs) {
			chunk = chunk[:len(set.msgs)]
		}
		for i := range chunk {
			set.msgs[i].Buffers[0] = chunk[i]
			set.msgs[i].Addr = &set.ua
			set.msgs[i].OOB = nil
			set.msgs[i].N = 0
			set.msgs[i].NN = 0
			set.msgs[i].Flags = 0
		}
		sent, err := pc.WriteBatch(set.msgs[:len(chunk)], 0)
		if err != nil {
			return err
		}
		if sent <= 0 {
			return errors.New("dtl: sendmmsg wrote 0 datagrams")
		}
		start += sent
	}
	return nil
}

// receiveSingle batches ReadBatch on a plain UDPConn. On non-Linux it reads
// one datagram with ReadFromUDPAddrPort.
func (c *UDPCarrier) receiveSingle(udp *net.UDPConn, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	if !batchEnabled() || len(bufs) == 1 {
		n, addr, err := udp.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &Endpoint{AddrPort: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
		return 1, nil
	}
	pc := c.batchPC(udp)
	set := c.getBatchMsgs()
	defer c.putBatchMsgs(set)
	n := len(bufs)
	if n > len(set.msgs) {
		n = len(set.msgs)
	}
	for i := 0; i < n; i++ {
		set.msgs[i].Buffers[0] = bufs[i]
		set.msgs[i].Addr = nil
		set.msgs[i].OOB = nil
		set.msgs[i].N = 0
		set.msgs[i].NN = 0
		set.msgs[i].Flags = 0
	}
	got, err := pc.ReadBatch(set.msgs[:n], 0)
	if err != nil {
		return 0, err
	}
	for i := 0; i < got; i++ {
		sizes[i] = set.msgs[i].N
		if ua, ok := set.msgs[i].Addr.(*net.UDPAddr); ok && ua != nil {
			ap := ua.AddrPort()
			eps[i] = &Endpoint{AddrPort: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		} else {
			sizes[i] = 0
			eps[i] = nil
		}
	}
	return got, nil
}

// readSocketLoop owns one socket reader. Linux uses recvmmsg batches of up to
// IdealBatchSize; other platforms read one datagram at a time.
func (c *UDPCarrier) readSocketLoop(sock *net.UDPConn, local netip.Addr, deliver func(inboundPacket) bool) {
	if !batchEnabled() {
		c.readSingleLoop(sock, local, deliver)
		return
	}
	set := newBatchMsgSet()
	pools := make([]*[]byte, len(set.msgs))
	pc := c.batchPC(sock)
	for {
		for i := range set.msgs {
			bufp := c.bufPool.Get().(*[]byte)
			pools[i] = bufp
			set.msgs[i].Buffers[0] = (*bufp)[:cap(*bufp)]
			set.msgs[i].Addr = nil
			set.msgs[i].OOB = nil
			set.msgs[i].N = 0
			set.msgs[i].NN = 0
			set.msgs[i].Flags = 0
		}
		n, err := pc.ReadBatch(set.msgs, 0)
		if err != nil {
			for _, p := range pools {
				c.bufPool.Put(p)
			}
			return
		}
		for i := 0; i < n; i++ {
			msg := &set.msgs[i]
			ua, ok := msg.Addr.(*net.UDPAddr)
			if !ok || ua == nil || msg.N <= 0 {
				c.bufPool.Put(pools[i])
				continue
			}
			ap := ua.AddrPort()
			pkt := inboundPacket{
				buf:   msg.Buffers[0][:msg.N],
				pool:  pools[i],
				addr:  netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()),
				sock:  sock,
				local: local,
			}
			if !deliver(pkt) {
				c.bufPool.Put(pools[i])
			}
		}
		for i := n; i < len(pools); i++ {
			c.bufPool.Put(pools[i])
		}
	}
}

func (c *UDPCarrier) readSingleLoop(sock *net.UDPConn, local netip.Addr, deliver func(inboundPacket) bool) {
	for {
		bufp := c.bufPool.Get().(*[]byte)
		buf := *bufp
		n, addr, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			c.bufPool.Put(bufp)
			return
		}
		pkt := inboundPacket{
			buf:   buf[:n],
			pool:  bufp,
			addr:  netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()),
			sock:  sock,
			local: local,
		}
		if !deliver(pkt) {
			c.bufPool.Put(bufp)
		}
	}
}
