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
	buf   []byte
	pool  *[]byte
	addr  netip.AddrPort
	sock  *net.UDPConn
	local netip.Addr // destination IP on a multi-bind server
}

// multiBind is the server-side set of UDP sockets, one bound to each local
// server IP. It lets the daemon receive on every pool address and emit
// replies from a selected source IP.
type multiBind struct {
	incoming chan inboundPacket
	done     chan struct{}
	socks    map[netip.Addr]*net.UDPConn
	order    []netip.Addr
}

type lastLocalEntry struct {
	ip netip.Addr
	at time.Time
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
		incoming:   make(chan inboundPacket, 2048),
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

	mu         sync.Mutex
	udp        *net.UDPConn
	hopper     *hopper
	prepared   *net.UDPConn
	multi      *multiBind
	mark       uint32
	bufPool    sync.Pool
	msgsPool   sync.Pool
	batchConns sync.Map // *net.UDPConn -> batchPacketConn

	// Multi-IP server configuration. bindAddrs is the union of ingress and
	// egress addresses; replyMap maps an ingress local IP to the source IP
	// replies should use (identity when no asymmetric mapping is configured).
	bindAddrs []netip.Addr
	replyMap  map[netip.Addr]netip.Addr

	lastLocalMu sync.Mutex
	lastLocal   map[netip.AddrPort]lastLocalEntry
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
	c.msgsPool.New = func() any {
		return newBatchMsgSet()
	}
	return c
}

// SetMultiBind configures the carrier as a multi-IP server: it binds one UDP
// socket to every address in ingress (plus any distinct egress addresses), and
// maps replies for a flow received on ingress[i] to source address egress[i].
// If egress is empty or shorter than ingress, an identity mapping is used.
func (c *UDPCarrier) SetMultiBind(ingress, egress []netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bindAddrs = nil
	c.replyMap = make(map[netip.Addr]netip.Addr)
	seen := make(map[netip.Addr]bool)
	add := func(ip netip.Addr) {
		ip = ip.Unmap()
		if !ip.IsValid() || seen[ip] {
			return
		}
		seen[ip] = true
		c.bindAddrs = append(c.bindAddrs, ip)
	}
	for i, ip := range ingress {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		add(ip)
		out := ip
		if i < len(egress) && egress[i].IsValid() {
			out = egress[i].Unmap()
		}
		c.replyMap[ip] = out
		add(out)
	}
}

func (c *UDPCarrier) Open(port uint16) (uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.udp != nil || c.hopper != nil || c.multi != nil {
		return 0, conn.ErrBindAlreadyOpen
	}
	if len(c.bindAddrs) > 0 {
		return c.openMultiLocked(port)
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

func (c *UDPCarrier) openMultiLocked(port uint16) (uint16, error) {
	m := &multiBind{
		incoming: make(chan inboundPacket, 2048),
		done:     make(chan struct{}),
		socks:    make(map[netip.Addr]*net.UDPConn),
	}
	actual := port
	closeAll := func() {
		for _, sock := range m.socks {
			sock.Close()
		}
		close(m.done)
	}
	for _, ip := range c.bindAddrs {
		sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(actual)})
		if err != nil {
			closeAll()
			return 0, err
		}
		if actual == 0 {
			actual = uint16(sock.LocalAddr().(*net.UDPAddr).Port)
		}
		if c.mark != 0 {
			if err := applyMark(sock, c.mark); err != nil {
				sock.Close()
				closeAll()
				return 0, err
			}
		}
		m.socks[ip] = sock
		m.order = append(m.order, ip)
	}
	c.multi = m
	c.lastLocal = make(map[netip.AddrPort]lastLocalEntry)
	for ip, sock := range m.socks {
		c.startMultiReader(m, sock, ip)
	}
	return actual, nil
}

func (c *UDPCarrier) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.multi != nil {
		close(c.multi.done)
		for _, sock := range c.multi.socks {
			sock.Close()
		}
		c.multi = nil
	}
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
	if c.multi != nil {
		for _, sock := range c.multi.socks {
			if err := applyMark(sock, mark); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *UDPCarrier) BatchSize() int {
	if batchEnabled() {
		return conn.IdealBatchSize
	}
	return 1
}

func (c *UDPCarrier) SendTo(pkt []byte, addr netip.AddrPort) error {
	c.mu.Lock()
	if c.multi != nil {
		m := c.multi
		c.mu.Unlock()
		return c.sendMulti(m, pkt, addr)
	}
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

func (c *UDPCarrier) sendMulti(m *multiBind, pkt []byte, addr netip.AddrPort) error {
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
	_, err := sock.WriteToUDPAddrPort(pkt, addr)
	return err
}

func (c *UDPCarrier) multiSourceFor(addr netip.AddrPort) netip.Addr {
	c.lastLocalMu.Lock()
	ent, ok := c.lastLocal[addr]
	c.lastLocalMu.Unlock()
	if ok {
		c.mu.Lock()
		out, mapped := c.replyMap[ent.ip]
		c.mu.Unlock()
		if mapped {
			return out
		}
		return ent.ip
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.bindAddrs) > 0 {
		return c.bindAddrs[0]
	}
	return netip.Addr{}
}

func (c *UDPCarrier) recordLocal(remote netip.AddrPort, local netip.Addr) {
	if !local.IsValid() {
		return
	}
	now := time.Now()
	c.lastLocalMu.Lock()
	defer c.lastLocalMu.Unlock()
	if c.lastLocal == nil {
		c.lastLocal = make(map[netip.AddrPort]lastLocalEntry)
	}
	c.lastLocal[remote] = lastLocalEntry{ip: local, at: now}
	if len(c.lastLocal) > 4096 {
		for k, v := range c.lastLocal {
			if now.Sub(v.at) > 10*time.Minute {
				delete(c.lastLocal, k)
			}
		}
		for k := range c.lastLocal {
			if len(c.lastLocal) <= 2048 {
				break
			}
			delete(c.lastLocal, k)
		}
	}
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
	m := c.multi
	c.mu.Unlock()
	if m != nil {
		return c.receiveMulti(m, bufs, sizes, eps)
	}
	if h != nil {
		return c.receiveHopped(h, bufs, sizes, eps)
	}
	if udp == nil {
		return 0, net.ErrClosed
	}
	return c.receiveSingle(udp, bufs, sizes, eps)
}

func (c *UDPCarrier) receiveMulti(m *multiBind, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	count := 0
	for count < len(bufs) {
		var pkt inboundPacket
		if count == 0 {
			select {
			case pkt = <-m.incoming:
			case <-m.done:
				return 0, net.ErrClosed
			}
		} else {
			select {
			case pkt = <-m.incoming:
			default:
				return count, nil
			}
		}
		n := copy(bufs[count], pkt.buf)
		sizes[count] = n
		eps[count] = &Endpoint{AddrPort: pkt.addr, local: pkt.local}
		c.recordLocal(pkt.addr, pkt.local)
		c.bufPool.Put(pkt.pool)
		count++
	}
	return count, nil
}

// startMultiReader pumps datagrams from one per-IP socket into the multi-bind
// queue, remembering which local server IP received each packet.
func (c *UDPCarrier) startMultiReader(m *multiBind, sock *net.UDPConn, local netip.Addr) {
	go c.readSocketLoop(sock, local, func(pkt inboundPacket) bool {
		select {
		case m.incoming <- pkt:
			return true
		case <-m.done:
			return false
		default:
			return false
		}
	})
}

func (c *UDPCarrier) receiveHopped(h *hopper, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	count := 0
	for count < len(bufs) {
		var pkt inboundPacket
		if count == 0 {
			select {
			case pkt = <-h.incoming:
			case <-h.done:
				return 0, net.ErrClosed
			}
		} else {
			select {
			case pkt = <-h.incoming:
			default:
				return count, nil
			}
		}
		n := copy(bufs[count], pkt.buf)
		sizes[count] = n
		eps[count] = &Endpoint{AddrPort: pkt.addr}
		c.bufPool.Put(pkt.pool)
		count++
	}
	return count, nil
}

// startReader pumps datagrams from one socket into the hopper channel. The
// channel is bounded: if the device does not keep up, packets are dropped
// rather than blocking the reader.
func (c *UDPCarrier) startReader(sock *net.UDPConn, h *hopper) {
	go c.readSocketLoop(sock, netip.Addr{}, func(pkt inboundPacket) bool {
		select {
		case h.incoming <- pkt:
			return true
		case <-h.done:
			return false
		default:
			return false
		}
	})
}
