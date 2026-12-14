package dtl

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	mrand "math/rand"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"dementia/conn"
	"dementia/replay"
)

// ErrPacketTooLarge is returned when the wrapped packet would exceed the
// configured maximum UDP payload. Sending it would cause IP fragmentation.
var ErrPacketTooLarge = errors.New("dtl: wrapped packet exceeds maximum UDP payload")

// BindConfig configures a DementiaBind. Both peers must share the same
// MasterSecret and the same epoch settings.
type BindConfig struct {
	Epoch EpochConfig
	// ProtocolPool selects a built-in disguise set: strict, gaming_media or
	// full_chaos. It is ignored when Disguises is set.
	ProtocolPool string
	// Disguises overrides the protocol pool (tests, custom zoos).
	Disguises []Disguise
	Profile   *TrafficProfile
	// PortHopping replaces the destination port with the epoch port.
	PortHopping bool
	// SourcePortHopping rotates the local UDP source port every epoch.
	SourcePortHopping bool
	// ProbeDefense answers unauthenticated packets with cover-service replies.
	ProbeDefense bool
	// ProbeRate and ProbeBurst bound cover replies per second. Defaults: 10/s, burst 20.
	ProbeRate  float64
	ProbeBurst int
	// DecoyBurst sends this many decoy packets before a WireGuard handshake
	// initiation (at most once per five seconds). Zero disables it.
	DecoyBurst int
	// ChaosTraffic sends background decoys on a lognormal schedule while the
	// tunnel is idle.
	ChaosTraffic bool
	// ChaosMinMS and ChaosMaxMS bound the decoy interval. Defaults: 150, 2400.
	ChaosMinMS int
	ChaosMaxMS int
	// StallTimeoutMS and StallBytes trigger an early port rotation when the
	// peer has gone silent while we keep sending. Defaults: 3000 ms, 8192 B.
	StallTimeoutMS int
	StallBytes     int
	// ByteBudget rotates the port pair after this many bytes on one pair.
	// Zero disables proactive rotation.
	ByteBudget int
	// ByteBudgetMinIntervalMS throttles proactive rotation. Default 50.
	ByteBudgetMinIntervalMS int
	// PaddingFragments are real packet snippets used to fill padding.
	PaddingFragments [][]byte
	// MaxPacketSize caps the outer UDP payload. Zero means MaxUDPPayload.
	MaxPacketSize int
}

// Bind implements conn.Bind: a UDP transport that wraps WireGuard datagrams
// into DTL packets and unwraps them on receive.
type Bind struct {
	engine    *EpochEngine
	cache     *keyCache
	cfg       BindConfig
	disguises []Disguise

	activeDisguise   atomic.Uint32
	lastGoodDisguise atomic.Uint32
	initPending      atomic.Bool

	mu      sync.Mutex
	udp     *net.UDPConn
	hopper  *hopper
	mark    uint32
	bufPool sync.Pool

	seq atomic.Uint64

	probeMu     sync.Mutex
	probeTokens float64
	probeLast   time.Time
	probeSeq    atomic.Uint64

	lastHandshake atomic.Int64
	lastSend      atomic.Int64
	lastPeer      atomic.Pointer[Endpoint]

	recvMark         atomic.Int64
	sentSinceMark    atomic.Uint64
	portOverride     atomic.Uint64
	lastRotate       atomic.Int64
	bytesOnPair      atomic.Uint64
	lastBudgetRotate atomic.Int64
	rotating         atomic.Bool

	chaosMu   sync.Mutex
	chaosDone chan struct{}
	chaosWG   sync.WaitGroup

	replayMu sync.Mutex
	replay   map[replayKey]*replay.Filter
}

type replayKey struct {
	addr  netip.AddrPort
	epoch uint64
}

var _ conn.Bind = (*Bind)(nil)

// NewBind creates a DementiaBind. It does not open a socket until Open.
func NewBind(masterSecret []byte, cfg BindConfig) *Bind {
	disguises := cfg.Disguises
	if len(disguises) == 0 {
		disguises = PoolByName(cfg.ProtocolPool)
	}
	if len(disguises) == 0 {
		disguises = PoolByName("strict")
	}
	if cfg.Profile == nil {
		cfg.Profile = DefaultTrafficProfile()
	}
	if cfg.Epoch.ProfileCount == 0 {
		cfg.Epoch.ProfileCount = len(disguises)
	}
	if cfg.MaxPacketSize <= 0 || cfg.MaxPacketSize > MaxUDPPayload {
		cfg.MaxPacketSize = MaxUDPPayload
	}
	if cfg.ProbeRate <= 0 {
		cfg.ProbeRate = 10
	}
	if cfg.ProbeBurst <= 0 {
		cfg.ProbeBurst = 20
	}
	if cfg.ChaosTraffic {
		if cfg.ChaosMinMS <= 0 {
			cfg.ChaosMinMS = 150
		}
		if cfg.ChaosMaxMS < cfg.ChaosMinMS {
			cfg.ChaosMaxMS = 2400
		}
		if cfg.ChaosMaxMS < cfg.ChaosMinMS {
			cfg.ChaosMaxMS = cfg.ChaosMinMS
		}
	}
	if cfg.StallTimeoutMS <= 0 {
		cfg.StallTimeoutMS = 3000
	}
	if cfg.StallBytes <= 0 {
		cfg.StallBytes = 8192
	}
	if cfg.ByteBudgetMinIntervalMS <= 0 {
		cfg.ByteBudgetMinIntervalMS = 50
	}
	if len(cfg.PaddingFragments) == 0 {
		for _, d := range disguises {
			h, err := d.WrapData(rand.Reader, d.HeaderLen(false)+HeaderSize)
			if err == nil {
				cfg.PaddingFragments = append(cfg.PaddingFragments, h)
			}
		}
	}
	engine := NewEpochEngine(masterSecret, cfg.Epoch)
	b := &Bind{
		engine:    engine,
		cache:     newKeyCache(engine),
		cfg:       cfg,
		disguises: disguises,
		replay:    make(map[replayKey]*replay.Filter),
	}
	b.initPending.Store(true)
	b.bufPool.New = func() any {
		buf := make([]byte, 2048)
		return &buf
	}
	return b
}

// Open binds a UDP socket on port (zero picks an ephemeral port).
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil || b.hopper != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	if b.mark != 0 {
		if err := applyMark(udp, b.mark); err != nil {
			udp.Close()
			return nil, 0, err
		}
	}
	if b.cfg.SourcePortHopping {
		h := newHopper(udp, b.cache.currentKeys(time.Now()).EpochID)
		b.hopper = h
		b.startReader(udp, h)
	} else {
		b.udp = udp
	}
	if n := uint32(len(b.disguises)); n > 0 {
		b.activeDisguise.Store(uint32(b.cache.currentKeys(time.Now()).MimicProfileID) % n)
	}
	b.initPending.Store(true)
	b.startBackground()
	actual := udp.LocalAddr().(*net.UDPAddr).Port
	return []conn.ReceiveFunc{b.receive}, uint16(actual), nil
}

// Close closes the UDP socket and stops background goroutines.
func (b *Bind) Close() error {
	b.stopBackground()
	b.mu.Lock()
	defer b.mu.Unlock()
	var err error
	if b.hopper != nil {
		close(b.hopper.done)
		for c := range b.hopper.sockets {
			c.Close()
		}
		b.hopper = nil
	}
	if b.udp != nil {
		err = b.udp.Close()
		b.udp = nil
	}
	return err
}

// SetMark sets SO_MARK on the socket where the platform supports it.
func (b *Bind) SetMark(mark uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mark = mark
	if b.udp != nil {
		return applyMark(b.udp, mark)
	}
	if b.hopper != nil {
		for c := range b.hopper.sockets {
			if err := applyMark(c, mark); err != nil {
				return err
			}
		}
	}
	return nil
}

// BatchSize reports how many datagrams Send may receive at once.
func (b *Bind) BatchSize() int { return 1 }

// ParseEndpoint parses an "ip:port" endpoint.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &Endpoint{AddrPort: ap}, nil
}

// Send wraps every buffer into a DTL packet and writes it to the peer.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	now := time.Now()
	keys := b.cache.currentKeys(now)
	b.maybeRotate(keys)
	b.maybeBudgetRotate(keys)

	udp, err := b.sendSocket(keys.EpochID)
	if err != nil {
		return err
	}
	b.lastPeer.Store(e)
	b.lastSend.Store(now.UnixNano())

	dst := e.AddrPort
	if b.cfg.PortHopping {
		port := keys.ActivePort
		if ov, ok := b.currentPortOverride(keys.EpochID); ok {
			port = ov
		}
		dst = netip.AddrPortFrom(dst.Addr(), port)
	}

	for _, buf := range bufs {
		b.sentSinceMark.Add(uint64(len(buf)))
		if b.cfg.DecoyBurst > 0 && isHandshakeInitiation(buf) && b.claimHandshakeBurst() {
			for i := 0; i < b.cfg.DecoyBurst; i++ {
				decoy, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, false)
				if err != nil {
					return err
				}
				if _, err := udp.WriteToUDPAddrPort(decoy, dst); err != nil {
					return err
				}
			}
		}
		if b.initPending.Swap(false) {
			initPkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, true)
			if err != nil {
				return err
			}
			if _, err := udp.WriteToUDPAddrPort(initPkt, dst); err != nil {
				return err
			}
		}
		seq := b.seq.Add(1) - 1
		pkt, err := b.seal(keys, seq, FlagData, buf, false)
		if err != nil {
			return err
		}
		if _, err := udp.WriteToUDPAddrPort(pkt, dst); err != nil {
			return err
		}
		b.bytesOnPair.Add(uint64(len(buf)))
	}
	return nil
}

// receive reads one datagram, unwraps it and hands the WireGuard payload to
// the device. Invalid packets are consumed with a zero size instead of
// surfacing an error, so the receive loop keeps running.
func (b *Bind) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	b.mu.Lock()
	udp := b.udp
	hopper := b.hopper
	b.mu.Unlock()
	if hopper != nil {
		return b.receiveHopped(hopper, bufs, sizes, eps)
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
	sizes[0] = 0
	eps[0] = &Endpoint{AddrPort: addr}

	inner, _, ok := b.openPacket(bufs[0][:n], addr)
	if !ok {
		b.maybeProbeReply(udp, addr, bufs[0][:n])
		return 1, nil
	}
	copy(bufs[0], inner)
	sizes[0] = len(inner)
	b.markReceived()
	return 1, nil
}

// sendSocket returns the UDP socket that should carry traffic of the given
// epoch, honoring source port hopping.
func (b *Bind) sendSocket(epoch uint64) (*net.UDPConn, error) {
	if b.cfg.SourcePortHopping {
		return b.socketForEpoch(epoch)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp == nil {
		return nil, net.ErrClosed
	}
	return b.udp, nil
}

// markReceived records an authenticated inbound packet and clears the stall
// counters. The port override stays in place until the epoch changes so that
// the flow that just recovered is not abandoned immediately.
func (b *Bind) markReceived() {
	b.recvMark.Store(time.Now().UnixNano())
	b.sentSinceMark.Store(0)
}

// markPairRotated prepares the next send for a fresh 5-tuple: a session init
// packet will precede the data and the byte budget starts over.
func (b *Bind) markPairRotated() {
	b.initPending.Store(true)
	b.bytesOnPair.Store(0)
}

// setPortOverride remembers an emergency destination port for one epoch.
func (b *Bind) setPortOverride(epoch uint64, port uint16) {
	b.portOverride.Store(epoch<<32 | uint64(port) + 1)
}

// currentPortOverride returns the emergency port if it belongs to epoch.
func (b *Bind) currentPortOverride(epoch uint64) (uint16, bool) {
	v := b.portOverride.Load()
	if v>>32 != epoch || v&0xffffffff == 0 {
		return 0, false
	}
	return uint16(v&0xffffffff - 1), true
}

// randomPort picks a destination port from the configured pool.
func (b *Bind) randomPort() uint16 {
	var rnd [2]byte
	_, _ = rand.Read(rnd[:])
	port := b.cfg.Epoch.BasePort
	if b.cfg.Epoch.PortSpan > 0 {
		port += binary.BigEndian.Uint16(rnd[:]) % b.cfg.Epoch.PortSpan
	}
	return port
}

// maybeRotate detects a silent peer while we keep sending and forces a fresh
// source/destination port pair. It keeps rotating at the stall timeout rate
// until an authenticated packet arrives again, so TCP always finds a working
// path when it retransmits. Every stall rotation also switches the mimic
// personality.
func (b *Bind) maybeRotate(keys EpochKeys) {
	last := b.recvMark.Load()
	if last == 0 {
		// No authenticated packet has ever arrived; nothing to compare to.
		return
	}
	timeout := time.Duration(b.cfg.StallTimeoutMS) * time.Millisecond
	if time.Since(time.Unix(0, last)) < timeout {
		return
	}
	if b.sentSinceMark.Load() < uint64(b.cfg.StallBytes) {
		return
	}
	now := time.Now().UnixNano()
	if now-b.lastRotate.Load() < int64(timeout) {
		return
	}
	if !b.rotating.CompareAndSwap(false, true) {
		return
	}
	defer b.rotating.Store(false)
	b.lastRotate.Store(now)

	if b.cfg.PortHopping {
		b.setPortOverride(keys.EpochID, b.randomPort())
	}
	if b.cfg.SourcePortHopping {
		b.rotateSourcePort()
	}
	b.markPairRotated()
	b.switchPersonality()
}

// maybeBudgetRotate rotates the port pair before a per-flow quota is hit.
func (b *Bind) maybeBudgetRotate(keys EpochKeys) {
	if b.cfg.ByteBudget <= 0 || b.bytesOnPair.Load() < uint64(b.cfg.ByteBudget) {
		return
	}
	now := time.Now().UnixNano()
	if now-b.lastBudgetRotate.Load() < int64(time.Duration(b.cfg.ByteBudgetMinIntervalMS)*time.Millisecond) {
		return
	}
	if !b.rotating.CompareAndSwap(false, true) {
		return
	}
	defer b.rotating.Store(false)
	b.lastBudgetRotate.Store(now)

	if b.cfg.PortHopping {
		b.setPortOverride(keys.EpochID, b.randomPort())
	}
	if b.cfg.SourcePortHopping {
		b.rotateSourcePort()
	}
	b.markPairRotated()
}

// switchPersonality moves the sender to the next disguise in the pool.
func (b *Bind) switchPersonality() {
	n := uint32(len(b.disguises))
	if n <= 1 {
		return
	}
	b.activeDisguise.Store((b.activeDisguise.Load() + 1) % n)
}

func (b *Bind) currentDisguise() Disguise {
	return b.disguises[int(b.activeDisguise.Load())%len(b.disguises)]
}

// seal wraps a WireGuard payload into an outer protocol header, an encrypted
// DTL header, the payload itself and confabulation padding.
func (b *Bind) seal(keys EpochKeys, seq uint64, flags uint8, payload []byte, init bool) ([]byte, error) {
	d := b.currentDisguise()
	headerLen := d.HeaderLen(init)
	base := headerLen + HeaderSize + len(payload)
	if base > b.cfg.MaxPacketSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrPacketTooLarge, base, b.cfg.MaxPacketSize)
	}
	target := base
	rng := packetRNG(keys, seq)
	if init {
		if m := d.MinSessionInitSize(); target < m {
			target = m
		}
	}
	if b.cfg.Profile != nil {
		if p := b.cfg.Profile.PaddedSize(rng, base); p > target {
			target = p
		}
	}
	if target > b.cfg.MaxPacketSize {
		target = b.cfg.MaxPacketSize
	}

	var outer []byte
	var err error
	if init {
		outer, err = d.BuildSessionInit(rand.Reader, target)
	} else {
		outer, err = d.WrapData(rand.Reader, target)
	}
	if err != nil {
		return nil, err
	}
	if len(outer) != headerLen {
		return nil, fmt.Errorf("dtl: disguise %s returned header %d, want %d", d.Name(), len(outer), headerLen)
	}
	hdr := SealHeader(&keys.HeaderKey, outer, HeaderFields{
		EpochOffset:    0,
		Flags:          flags,
		RealPayloadLen: uint16(len(payload)),
		NonceSeq:       seq,
	})

	pkt := make([]byte, target)
	copy(pkt, outer)
	copy(pkt[len(outer):], hdr[:])
	copy(pkt[len(outer)+HeaderSize:], payload)
	FillPadding(pkt[base:], b.cfg.PaddingFragments, rng)
	return pkt, nil
}

// openPacket tries the three epochs of the receive window and, for each, all
// disguises in the pool. It returns the first packet whose AuthTag validates.
func (b *Bind) openPacket(pkt []byte, addr netip.AddrPort) (inner []byte, epochID uint64, ok bool) {
	if len(pkt) < HeaderSize+1 {
		return nil, 0, false
	}
	window, keys := b.cache.windowKeys(time.Now())
	var tried [3]uint64
	for i, id := range window {
		duplicate := false
		for j := 0; j < i; j++ {
			if tried[j] == id {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		tried[i] = id

		fields, outerLen, valid := b.tryOpen(&keys[i].HeaderKey, pkt)
		if !valid {
			continue
		}
		start := outerLen + HeaderSize
		end := start + int(fields.RealPayloadLen)
		if end > len(pkt) {
			continue
		}
		if !b.acceptReplay(addr, id, fields.NonceSeq) {
			return nil, 0, false
		}
		return pkt[start:end], id, true
	}
	return nil, 0, false
}

// tryOpen attempts every disguise with one epoch key, starting from the one
// that worked last time.
func (b *Bind) tryOpen(key *[32]byte, pkt []byte) (HeaderFields, int, bool) {
	n := len(b.disguises)
	start := int(b.lastGoodDisguise.Load()) % n
	for j := 0; j < n; j++ {
		idx := (start + j) % n
		outerLen, ok := b.disguises[idx].UnwrapData(pkt)
		if !ok || outerLen < 0 || outerLen+HeaderSize > len(pkt) {
			continue
		}
		fields, ok := OpenHeader(key, pkt[:outerLen], pkt[outerLen:outerLen+HeaderSize])
		if ok {
			b.lastGoodDisguise.Store(uint32(idx))
			return fields, outerLen, true
		}
	}
	return HeaderFields{}, 0, false
}

// acceptReplay applies a 64-bit sliding window per (peer, epoch).
func (b *Bind) acceptReplay(addr netip.AddrPort, epoch, seq uint64) bool {
	b.replayMu.Lock()
	defer b.replayMu.Unlock()
	key := replayKey{addr: addr, epoch: epoch}
	filter := b.replay[key]
	if filter == nil {
		filter = new(replay.Filter)
		b.replay[key] = filter
	}
	if !filter.ValidateCounter(seq, math.MaxUint64) {
		return false
	}
	for k := range b.replay {
		if k.epoch < epoch && epoch-k.epoch > 3 {
			delete(b.replay, k)
		}
	}
	return true
}

func packetRNG(keys EpochKeys, seq uint64) *mrand.Rand {
	seed := binary.BigEndian.Uint64(keys.PadSeed[:8]) ^ seq*0x9e3779b97f4a7c15
	return mrand.New(mrand.NewSource(int64(seed)))
}

// isHandshakeInitiation reports whether pkt is a WireGuard handshake
// initiation (message type 1, little-endian).
func isHandshakeInitiation(pkt []byte) bool {
	return len(pkt) >= 4 && binary.LittleEndian.Uint32(pkt[:4]) == 1
}

// claimHandshakeBurst rate-limits decoy bursts to one per five seconds.
func (b *Bind) claimHandshakeBurst() bool {
	now := time.Now().UnixNano()
	for {
		last := b.lastHandshake.Load()
		if now-last < int64(5*time.Second) {
			return false
		}
		if b.lastHandshake.CompareAndSwap(last, now) {
			return true
		}
	}
}

// maybeProbeReply answers an unauthenticated packet with a cover-service
// reply, as a real QUIC/STUN/DNS server would. Replies are rate limited to
// avoid becoming a reflector.
func (b *Bind) maybeProbeReply(udp *net.UDPConn, addr netip.AddrPort, pkt []byte) {
	if !b.cfg.ProbeDefense || len(pkt) < 4 {
		return
	}
	if !b.allowProbe() {
		return
	}
	n := len(b.disguises)
	start := int(b.probeSeq.Add(1))
	for j := 0; j < n; j++ {
		reply := b.disguises[(start+j)%n].BuildProbeReply(pkt)
		if len(reply) > 0 {
			_, _ = udp.WriteToUDPAddrPort(reply, addr)
			return
		}
	}
}

// allowProbe implements a token bucket for cover replies.
func (b *Bind) allowProbe() bool {
	now := time.Now()
	b.probeMu.Lock()
	defer b.probeMu.Unlock()
	if b.probeLast.IsZero() {
		b.probeTokens = float64(b.cfg.ProbeBurst)
	} else {
		elapsed := now.Sub(b.probeLast).Seconds()
		b.probeTokens += elapsed * b.cfg.ProbeRate
		if limit := float64(b.cfg.ProbeBurst); b.probeTokens > limit {
			b.probeTokens = limit
		}
	}
	b.probeLast = now
	if b.probeTokens < 1 {
		return false
	}
	b.probeTokens--
	return true
}

// Endpoint is a UDP endpoint with the source cache required by conn.Endpoint.
type Endpoint struct {
	netip.AddrPort
}

var _ conn.Endpoint = (*Endpoint)(nil)

func (e *Endpoint) ClearSrc()           {}
func (e *Endpoint) SrcToString() string { return "" }
func (e *Endpoint) DstToString() string { return e.AddrPort.String() }
func (e *Endpoint) DstToBytes() []byte {
	b, _ := e.AddrPort.MarshalBinary()
	return b
}
func (e *Endpoint) DstIP() netip.Addr { return e.AddrPort.Addr() }
func (e *Endpoint) SrcIP() netip.Addr { return netip.Addr{} }
