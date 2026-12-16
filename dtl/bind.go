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
	// LogLevel is "none", "error", "info", "debug" or "all_debug". Empty
	// keeps the daemon's environment/default setting.
	LogLevel string
	Epoch    EpochConfig
	// ProtocolPool selects a built-in disguise set: strict, gaming_media or
	// full_chaos. It is ignored when Disguises is set.
	ProtocolPool string
	// Disguises overrides the protocol pool (tests, custom zoos).
	Disguises []Disguise
	// Carrier overrides the transport. Default: UDPCarrier.
	Carrier Carrier
	Profile *TrafficProfile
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
	// MaxRotationsPerEpoch bounds emergency rotations per epoch so one-way
	// flows do not degenerate into 2-packet flows. Default 8.
	MaxRotationsPerEpoch int
	// VRTC configures in-band virtual clock synchronization.
	VRTC VRTCConfig
	// TCPFallback configures the TLS 1.3 fallback carrier.
	TCPFallback TCPFallbackConfig
	// Ephemeral configures temporary in-RAM WireGuard sessions.
	Ephemeral EphemeralSettings
	// Ports is the destination port set used by hopping. When nil it is
	// derived from Epoch.BasePort/PortSpan.
	Ports *PortSpec
	// Hopping controls when and how the port pair rotates.
	Hopping HoppingSchedule
	// ByteBudget rotates the port pair after this many bytes on one pair.
	// Zero disables proactive rotation.
	ByteBudget int
	// PrewarmRatio opens the next socket at this fraction of the budget.
	// Default 0.5.
	PrewarmRatio float64
	// ByteBudgetMinIntervalMS throttles proactive rotation. Default 50.
	ByteBudgetMinIntervalMS int
	// GracePeriod keeps rotated-out sockets readable for late replies.
	GracePeriod time.Duration
	// PaddingFragments are real packet snippets used to fill padding.
	PaddingFragments [][]byte
	// VolumeProfile selects whether the padding profile follows volume.
	VolumeProfile VolumeProfileConfig
	// Paranoid enables the constant-profile ("Tamaraw-like") UDP shaper:
	// one fixed-size packet per fixed interval, decoys when idle and
	// authenticated fragments for real payloads. It trades throughput and
	// latency for a flat observable envelope.
	Paranoid ParanoidConfig
	// VolumeProfiles are the selectable profiles, ordered by median size.
	// Filled from the profile database in stealth mode.
	VolumeProfiles []*TrafficProfile
	// MaxPacketSize caps the outer UDP payload. Zero means MaxUDPPayload.
	MaxPacketSize int
	// FragmentMaxPacketSize caps every non-init UDP DTL datagram. Larger
	// WireGuard payloads are split into authenticated FlagFragment packets
	// and reassembled on the peer, keeping outer packets at QUIC-like size.
	// Zero selects DefaultFragmentPacketSize (1242); a negative value
	// disables fragmentation.
	FragmentMaxPacketSize int
	// FlowLanes, when > 1, opens separate outer HTTP carrier sessions per
	// canonical inner IP 5-tuple lane (de-multiplexing mode). Zero/one keeps
	// the legacy single mutliplexed outer session.
	FlowLanes int
	// MultiIP enables IP-hopping across a pool of server addresses and
	// optional asymmetric ingress/egress mapping on the server.
	MultiIP MultiIPConfig
	// ReverseCoverDelay, on a server, schedules one authenticated decoy
	// reply in a new 5-tuple if WireGuard produced no response within this
	// delay. Zero uses the 5 ms server default; a negative value disables it.
	ReverseCoverDelay time.Duration
}

// Bind implements conn.Bind: it wraps WireGuard datagrams into DTL packets and
// unwraps them on receive. Socket handling is delegated to a Carrier.
type Bind struct {
	engine      *EpochEngine
	cache       *keyCache
	clock       *VirtualClock
	syncCtl     *SyncController
	nextSyncAt  atomic.Int64
	syncSamples atomic.Int32
	cfg         BindConfig
	disguises   []Disguise
	carrier     Carrier
	carrierMu   sync.RWMutex
	ports       *PortSpec
	planner     *rotationPlanner
	// volumeProfiles enables volume-aware padding; empty in unlimited mode.
	volumeProfiles []*TrafficProfile
	rate           rateMeter
	shaper         *volumeShaper

	portCounter atomic.Uint64
	// slotCounter advances on every 5-tuple/slot rotation and selects the
	// next Multi-IP address (by epoch/budget rotation).
	slotCounter atomic.Uint64

	activeDisguise   atomic.Uint32
	slotDisguise     atomic.Uint32
	lastGoodDisguise atomic.Uint32
	initPending      atomic.Bool

	lastEpoch atomic.Uint64
	hasEpoch  atomic.Bool

	seq    atomic.Uint64
	fragID atomic.Uint64

	fragMu sync.Mutex
	frags  map[fragmentKey]*fragmentGroup

	probeMu     sync.Mutex
	probeTokens float64
	probeLast   time.Time
	probeSeq    atomic.Uint64

	lastHandshake  atomic.Int64
	lastSend       atomic.Int64
	lastPeer       atomic.Pointer[Endpoint]
	lastRxEndpoint atomic.Pointer[Endpoint]
	mark           atomic.Uint32
	// canonicalPort is the endpoint port from configuration. UDP port hopping
	// makes WireGuard roam to the hopped source port; the TCP fallback must
	// dial the configured port instead.
	canonicalPort atomic.Uint32
	// listenPort is the local port the bind was opened on; failback reopens
	// the UDP carrier there.
	listenPort        atomic.Uint32
	failbackBusy      atomic.Bool
	lastFailbackProbe atomic.Int64
	failbackWG        sync.WaitGroup

	recvMark           atomic.Int64
	sentSinceMark      atomic.Uint64
	slotHasReply       atomic.Bool
	slotSawCover       atomic.Bool
	rotationsWithoutRx atomic.Int32
	portOverride       atomic.Uint64
	lastRotate         atomic.Int64
	bytesOnPair        atomic.Uint64
	lastBudgetRotate   atomic.Int64
	rotating           atomic.Bool
	slotMu             sync.Mutex
	budgetRotateDue    atomic.Bool
	epochRotations     atomic.Int32
	rotationEpoch      atomic.Uint64
	metrics            linkMetrics
	adaptive           adaptiveHoppingState

	chaosMu   sync.Mutex
	chaosDone chan struct{}
	chaosWG   sync.WaitGroup

	// Paranoid shaping queue/state (guarded by slotMu).
	paranoidQueue       [][]byte
	paranoidQueuedBytes int
	paranoidPending     *paranoidPending
	paranoidTalking     bool
	paranoidVADInit     bool

	// Reverse cover: on the server, a new authenticated client 5-tuple gets
	// one encrypted FlagDecoy reply if WireGuard sends nothing back quickly.
	coverMu     sync.Mutex
	coverGen    uint64
	coverSeen   map[coverKey]coverEntry
	coverSent   map[coverKey]time.Time
	coverSendMu sync.Mutex

	// sendBatchPool reuses the per-Send batch slice (up to IdealBatchSize).
	sendBatchPool sync.Pool

	// NTS bootstrap state (VirtualClock correction, no system clock change).
	ntsMu     sync.Mutex
	ntsDone   bool
	ntsErr    error
	ntsOffset atomic.Int64
	ntsServer string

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
	if cfg.MaxPacketSize <= 0 || cfg.MaxPacketSize > MaxUDPPayload {
		cfg.MaxPacketSize = MaxUDPPayload
	}
	if cfg.FragmentMaxPacketSize == 0 {
		cfg.FragmentMaxPacketSize = DefaultFragmentPacketSize
	}
	if cfg.FragmentMaxPacketSize > cfg.MaxPacketSize {
		cfg.FragmentMaxPacketSize = cfg.MaxPacketSize
	}
	disguises := cfg.Disguises
	if len(disguises) == 0 {
		disguises = PoolByName(cfg.ProtocolPool)
	}
	if len(disguises) == 0 {
		disguises = PoolByName("strict")
	}
	// Drop disguises that cannot carry packets of the configured size:
	// a 1400-byte DNS query or NTP packet is a DPI red flag.
	disguises = filterDisguisesBySize(disguises, cfg.MaxPacketSize)
	cfg.MultiIP.normalize(streamListenConfigured(cfg.TCPFallback))
	engine := NewEpochEngine(masterSecret, cfg.Epoch)
	newUDP := func() *UDPCarrier {
		udp := NewUDPCarrier(cfg.SourcePortHopping)
		if cfg.GracePeriod > 0 {
			udp.grace = cfg.GracePeriod
		}
		if cfg.MultiIP.isServer() {
			udp.SetMultiBind(cfg.MultiIP.UDPIn, cfg.MultiIP.UDPOut)
		}
		return udp
	}
	carrier := cfg.Carrier
	if carrier == nil {
		switch {
		case cfg.TCPFallback.Enabled && cfg.TCPFallback.Force:
			role := "client"
			if streamListenConfigured(cfg.TCPFallback) {
				role = "server"
			}
			carrier = newStreamCarrier(&cfg, engine, role, nil)
		case cfg.TCPFallback.Enabled && streamListenConfigured(cfg.TCPFallback):
			// Server in dual-listen mode: UDP stays up while the stream
			// listener (standalone TLS or Nginx-first HTTP zoo) is
			// available from the start, so a client can fall back
			// without any action on this side.
			var dual *dualCarrier
			stream := newStreamCarrier(&cfg, engine, "server", func(addr netip.AddrPort) {
				if dual != nil {
					dual.dropRoute(addr)
				}
			})
			dual = newDualCarrier(newUDP(), stream)
			carrier = dual
		default:
			carrier = newUDP()
		}
	}
	if cfg.Profile == nil {
		cfg.Profile = DefaultTrafficProfile()
	}
	if cfg.VolumeProfile.Unlimited() {
		cfg.VolumeProfiles = nil
	}
	cfg.Paranoid.normalize(cfg.MaxPacketSize, cfg.FragmentMaxPacketSize)
	sortProfilesBySize(cfg.VolumeProfiles)
	var shaper *volumeShaper
	if !cfg.VolumeProfile.Unlimited() {
		shaper = newVolumeShaper()
	}
	if cfg.Epoch.ProfileCount == 0 {
		cfg.Epoch.ProfileCount = len(disguises)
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
	if cfg.MaxRotationsPerEpoch <= 0 {
		cfg.MaxRotationsPerEpoch = 8
	}
	if cfg.ByteBudgetMinIntervalMS <= 0 {
		cfg.ByteBudgetMinIntervalMS = 50
	}
	if cfg.PrewarmRatio <= 0 || cfg.PrewarmRatio >= 1 {
		cfg.PrewarmRatio = 0.5
	}
	if cfg.TCPFallback.FailbackInterval <= 0 {
		cfg.TCPFallback.FailbackInterval = 10 * time.Second
	}
	if cfg.TCPFallback.FailbackTimeout <= 0 {
		cfg.TCPFallback.FailbackTimeout = 2 * time.Second
	}
	if cfg.TCPFallback.IdleTimeout <= 0 {
		cfg.TCPFallback.IdleTimeout = defaultTCPIdleTimeout
	}
	if len(cfg.PaddingFragments) == 0 {
		for _, d := range disguises {
			h, err := d.WrapData(rand.Reader, d.HeaderLen(false)+HeaderSize)
			if err == nil {
				cfg.PaddingFragments = append(cfg.PaddingFragments, h)
			}
		}
	}
	if cfg.VRTC.SyncIntervalMin <= 0 {
		cfg.VRTC.SyncIntervalMin = 4 * time.Minute
	}
	if cfg.VRTC.SyncIntervalMax < cfg.VRTC.SyncIntervalMin {
		cfg.VRTC.SyncIntervalMax = 12 * time.Minute
	}
	if cfg.VRTC.RTTWindowSize <= 0 {
		cfg.VRTC.RTTWindowSize = 8
	}
	if cfg.VRTC.MaxSlewStep <= 0 {
		cfg.VRTC.MaxSlewStep = 50 * time.Millisecond
	}
	b := &Bind{
		engine:         engine,
		cache:          newKeyCache(engine),
		clock:          NewVirtualClock(),
		cfg:            cfg,
		disguises:      disguises,
		carrier:        carrier,
		replay:         make(map[replayKey]*replay.Filter),
		frags:          make(map[fragmentKey]*fragmentGroup),
		volumeProfiles: cfg.VolumeProfiles,
		shaper:         shaper,
	}
	if b.isServerRole() && cfg.ReverseCoverDelay == 0 {
		b.cfg.ReverseCoverDelay = 5 * time.Millisecond
	}
	b.sendBatchPool.New = func() any {
		s := make([][]byte, 0, conn.IdealBatchSize)
		return &s
	}
	b.syncCtl = NewSyncController(b.clock, cfg.VRTC.RTTWindowSize, cfg.VRTC.MaxSlewStep)
	b.nextSyncAt.Store(b.clock.Now().Add(time.Second).UnixNano())
	if cfg.Ports == nil {
		lo := cfg.Epoch.BasePort
		hi := lo
		if cfg.Epoch.PortSpan > 0 {
			hi = lo + cfg.Epoch.PortSpan - 1
		}
		if spec, err := ParsePortSpec(fmt.Sprintf("%d-%d", lo, hi)); err == nil {
			b.cfg.Ports = spec
		}
	}
	if b.cfg.Hopping.Mode == "" {
		bytesMin, bytesMax := 256<<10, 2<<20
		intervalMin, intervalMax := 15*time.Second, 60*time.Second
		adaptive := true
		if cfg.ByteBudget > 0 {
			// Backward compatibility with the old byte_budget field: keep
			// the explicit fixed byte budget rather than the adaptive long
			// flow policy.
			bytesMin, bytesMax = cfg.ByteBudget, cfg.ByteBudget
			intervalMin, intervalMax = 5*time.Second, 20*time.Second
			adaptive = false
		}
		b.cfg.Hopping = HoppingSchedule{
			Mode:        HoppingHybrid,
			Selection:   SelectEpochDeterministic,
			IntervalMin: intervalMin,
			IntervalMax: intervalMax,
			BytesMin:    bytesMin,
			BytesMax:    bytesMax,
			Adaptive:    adaptive,
		}
	}
	if b.cfg.Hopping.Adaptive {
		adaptiveHoppingDefaults(&b.cfg.Hopping)
	}
	b.ports = b.cfg.Ports
	b.planner = newRotationPlanner(b.cfg.Hopping)
	b.initPending.Store(true)
	return b
}

// now returns the virtual clock time: monotonic, immune to OS clock jumps.
func (b *Bind) now() time.Time { return b.clock.Now() }

// getCarrier returns the active transport.
func (b *Bind) getCarrier() Carrier {
	b.carrierMu.RLock()
	defer b.carrierMu.RUnlock()
	return b.carrier
}

// setCarrier swaps the transport and closes the old one.
func (b *Bind) setCarrier(c Carrier) {
	b.carrierMu.Lock()
	old := b.carrier
	b.carrier = c
	b.carrierMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

// maybeSwitchToTCP moves the bind to the TLS carrier when UDP looks
// blackholed. wg0 keeps running: only the transport under DTL changes.
func (b *Bind) maybeSwitchToTCP() {
	if !b.cfg.TCPFallback.Enabled {
		return
	}
	if b.carrierHasTCP() {
		return
	}
	role := "client"
	if streamListenConfigured(b.cfg.TCPFallback) {
		role = "server"
	}
	tcp := newStreamCarrier(&b.cfg, b.engine, role, nil)
	if _, err := tcp.Open(0); err != nil {
		_ = tcp.Close()
		return
	}
	b.setCarrier(tcp)
}

// maybeFailbackToUDP softly probes the UDP path while the TCP carrier is
// active and returns to UDP as soon as it answers. The probe is a time-sync
// request on a throwaway socket; it never touches the live TCP session.
func (b *Bind) maybeFailbackToUDP() {
	if !b.cfg.TCPFallback.Enabled || !b.tcpOnly() || b.cfg.TCPFallback.Force {
		return
	}
	if b.cfg.TCPFallback.ListenAddr.IsValid() {
		// Server side: the dual-listen session stays as it is.
		return
	}
	now := time.Now().UnixNano()
	if now-b.lastFailbackProbe.Load() < int64(b.cfg.TCPFallback.FailbackInterval) {
		return
	}
	if !b.failbackBusy.CompareAndSwap(false, true) {
		return
	}
	b.lastFailbackProbe.Store(now)
	b.failbackWG.Add(1)
	go func() {
		defer b.failbackWG.Done()
		defer b.failbackBusy.Store(false)
		if b.probeUDP() {
			b.switchBackToUDP()
		}
	}()
}

// probeUDP sends one authenticated time-sync request and waits for the
// server's response. Any authenticated datagram from the server address is
// enough: the UDP path works.
func (b *Bind) probeUDP() bool {
	ep := b.lastPeer.Load()
	if ep == nil {
		return false
	}
	sock, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return false
	}
	defer sock.Close()
	if mark := b.mark.Load(); mark != 0 {
		if err := applyMark(sock, mark); err != nil {
			return false
		}
	}
	keys := b.cache.currentKeys(b.now())
	dst := b.probeDestination(ep.AddrPort, keys)
	if initPkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, true); err == nil {
		_, _ = sock.WriteToUDPAddrPort(initPkt, dst)
	}
	pkt, err := b.seal(keys, b.seq.Add(1)-1, FlagTimeSyncReq,
		EncodeTimeSync(b.clock.NowUnixNano(), 0, 0), false)
	if err != nil {
		return false
	}
	if _, err := sock.WriteToUDPAddrPort(pkt, dst); err != nil {
		return false
	}
	_ = sock.SetReadDeadline(time.Now().Add(b.cfg.TCPFallback.FailbackTimeout))
	buf := make([]byte, 65535)
	for {
		n, addr, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			return false
		}
		if !b.cfg.MultiIP.Enabled && addr.Addr().Unmap() != dst.Addr().Unmap() {
			continue
		}
		if b.probeResponseValid(buf[:n]) {
			return true
		}
	}
}

// probeResponseValid authenticates a datagram without touching the replay
// window, metrics or the clock: reachability is all the probe needs.
func (b *Bind) probeResponseValid(pkt []byte) bool {
	if len(pkt) < HeaderSize+1 {
		return false
	}
	_, keys := b.cache.windowKeys(b.now())
	for i := range keys {
		for _, d := range b.disguises {
			outerLen, ok := d.UnwrapData(pkt)
			if !ok || outerLen < 0 || outerLen+HeaderSize > len(pkt) {
				continue
			}
			if _, ok := OpenHeader(&keys[i].HeaderKey, pkt[:outerLen], pkt[outerLen:outerLen+HeaderSize]); ok {
				return true
			}
		}
	}
	return false
}

// probeDestination targets the UDP port the normal hopping path would use.
func (b *Bind) probeDestination(addr netip.AddrPort, keys EpochKeys) netip.AddrPort {
	ip := b.multiUDPAddr(addr.Addr())
	if b.cfg.PortHopping {
		return netip.AddrPortFrom(ip, b.destinationPort(keys))
	}
	if p := uint16(b.canonicalPort.Load()); p != 0 {
		return netip.AddrPortFrom(ip, p)
	}
	return netip.AddrPortFrom(ip, addr.Port())
}

// switchBackToUDP reopens the UDP carrier and closes the TCP one. wg0 keeps
// running; only the transport under DTL changes.
func (b *Bind) switchBackToUDP() {
	b.slotMu.Lock()
	defer b.slotMu.Unlock()
	if !b.tcpOnly() {
		return
	}
	udp := b.newUDPCarrier()
	if _, err := udp.Open(uint16(b.listenPort.Load())); err != nil {
		if _, err := udp.Open(0); err != nil {
			return
		}
	}
	b.setCarrier(udp)
	b.rotationsWithoutRx.Store(0)
	b.metrics.reset()
	b.markPairRotated()
}

// newStreamCarrier creates the configured stream fallback carrier (standalone
// TLS or Nginx-first HTTP/HTTPS zoo).
func (b *Bind) newStreamCarrier(role string) Carrier {
	return newStreamCarrier(&b.cfg, b.engine, role, nil)
}

// newUDPCarrier creates a UDP carrier with the bind's grace and multi-bind
// configuration. Used both initially and after TCP failback.
func (b *Bind) newUDPCarrier() *UDPCarrier {
	udp := NewUDPCarrier(b.cfg.SourcePortHopping)
	if b.cfg.GracePeriod > 0 {
		udp.grace = b.cfg.GracePeriod
	}
	if b.cfg.MultiIP.isServer() {
		udp.SetMultiBind(b.cfg.MultiIP.UDPIn, b.cfg.MultiIP.UDPOut)
	}
	return udp
}

// Open binds the carrier on port (zero picks an ephemeral port).
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.cfg.VRTC.Enabled && b.cfg.VRTC.NTSBootstrap {
		_ = b.BootstrapNTS()
	}
	actual, err := b.getCarrier().Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.listenPort.Store(uint32(actual))
	if n := uint32(len(b.disguises)); n > 0 {
		b.activeDisguise.Store(uint32(b.cache.currentKeys(b.now()).MimicProfileID) % n)
		b.beginSlot()
	}
	b.initPending.Store(true)
	b.hasEpoch.Store(false)
	b.nextSyncAt.Store(b.clock.Now().Add(time.Second).UnixNano())
	b.syncSamples.Store(0)
	b.startBackground()
	return []conn.ReceiveFunc{b.receive}, actual, nil
}

// Close closes the carrier and stops background goroutines. The bind may be
// reopened afterwards (e.g. on a UAPI listen_port change), so key material is
// kept until Wipe.
func (b *Bind) Close() error {
	b.stopBackground()
	b.failbackWG.Wait()
	b.coverMu.Lock()
	b.coverGen++
	b.coverMu.Unlock()
	b.resetFragments()
	b.resetParanoid()
	return b.getCarrier().Close()
}

// Wipe zeroes cached epoch keys and releases the off-heap master secret. Call
// it only on final shutdown; the Bind must not be used afterwards.
func (b *Bind) Wipe() {
	if b == nil {
		return
	}
	b.coverMu.Lock()
	b.coverGen++
	b.coverMu.Unlock()
	b.coverSendMu.Lock()
	b.resetFragments()
	b.resetParanoid()
	if b.cache != nil {
		b.cache.wipe()
	}
	if b.engine != nil {
		b.engine.Wipe()
	}
	b.coverSendMu.Unlock()
}

// isServerRole reports whether this bind is a server that can answer clients:
// dual-listen TCP server, explicit multi-IP server, or ephemeral server.
func (b *Bind) isServerRole() bool {
	return streamListenConfigured(b.cfg.TCPFallback) ||
		b.cfg.MultiIP.isServer() ||
		(b.cfg.Ephemeral.Enabled && b.cfg.Ephemeral.Role == "server")
}

// coverKey identifies one server-side outer 5-tuple slice: remote client
// address plus the local server IP that received it.
type coverKey struct {
	addr  netip.AddrPort
	local netip.Addr
}

type coverEntry struct {
	scheduled  time.Time
	lastPacket time.Time
}

const coverSameFlowWindow = 100 * time.Millisecond

// noteCoverSend records a WireGuard-driven outbound packet to addr so the
// reverse-cover timer knows the kernel answered this 5-tuple.
func (b *Bind) noteCoverSend(addr netip.AddrPort, local netip.Addr) {
	if !b.isServerRole() || b.cfg.ReverseCoverDelay < 0 {
		return
	}
	now := time.Now()
	key := coverKey{addr: addr, local: local}
	b.coverMu.Lock()
	if b.coverSent == nil {
		b.coverSent = make(map[coverKey]time.Time)
	}
	b.coverSent[key] = now
	if !local.IsValid() {
		// Older endpoints may not carry the local ingress IP; suppress on
		// any matching peer address as a conservative fallback.
		for k := range b.coverSent {
			if k.addr == addr && k.local.IsValid() {
				b.coverSent[k] = now
			}
		}
	}
	if len(b.coverSent) > 4096 {
		for k, t := range b.coverSent {
			if now.Sub(t) > 10*time.Minute {
				delete(b.coverSent, k)
			}
		}
	}
	b.coverMu.Unlock()
}

// scheduleCoverDecoy arms one encrypted decoy reply for a new authenticated
// client 5-tuple if WireGuard itself sends nothing within the delay.
func (b *Bind) scheduleCoverDecoy(key coverKey) {
	if !b.isServerRole() || b.cfg.ReverseCoverDelay <= 0 || b.cfg.Paranoid.Enabled {
		// Paranoid mode already emits a constant-size decoy every interval;
		// an extra compact reverse-cover packet would break the flat profile.
		return
	}
	now := time.Now()
	b.coverMu.Lock()
	if b.coverSeen == nil {
		b.coverSeen = make(map[coverKey]coverEntry)
	}
	ent, ok := b.coverSeen[key]
	if ok && now.Sub(ent.lastPacket) < coverSameFlowWindow {
		// Still the same active flow; just refresh its activity timestamp.
		ent.lastPacket = now
		b.coverSeen[key] = ent
		b.coverMu.Unlock()
		return
	}
	// First packet of a new flow (different 5-tuple, or a reused client
	// source port after a quiet gap > 100 ms).
	b.coverSeen[key] = coverEntry{scheduled: now, lastPacket: now}
	if len(b.coverSeen) > 4096 {
		for k, e := range b.coverSeen {
			if now.Sub(e.lastPacket) > 10*time.Minute {
				delete(b.coverSeen, k)
			}
		}
	}
	gen := b.coverGen
	b.coverMu.Unlock()

	delay := b.cfg.ReverseCoverDelay
	time.AfterFunc(delay, func() { b.fireCoverDecoy(key, now, gen) })
}

func (b *Bind) fireCoverDecoy(key coverKey, seen time.Time, gen uint64) {
	b.coverMu.Lock()
	if b.coverGen != gen {
		b.coverMu.Unlock()
		return
	}
	if sent, ok := b.coverSent[key]; ok && !sent.Before(seen) {
		b.coverMu.Unlock()
		return
	}
	if key.local.IsValid() {
		if sent, ok := b.coverSent[coverKey{addr: key.addr}]; ok && !sent.Before(seen) {
			b.coverMu.Unlock()
			return
		}
	}
	b.coverMu.Unlock()

	// Serialize with Wipe so the off-heap keys cannot be released mid-seal.
	b.coverSendMu.Lock()
	defer b.coverSendMu.Unlock()
	b.coverMu.Lock()
	if b.coverGen != gen {
		b.coverMu.Unlock()
		return
	}
	b.coverMu.Unlock()
	keys := b.cache.currentKeys(b.now())
	pkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, false)
	if err != nil {
		return
	}
	_ = b.getCarrier().SendTo(pkt, key.addr)
}

// SetMark sets SO_MARK on the carrier sockets where supported.
func (b *Bind) SetMark(mark uint32) error {
	b.mark.Store(mark)
	return b.getCarrier().SetMark(mark)
}

// BatchSize reports how many datagrams Send may receive at once.
func (b *Bind) BatchSize() int { return b.getCarrier().BatchSize() }

// ParseEndpoint parses an "ip:port" endpoint.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	if ap.Port() != 0 {
		b.canonicalPort.Store(uint32(ap.Port()))
	}
	return &Endpoint{AddrPort: ap}, nil
}

// Send wraps every buffer into a DTL packet and writes it to the peer.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	return b.sendLanes(bufs, ep, nil)
}

// SendLanes is Send with an optional per-buffer inner-flow lane hash. Carriers
// that support lanes (Nginx-first HTTPCarrier) route each buffer through the
// outer session selected by its lane; other carriers ignore the hints.
func (b *Bind) SendLanes(bufs [][]byte, ep conn.Endpoint, lanes []uint32) error {
	if lanes != nil && len(lanes) != len(bufs) {
		return fmt.Errorf("dtl: SendLanes got %d lanes for %d buffers", len(lanes), len(bufs))
	}
	return b.sendLanes(bufs, ep, lanes)
}

type laneSender interface {
	SendToLane(pkt []byte, addr netip.AddrPort, lane uint32) error
}

func (b *Bind) sendLanes(bufs [][]byte, ep conn.Endpoint, lanes []uint32) error {
	b.slotMu.Lock()
	defer b.slotMu.Unlock()
	e, ok := ep.(*Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	// On the server, WireGuard's cached peer endpoint may still be the old
	// source port after the client rotated ports and sent an authenticated
	// control packet (e.g. time-sync probe) before any inner TCP ACK. Reply
	// to the latest authenticated client endpoint so downloads do not
	// deadlock while the endpoint roams.
	if b.isServerRole() {
		if rx := b.lastRxEndpoint.Load(); rx != nil && rx.AddrPort.IsValid() {
			e = rx
		}
	}
	now := b.now()
	keys := b.cache.currentKeys(now)

	hadEpoch := b.hasEpoch.Load()
	if b.noteEpoch(keys.EpochID) {
		if b.usingTCP() {
			rotate := b.multiTCPHopping()
			if rc, ok := b.getCarrier().(interface{ RotateOnEpoch() bool }); ok && rc.RotateOnEpoch() && hadEpoch {
				rotate = true
			}
			if rotate {
				if err := b.getCarrier().Activate(); err != nil {
					return err
				}
				b.markPairRotated()
			}
		} else {
			if err := b.getCarrier().Activate(); err != nil {
				return err
			}
			b.markPairRotated()
			b.beginSlot()
		}
	}
	if !b.usingTCP() {
		if b.budgetRotateDue.Swap(false) {
			b.maybeBudgetRotate(keys)
		}
		b.maybeRotate(keys)
		b.maybePrewarm()
		b.maybeBudgetRotate(keys)
	}

	b.lastPeer.Store(e)
	b.lastSend.Store(now.UnixNano())
	b.noteCoverSend(e.AddrPort, e.local)

	if b.cfg.Paranoid.Enabled && !b.routesTCP(e.AddrPort) {
		for _, buf := range bufs {
			b.sentSinceMark.Add(uint64(len(buf)))
			b.paranoidEnqueueLocked(buf)
		}
		return nil
	}

	laneAware := false
	if _, ok := b.getCarrier().(laneSender); ok {
		laneAware = true
	}
	curLane := uint32(0)

	batchPtr := b.sendBatchPool.Get().(*[][]byte)
	batch := (*batchPtr)[:0]
	defer func() {
		for i := range batch {
			batch[i] = nil
		}
		*batchPtr = batch[:0]
		b.sendBatchPool.Put(batchPtr)
	}()
	var dst netip.AddrPort
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		c := b.getCarrier()
		var err error
		if bs, ok := c.(interface {
			SendBatch([][]byte, netip.AddrPort) error
		}); ok {
			err = bs.SendBatch(batch, dst)
		} else {
			for _, pkt := range batch {
				if err = c.SendTo(pkt, dst); err != nil {
					break
				}
			}
		}
		for i := range batch {
			batch[i] = nil
		}
		batch = batch[:0]
		return err
	}
	enqueue := func(pkt []byte) error {
		if laneAware {
			c := b.getCarrier()
			if ls, ok := c.(laneSender); ok {
				return ls.SendToLane(pkt, dst, curLane)
			}
			return c.SendTo(pkt, dst)
		}
		batch = append(batch, pkt)
		if len(batch) >= conn.IdealBatchSize {
			return flush()
		}
		return nil
	}

	dst = b.sendDestination(e.AddrPort, keys)

	for bi, buf := range bufs {
		curLane = 0
		if lanes != nil && bi < len(lanes) {
			curLane = lanes[bi]
		}
		b.sentSinceMark.Add(uint64(len(buf)))
		// The session init packet must be the first datagram of a fresh
		// 5-tuple so its low-popcount padding (GFW Ex1) covers the flow's
		// first payload; compact decoy burst packets follow it.
		if b.initPending.Swap(false) {
			savedLane := curLane
			curLane = 0
			initPkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, true)
			if err != nil {
				return err
			}
			if err := enqueue(initPkt); err != nil {
				return err
			}
			curLane = savedLane
		}
		if b.cfg.DecoyBurst > 0 && isHandshakeInitiation(buf) && b.claimHandshakeBurst() {
			savedLane := curLane
			curLane = 0
			for i := 0; i < b.cfg.DecoyBurst; i++ {
				decoy, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, false)
				if err != nil {
					return err
				}
				if err := enqueue(decoy); err != nil {
					return err
				}
			}
			curLane = savedLane
		}
		pkts, seq, err := b.sealDataPayloads(keys, buf, !b.routesTCP(e.AddrPort))
		if err != nil {
			return err
		}
		if b.shaper != nil && !b.usingTCP() {
			// Soft burst+pause envelope (empirical profiles) or per-packet
			// VAD pacing (custom profiles used by unit tests). The TCP/HTTP
			// carrier has its own chunk pacing and must not be delayed here.
			if delay := b.shaper.Delay(b.activeTrafficProfileFor(len(buf)), time.Now()); delay > 0 {
				// Preserve soft pacing: send the already-sealed batch first,
				// then sleep before enqueueing this packet.
				if err := flush(); err != nil {
					return err
				}
				time.Sleep(delay)
			}
		}
		for _, pkt := range pkts {
			if err := enqueue(pkt); err != nil {
				return err
			}
			b.bytesOnPair.Add(uint64(len(pkt)))
		}
		if b.shaper != nil && !b.usingTCP() && len(buf) >= 512 && seq%23 == 0 {
			// Rare compact decoy inside an active flow (both directions),
			// mirroring real ACK/control packets and keeping pkt_len_min /
			// bwd_pkt_len_min in the benign STUN/ACK range.
			dseq := b.seq.Add(1) - 1
			decoy, err := b.seal(keys, dseq, FlagDecoy, nil, false)
			if err != nil {
				return err
			}
			if err := enqueue(decoy); err != nil {
				return err
			}
		}
		if !b.usingTCP() {
			b.maybePrewarm()
			if b.planner.dueBytes(int(b.bytesOnPair.Load())) {
				if err := flush(); err != nil {
					return err
				}
				b.maybeBudgetRotate(keys)
				dst = b.sendDestination(e.AddrPort, keys)
			}
		}
	}
	return flush()
}

// receive reads datagrams from the carrier, unwraps them and hands WireGuard
// payloads to the device. Invalid packets are consumed with a zero size
// instead of surfacing an error, so the receive loop keeps running.
func (b *Bind) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	var n int
	for {
		c := b.getCarrier()
		var err error
		n, err = c.Receive(bufs, sizes, eps)
		if err == nil {
			break
		}
		// A carrier swap (UDP -> TCP fallback) closes the old transport
		// under the receive loop. Keep reading from the new one instead of
		// letting the device's receive routine exit for good. A plain
		// Close/Open cycle (BindUpdate) keeps the same carrier: return then.
		if errors.Is(err, net.ErrClosed) && b.getCarrier() != c {
			continue
		}
		return n, err
	}
	for i := 0; i < n; i++ {
		if sizes[i] == 0 {
			continue
		}
		// Count the raw datagram in both directions: DPI and conntrack see
		// the outer packet, not just our payload.
		b.bytesOnPair.Add(uint64(sizes[i]))
		ep, ok := eps[i].(*Endpoint)
		if !ok {
			sizes[i] = 0
			continue
		}
		inner, _, ok := b.openPacket(bufs[i][:sizes[i]], ep.AddrPort)
		if !ok {
			b.maybeProbeReply(ep.AddrPort, bufs[i][:sizes[i]])
			sizes[i] = 0
			continue
		}
		b.lastRxEndpoint.Store(&Endpoint{AddrPort: ep.AddrPort, local: ep.local, via: ep.via})
		if len(inner) > 0 {
			b.slotHasReply.Store(true)
		} else {
			b.slotSawCover.Store(true)
		}
		// Remember the transport of the last valid packet from this peer so
		// replies leave through the same one (dual-listen server).
		if d, ok := b.getCarrier().(*dualCarrier); ok {
			d.notePeer(ep.AddrPort, ep.via)
		}
		copy(bufs[i], inner)
		sizes[i] = len(inner)
		b.markReceived()
		if b.isServerRole() {
			b.scheduleCoverDecoy(coverKey{addr: ep.AddrPort, local: ep.local})
		}
		// On heavy downloads (RX-dominated), pre-warm and proactively rotate
		// as soon as bidirectional tx+rx bytes cross the budget so the very
		// next outbound packet/ACK migrates the peer to a fresh 5-tuple before
		// hitting per-flow byte quotas.
		if !b.usingTCP() && (b.cfg.SourcePortHopping || b.cfg.PortHopping) {
			b.maybePrewarm()
			if b.planner.dueBytes(int(b.bytesOnPair.Load())) {
				// Defer rotation to the next Bind.Send so a new 5-tuple
				// always starts with its session-init packet first.
				b.budgetRotateDue.Store(true)
			}
		}
		if b.metrics.degraded() {
			b.slotMu.Lock()
			b.degradeNow()
			b.slotMu.Unlock()
		}
	}
	return n, nil
}

// noteEpoch reports whether the epoch changed since the last call.
func (b *Bind) noteEpoch(id uint64) bool {
	old := b.lastEpoch.Swap(id)
	if b.hasEpoch.Load() && old == id {
		return false
	}
	b.hasEpoch.Store(true)
	return true
}

// markReceived records an authenticated inbound packet and clears the stall
// counters. The port override stays in place until the epoch changes so that
// the flow that just recovered is not abandoned immediately.
func (b *Bind) markReceived() {
	b.recvMark.Store(time.Now().UnixNano())
	b.sentSinceMark.Store(0)
	b.rotationsWithoutRx.Store(0)
}

// markPairRotated prepares the next send for a fresh 5-tuple: a session init
// packet will precede the data and the byte budget starts over.
func (b *Bind) markPairRotated() {
	b.slotCounter.Add(1)
	b.initPending.Store(true)
	b.bytesOnPair.Store(0)
	b.slotHasReply.Store(false)
	b.slotSawCover.Store(false)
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
	if b.ports != nil {
		return b.ports.Random()
	}
	return b.cfg.Epoch.BasePort
}

// carrierHasTCP reports whether the active carrier already includes the TLS
// transport (TCP-only or dual-listen). UDP port hopping must not replace its
// destination port: the TCP listener has its own port.
func (b *Bind) carrierHasTCP() bool {
	switch c := b.getCarrier().(type) {
	case *TCPCarrier, *HTTPCarrier:
		return true
	case *dualCarrier:
		return c.hasTCP()
	}
	return false
}

// routesTCP reports whether the next datagram to addr leaves through the TCP
// transport: always on a TCP-only carrier, per-peer on a dual-listen one.
func (b *Bind) routesTCP(addr netip.AddrPort) bool {
	switch c := b.getCarrier().(type) {
	case *TCPCarrier, *HTTPCarrier:
		return true
	case *dualCarrier:
		return c.usesTCP(addr)
	}
	return false
}

// sendDestination applies port hopping to a datagram's destination, except
// when it leaves through TCP: the TLS listener has its own port. After the
// client switches to TCP the WireGuard endpoint may have roamed to a hopped
// UDP source port, so the configured port is restored.
func (b *Bind) sendDestination(addr netip.AddrPort, keys EpochKeys) netip.AddrPort {
	dstIP := addr.Addr()
	if !b.routesTCP(addr) {
		dstIP = b.multiUDPAddr(dstIP)
	}
	switch {
	case b.cfg.PortHopping && !b.routesTCP(addr):
		return netip.AddrPortFrom(dstIP, b.destinationPort(keys))
	case b.tcpOnly() && !b.cfg.TCPFallback.ListenAddr.IsValid():
		if p := uint16(b.canonicalPort.Load()); p != 0 {
			return netip.AddrPortFrom(dstIP, p)
		}
	}
	return netip.AddrPortFrom(dstIP, addr.Port())
}

// multiUDPAddr chooses the server IP for the current slot on a multi-IP
// client. On the server (or when Multi-IP is off) the address is unchanged.
func (b *Bind) multiUDPAddr(base netip.Addr) netip.Addr {
	if !b.cfg.MultiIP.isClient() || len(b.cfg.MultiIP.UDPIn) == 0 {
		return base
	}
	pool := b.cfg.MultiIP.UDPIn
	idx := int(b.slotCounter.Load() % uint64(len(pool)))
	return pool[idx]
}

// multiTCPHopping reports whether a TCP session should rotate across the
// TCP destination pool at epoch boundaries.
func (b *Bind) multiTCPHopping() bool {
	return b.cfg.MultiIP.isClient() && len(b.cfg.MultiIP.TCPIn) > 1
}

// tcpOnly reports whether the active carrier is the pure TCP transport.
func (b *Bind) tcpOnly() bool {
	switch b.getCarrier().(type) {
	case *TCPCarrier, *HTTPCarrier:
		return true
	}
	return false
}

// usingTCP reports whether the bind is currently operating over a persistent
// TCP/TLS carrier where UDP port-hopping and byte-budget rotations must not run.
func (b *Bind) usingTCP() bool {
	return b.tcpOnly()
}

// destinationPort picks the peer port for the current disguise: canonical
// protocols always use their well-known port, everything else uses the
// hopping pool (with an emergency override after a stall).
func (b *Bind) destinationPort(keys EpochKeys) uint16 {
	d := b.currentDisguise()
	if d.PortMode() == PortModeCanonical {
		if lo, _ := d.DefaultPortRange(); lo != 0 {
			return lo
		}
	}
	port := b.pickPort(keys)
	if ov, ok := b.currentPortOverride(keys.EpochID); ok {
		port = ov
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
	if b.cfg.Paranoid.Enabled && b.cfg.Paranoid.VADEnabled {
		// Silence/DTX pauses are normal in VAD mode and must not trigger
		// premature emergency rotations.
		vadFloor := 3*b.cfg.Paranoid.DTXInterval + b.cfg.Paranoid.SilenceMean
		if timeout < vadFloor {
			timeout = vadFloor
		}
	}
	if time.Since(time.Unix(0, last)) < timeout {
		return
	}
	if b.sentSinceMark.Load() < uint64(b.cfg.StallBytes) {
		return
	}
	// A one-way media flow may only ever receive cover decoys / control
	// packets, never a WG payload reply. Treat that as an alive flow and let
	// the normal time/byte-budget schedule rotate it instead of churning
	// emergency stall rotations every stall timeout.
	if b.slotSawCover.Load() && !b.slotHasReply.Load() {
		return
	}
	now := time.Now().UnixNano()
	if now-b.lastRotate.Load() < int64(timeout) {
		return
	}
	// A stall after 12-32 KiB is the signature of a 16 KiB per-flow quota:
	// switch the adaptive FSM into quota mode before rotating.
	b.enterQuotaMode(int(b.bytesOnPair.Load()))
	// One-way flows (media, RTP) never receive anything. After a couple of
	// blind rotations stop churning sockets until the epoch changes or the
	// peer speaks again: otherwise every 5-tuple lives for ~2 packets.
	if b.rotationsWithoutRx.Load() >= 2 {
		b.maybeSwitchToTCP()
		return
	}
	b.rotateAndSwitch(keys)
}

// rotateAndSwitch performs one emergency rotation and moves to the next
// mimic personality. It returns false if another rotation is in flight.
func (b *Bind) rotateAndSwitch(keys EpochKeys) bool {
	// Hard cap per epoch: bounds the number of short-lived 5-tuples, no
	// matter which trigger (stall watchdog or FSM metrics) asked. In adaptive
	// quota/expansion mode the cap must not freeze a throttled flow for the
	// whole (30-90 s) epoch; quota-mode rotations continue until it recovers.
	if !b.adaptiveQuotaActive() && b.rotationEpoch.Load() == keys.EpochID && int(b.epochRotations.Load()) >= b.cfg.MaxRotationsPerEpoch {
		return false
	}
	if !b.rotating.CompareAndSwap(false, true) {
		return false
	}
	defer b.rotating.Store(false)
	b.lastRotate.Store(time.Now().UnixNano())
	if b.rotationEpoch.Load() != keys.EpochID {
		b.rotationEpoch.Store(keys.EpochID)
		b.epochRotations.Store(0)
	}
	b.epochRotations.Add(1)
	if b.cfg.PortHopping {
		b.setPortOverride(keys.EpochID, b.randomPort())
	}
	_ = b.getCarrier().Activate()
	b.markPairRotated()
	b.switchPersonality()
	b.beginSlot()
	b.metrics.reset()
	b.planner.reset(time.Now(), 0)
	b.rotationsWithoutRx.Add(1)
	// Immediately announce the fresh source/destination port to the server
	// with an authenticated time-sync control packet (prefixed by the
	// session-init decoy on a brand-new 5-tuple). This lets the server send
	// pending/retransmitted inner data even when the stalled flow has no
	// outbound application packet queued yet.
	if !b.usingTCP() && !b.cfg.Paranoid.Enabled {
		if peer := b.lastPeer.Load(); peer != nil && peer.AddrPort.IsValid() {
			keys := b.cache.currentKeys(b.now())
			dst := b.sendDestination(peer.AddrPort, keys)
			carrier := b.getCarrier()
			if b.initPending.Swap(false) {
				if initPkt, err := b.seal(keys, b.seq.Add(1)-1, FlagDecoy, nil, true); err == nil {
					_ = carrier.SendTo(initPkt, dst)
				}
			}
			// Only send the time-sync probe when VRTC is configured; otherwise
			// an authenticated init decoy is enough to announce the new port
			// (and avoids control replies on uninitialized side flows).
			if b.cfg.VRTC.Enabled {
				if syncPkt, err := b.seal(keys, b.seq.Add(1)-1, FlagTimeSyncReq,
					EncodeTimeSync(b.clock.NowUnixNano(), 0, 0), false); err == nil {
					_ = carrier.SendTo(syncPkt, dst)
				}
			}
		}
	}
	return true
}

// degradeNow is the FSM entry point for measured degradation (loss or RTT
// spike) rather than a full stall.
func (b *Bind) degradeNow() {
	now := time.Now().UnixNano()
	if now-b.lastRotate.Load() < int64(time.Duration(b.cfg.StallTimeoutMS)*time.Millisecond) {
		return
	}
	b.enterQuotaMode(int(b.bytesOnPair.Load()))
	b.rotateAndSwitch(b.cache.currentKeys(b.now()))
}

// maybePrewarm opens the next UDP socket in the background once bidirectional
// traffic crosses PrewarmRatio of the active byte budget.
func (b *Bind) maybePrewarm() {
	if b.usingTCP() || b.cfg.PrewarmRatio <= 0 {
		return
	}
	threshold := b.planner.byteThreshold()
	if threshold <= 0 {
		threshold = b.cfg.ByteBudget
	}
	if threshold > 0 && b.bytesOnPair.Load() >= uint64(float64(threshold)*b.cfg.PrewarmRatio) {
		_ = b.getCarrier().Prepare()
	}
}

// maybeBudgetRotate rotates the port pair according to the configured
// schedule (time, bytes or hybrid). It is a no-op on persistent TCP carriers.
func (b *Bind) maybeBudgetRotate(keys EpochKeys) {
	if b.usingTCP() {
		return
	}
	now := b.now()
	bytes := int(b.bytesOnPair.Load())
	byteDue := b.planner.dueBytes(bytes)
	if !byteDue && !b.planner.due(now, bytes) {
		return
	}
	nano := now.UnixNano()
	// Time-based rotations honor ByteBudgetMinIntervalMS to avoid churn,
	// whereas genuine byte-budget crossings must rotate immediately so a
	// high-throughput bulk transfer never blows past a per-5-tuple quota.
	if !byteDue && nano-b.lastBudgetRotate.Load() < int64(time.Duration(b.cfg.ByteBudgetMinIntervalMS)*time.Millisecond) {
		return
	}
	if !b.rotating.CompareAndSwap(false, true) {
		return
	}
	defer b.rotating.Store(false)
	b.lastBudgetRotate.Store(nano)

	if b.cfg.PortHopping {
		b.setPortOverride(keys.EpochID, b.randomPort())
	}
	_ = b.getCarrier().Activate()
	b.markPairRotated()
	b.beginSlot()
	b.noteAdaptiveSuccess()
	b.planner.reset(now, 0)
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
	return b.disguises[int(b.slotDisguise.Load())%len(b.disguises)]
}

// beginSlot fixes the active disguise for the new 5-tuple. Within one slot
// (socket and port pair) the disguise never changes, so nDPI sees a coherent
// protocol from the first to the last packet.
func (b *Bind) beginSlot() {
	b.slotDisguise.Store(b.activeDisguise.Load())
}

func (b *Bind) activeTrafficProfile() *TrafficProfile {
	if len(b.volumeProfiles) > 0 {
		return profileForRate(b.volumeProfiles, b.rate.snapshot(), b.cfg.Profile)
	}
	return b.cfg.Profile
}

// activeTrafficProfileFor picks a profile using both packet size and rate:
// large data packets always use the bulk profile (so a low initial EWMA rate
// cannot select a sparse voice/STUN pacing profile and throttle a transfer),
// while small interactive packets follow the rate-based selection.
func (b *Bind) activeTrafficProfileFor(size int) *TrafficProfile {
	if len(b.volumeProfiles) > 0 {
		if size >= 512 {
			return b.volumeProfiles[len(b.volumeProfiles)-1]
		}
		return profileForRate(b.volumeProfiles, b.rate.snapshot(), b.cfg.Profile)
	}
	return b.cfg.Profile
}

// seal wraps a WireGuard payload into an outer protocol header, an encrypted
// DTL header, the payload itself and confabulation padding.
func (b *Bind) seal(keys EpochKeys, seq uint64, flags uint8, payload []byte, init bool) ([]byte, error) {
	return b.sealPacket(keys, seq, flags, payload, init, b.cfg.MaxPacketSize, 0, false)
}

// sealPacket is seal with an explicit outer cap. fixedTarget > 0 forces an
// exact packet size (paranoid constant-profile mode); raw skips profile
// padding inflation (used for fragments). The outer packet never exceeds
// maxOuter.
func (b *Bind) sealPacket(keys EpochKeys, seq uint64, flags uint8, payload []byte, init bool, maxOuter int, fixedTarget int, raw bool) ([]byte, error) {
	if maxOuter <= 0 || maxOuter > b.cfg.MaxPacketSize {
		maxOuter = b.cfg.MaxPacketSize
	}
	d := b.currentDisguise()
	headerLen := d.HeaderLen(init)
	base := headerLen + HeaderSize + len(payload)
	if base > maxOuter {
		return nil, fmt.Errorf("%w: %d > %d", ErrPacketTooLarge, base, maxOuter)
	}
	target := base
	rng := packetRNG(keys, seq)
	compactDecoy := flags == FlagDecoy && !init
	switch {
	case fixedTarget > 0:
		if fixedTarget < base {
			return nil, fmt.Errorf("%w: fixed target %d < base %d", ErrPacketTooLarge, fixedTarget, base)
		}
		target = fixedTarget
		if target > maxOuter {
			target = maxOuter
		}
	case raw:
		// Fragment carries no profile inflation; keep it compact.
	case compactDecoy:
		// Compact ACK/STUN-sized cover/decoy packet: keep the outer header
		// and add only a small 0..(52-base) jitter (<=94 B on the wire with
		// IPv4+UDP headers). Never inflate it to a profile bulk size.
		const compactMax = 52
		if base <= compactMax {
			target = base + rng.Intn(compactMax-base+1)
		}
	case init:
		// Session init packets keep their protocol-defined minimum size; no
		// bulk-profile inflation (GFW Ex1 low-popcount padding is added in
		// the build loop below).
		if m := d.MinSessionInitSize(); target < m {
			target = m
		}
		if target > maxOuter {
			target = maxOuter
		}
		if capper, ok := d.(sessionInitCapper); ok {
			if max := capper.MaxSessionInitSize(); max > 0 && target > max {
				target = max
			}
		}
	default:
		prof := b.activeTrafficProfileFor(base)
		if prof != nil {
			if base < 512 {
				// Small control/ACK/RTP/STUN packets keep their natural size;
				// inflating them to a bulk histogram mode creates an obvious
				// ML length/mean artifact. Add only tiny jitter occasionally.
				if rng.Float64() < 0.10 {
					target = base + rng.Intn(16)
				}
			} else {
				sampleProf := prof
				// Occasionally mix a small-profile sample into active flows.
				if len(b.volumeProfiles) > 0 && rng.Float64() < 0.08 {
					sampleProf = b.volumeProfiles[0]
				}
				if p := sampleProf.SamplePaddedSize(rng, base); p > target {
					target = p
				}
			}
		}
		if target > maxOuter {
			target = maxOuter
		}
	}
	// STUN Message Length must be a multiple of four in every form,
	// including compact decoys and control packets.
	if al, ok := d.(sizeAligner); ok {
		if aligned := al.AlignSize(target); aligned <= maxOuter {
			target = aligned
		}
	}
	maxTarget := maxOuter
	if capper, ok := d.(sessionInitCapper); ok && init {
		if max := capper.MaxSessionInitSize(); max > 0 && max < maxTarget {
			maxTarget = max
		}
	}
	if target > maxTarget {
		target = maxTarget
	}
	if target < base {
		return nil, fmt.Errorf("%w: target %d < base %d", ErrPacketTooLarge, target, base)
	}
	for attempt := 0; attempt < 5; attempt++ {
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
		if len(outer) > headerLen {
			return nil, fmt.Errorf("dtl: disguise %s returned header %d, longer than %d", d.Name(), len(outer), headerLen)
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
		if init {
			FillLowPopcountPadding(pkt[base:], rng)
			ClampPopcountForExemption(pkt, base)
			totalBits := 0
			for _, by := range pkt {
				totalBits += bitsSet8(by)
			}
			if totalBits*10 > 34*len(pkt) {
				// Need more low-popcount padding to guarantee GFW Ex1.
				deficitBits := totalBits*10 - 34*len(pkt)
				extra := deficitBits/6 + 8
				next := len(pkt) + extra
				if next > maxTarget {
					next = maxTarget
				}
				if al, ok := d.(sizeAligner); ok {
					if aligned := al.AlignSize(next); aligned <= maxTarget {
						next = aligned
					}
				}
				if next <= len(pkt) {
					return nil, fmt.Errorf("dtl: disguise %s init packet cannot reach Ex1 popcount", d.Name())
				}
				target = next
				continue
			}
		} else {
			FillPadding(pkt[base:], b.cfg.PaddingFragments, rng)
		}
		b.rate.note(target, time.Now())
		return pkt, nil
	}
	return nil, fmt.Errorf("dtl: disguise %s init packet popcount loop exhausted", d.Name())
}

// sealDataPayloads seals one WireGuard payload, splitting it into authenticated
// fragments when the outer UDP cap is lower than the required packet size.
// It returns the sealed packets and the first sequence number used.
func (b *Bind) sealDataPayloads(keys EpochKeys, payload []byte, allowFragment bool) ([][]byte, uint64, error) {
	capSize := 0
	if allowFragment && b.cfg.FragmentMaxPacketSize > 0 {
		capSize = b.cfg.FragmentMaxPacketSize
		if capSize > b.cfg.MaxPacketSize {
			capSize = b.cfg.MaxPacketSize
		}
		if d := b.currentDisguise(); capSize > maxDisguisePacket(d) {
			capSize = maxDisguisePacket(d)
		}
	}
	if capSize <= 0 {
		seq := b.seq.Add(1) - 1
		pkt, err := b.seal(keys, seq, FlagData, payload, false)
		return [][]byte{pkt}, seq, err
	}
	d := b.currentDisguise()
	headerLen := d.HeaderLen(false)
	if headerLen+HeaderSize+len(payload) <= capSize {
		seq := b.seq.Add(1) - 1
		pkt, err := b.sealPacket(keys, seq, FlagData, payload, false, capSize, 0, false)
		return [][]byte{pkt}, seq, err
	}
	if len(payload) > maxFragmentOrigSize {
		return nil, 0, fmt.Errorf("%w: payload %d cannot be fragmented", ErrPacketTooLarge, len(payload))
	}
	// Reserve 4 bytes for possible STUN/other size alignment.
	chunkCap := capSize - headerLen - HeaderSize - FragmentHeaderSize - 4
	if chunkCap <= 0 {
		return nil, 0, fmt.Errorf("%w: outer cap %d too small for fragmentation", ErrPacketTooLarge, capSize)
	}
	total := (len(payload) + chunkCap - 1) / chunkCap
	if total < 2 || total > maxFragmentCount {
		return nil, 0, fmt.Errorf("%w: need %d fragments (max %d)", ErrPacketTooLarge, total, maxFragmentCount)
	}
	baseSeq := b.seq.Add(uint64(total)) - uint64(total)
	msgID := b.fragID.Add(1)
	out := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		off := i * chunkCap
		end := off + chunkCap
		if end > len(payload) {
			end = len(payload)
		}
		hdr := encodeFragmentHeader(fragmentHeader{
			MsgID:   msgID,
			OrigLen: uint16(len(payload)),
			Offset:  uint16(off),
			Index:   uint8(i),
			Total:   uint8(total),
		})
		fragPayload := make([]byte, FragmentHeaderSize+end-off)
		copy(fragPayload, hdr)
		copy(fragPayload[FragmentHeaderSize:], payload[off:end])
		pkt, err := b.sealPacket(keys, baseSeq+uint64(i), FlagFragment, fragPayload, false, capSize, 0, true)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, pkt)
	}
	return out, baseSeq, nil
}

// openPacket tries the three epochs of the receive window and, for each, all
// disguises in the pool. It returns the first packet whose AuthTag validates.
func (b *Bind) openPacket(pkt []byte, addr netip.AddrPort) (inner []byte, epochID uint64, ok bool) {
	if len(pkt) < HeaderSize+1 {
		return nil, 0, false
	}
	window, keys := b.cache.windowKeys(b.now())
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
		b.metrics.noteRecv(fields.NonceSeq, time.Now())
		if fields.Flags == FlagTimeSyncReq || fields.Flags == FlagTimeSyncResp {
			b.handleTimeSync(addr, fields.Flags, pkt[start:end])
			// Authenticated and consumed: deliver an empty payload.
			return pkt[start:start], id, true
		}
		if fields.Flags == FlagFragment {
			if reassembled := b.reassembleFragment(addr, pkt[start:end]); len(reassembled) > 0 {
				return reassembled, id, true
			}
			// Incomplete fragment: authenticated and consumed for now.
			return pkt[start:start], id, true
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
func (b *Bind) maybeProbeReply(addr netip.AddrPort, pkt []byte) {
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
			_ = b.getCarrier().SendTo(reply, addr)
			return
		}
	}
}

// allowProbe implements a token bucket for cover replies.
func (b *Bind) allowProbe() bool {
	now := b.now()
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

// transportKind identifies which carrier delivered a datagram.
type transportKind uint8

const (
	transportUDP transportKind = iota
	transportTCP
)

// dualInbound is one datagram delivered by a dual-carrier pump.
type dualInbound struct {
	payload []byte
	addr    netip.AddrPort
	local   netip.Addr
	via     transportKind
}

// peerRoute remembers the transport of the last valid packet from a peer.
type peerRoute struct {
	via transportKind
	at  time.Time
}

// maxPeerRoutes bounds the per-peer routing table; old entries are pruned
// first, so source-port hopping cannot grow it without limit.
const maxPeerRoutes = 4096

// dualCarrier runs a UDP and a TCP carrier at the same time (server in
// dual-listen mode). Both are read by pump goroutines that feed one receive
// channel; replies follow the transport of the peer's last valid packet.
type dualCarrier struct {
	udp    *UDPCarrier
	stream Carrier
	// tcp aliases stream for standalone TLS tests and inspection.
	tcp *TCPCarrier

	// The device may Close and re-Open a bind (UAPI listen_port), so the
	// receive generation is recreated on every Open.
	mu     sync.Mutex
	recv   chan dualInbound
	done   chan struct{}
	closed bool
	wg     sync.WaitGroup
	peers  map[netip.AddrPort]peerRoute
}

var _ Carrier = (*dualCarrier)(nil)

func newDualCarrier(udp *UDPCarrier, stream Carrier) *dualCarrier {
	d := &dualCarrier{
		udp:    udp,
		stream: stream,
		peers:  make(map[netip.AddrPort]peerRoute),
	}
	if t, ok := stream.(*TCPCarrier); ok {
		d.tcp = t
	}
	return d
}

// Open starts both transports. The UDP port is authoritative: when the TCP
// listen address has no port (tests), both share the UDP port number.
func (d *dualCarrier) Open(port uint16) (uint16, error) {
	actual, err := d.udp.Open(port)
	if err != nil {
		return 0, err
	}
	if d.tcp != nil {
		d.tcp.mu.Lock()
		if d.tcp.cfg.ListenAddr.IsValid() && d.tcp.cfg.ListenAddr.Port() == 0 {
			d.tcp.cfg.ListenAddr = netip.AddrPortFrom(d.tcp.cfg.ListenAddr.Addr(), actual)
		}
		d.tcp.mu.Unlock()
	}
	if _, err := d.stream.Open(actual); err != nil {
		_ = d.udp.Close()
		return 0, err
	}
	recv := make(chan dualInbound, 1024)
	done := make(chan struct{})
	d.mu.Lock()
	d.recv = recv
	d.done = done
	d.closed = false
	d.wg.Add(2)
	d.mu.Unlock()
	go d.pump(d.udp, transportUDP, recv, done)
	go d.pump(d.stream, transportTCP, recv, done)
	return actual, nil
}

// pump reads one transport until it is closed and forwards datagrams to the
// shared channel. When the device is not keeping up packets are dropped, as
// on the individual carriers. Channels are passed per generation so a
// reopened carrier never shares state with an older pump.
func (d *dualCarrier) pump(c Carrier, via transportKind, recv chan dualInbound, done <-chan struct{}) {
	defer d.wg.Done()
	batch := conn.IdealBatchSize
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, batch)
	eps := make([]conn.Endpoint, batch)
	for {
		n, err := c.Receive(bufs, sizes, eps)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		for i := 0; i < n; i++ {
			if sizes[i] == 0 {
				continue
			}
			ep, ok := eps[i].(*Endpoint)
			if !ok {
				continue
			}
			payload := make([]byte, sizes[i])
			copy(payload, bufs[i][:sizes[i]])
			select {
			case recv <- dualInbound{payload: payload, addr: ep.AddrPort, local: ep.local, via: via}:
			case <-done:
				return
			default: // device is not keeping up: drop
			}
		}
	}
}

func (d *dualCarrier) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	done := d.done
	d.mu.Unlock()
	if done != nil {
		close(done)
	}
	var err error
	if e := d.stream.Close(); e != nil {
		err = e
	}
	if e := d.udp.Close(); e != nil && err == nil {
		err = e
	}
	d.wg.Wait()
	return err
}

func (d *dualCarrier) SetMark(mark uint32) error {
	if err := d.udp.SetMark(mark); err != nil {
		return err
	}
	return d.stream.SetMark(mark)
}

func (d *dualCarrier) Receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	d.mu.Lock()
	recv, done := d.recv, d.done
	d.mu.Unlock()
	if recv == nil {
		return 0, net.ErrClosed
	}
	var first dualInbound
	select {
	case first = <-recv:
	case <-done:
		return 0, net.ErrClosed
	}
	count := 0
	for {
		n := copy(bufs[count], first.payload)
		sizes[count] = n
		eps[count] = &Endpoint{AddrPort: first.addr, local: first.local, via: first.via}
		count++
		if count >= len(bufs) {
			return count, nil
		}
		select {
		case first = <-recv:
			continue
		default:
			return count, nil
		}
	}
}

func (d *dualCarrier) SendTo(pkt []byte, addr netip.AddrPort) error {
	if d.usesTCP(addr) {
		return d.stream.SendTo(pkt, addr)
	}
	return d.udp.SendTo(pkt, addr)
}

func (d *dualCarrier) SendToLane(pkt []byte, addr netip.AddrPort, lane uint32) error {
	if d.usesTCP(addr) {
		if ls, ok := d.stream.(laneSender); ok {
			return ls.SendToLane(pkt, addr, lane)
		}
		return d.stream.SendTo(pkt, addr)
	}
	return d.udp.SendTo(pkt, addr)
}

// SendBatch sends UDP batches through sendmmsg; TCP sessions still enqueue
// each frame individually.
func (d *dualCarrier) SendBatch(pkts [][]byte, addr netip.AddrPort) error {
	if d.usesTCP(addr) {
		for _, pkt := range pkts {
			if err := d.stream.SendTo(pkt, addr); err != nil {
				return err
			}
		}
		return nil
	}
	return d.udp.SendBatch(pkts, addr)
}

// notePeer records which transport carried the last valid packet from addr.
func (d *dualCarrier) notePeer(addr netip.AddrPort, via transportKind) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.peers[addr] = peerRoute{via: via, at: now}
	if len(d.peers) <= maxPeerRoutes {
		return
	}
	for a, r := range d.peers {
		if now.Sub(r.at) > 10*time.Minute {
			delete(d.peers, a)
		}
	}
	for a := range d.peers {
		if len(d.peers) <= maxPeerRoutes {
			break
		}
		delete(d.peers, a)
	}
}

func (d *dualCarrier) usesTCP(addr netip.AddrPort) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, ok := d.peers[addr]
	return ok && r.via == transportTCP
}

// dropRoute forgets a peer whose TCP session ended, so the routing table
// does not accumulate dead entries.
func (d *dualCarrier) dropRoute(addr netip.AddrPort) {
	d.mu.Lock()
	delete(d.peers, addr)
	d.mu.Unlock()
}

func (d *dualCarrier) hasTCP() bool { return true }

// Rotation applies to the UDP side: the TCP listener keeps accepted sessions
// and the TLS port is fixed by configuration.
func (d *dualCarrier) Rotate() error   { return d.udp.Rotate() }
func (d *dualCarrier) Prepare() error  { return d.udp.Prepare() }
func (d *dualCarrier) Activate() error { return d.udp.Activate() }

func (d *dualCarrier) BatchSize() int {
	if n := d.stream.BatchSize(); n > d.udp.BatchSize() {
		return n
	}
	return d.udp.BatchSize()
}

// Endpoint is a UDP endpoint with the source cache required by conn.Endpoint.
type Endpoint struct {
	netip.AddrPort
	// local is the destination IP of an inbound packet on a multi-bind
	// server; it distinguishes server IPs for the same client endpoint.
	local netip.Addr
	// via is set by the dual carrier; zero means UDP.
	via transportKind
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
