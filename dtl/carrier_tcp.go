package dtl

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"dementia/conn"
)

// TCPFallbackConfig is the [dtl.tcp_fallback] section: a TLS 1.3 carrier used
// when UDP is blocked, with REALITY-style fallback for probes.
type TCPFallbackConfig struct {
	Enabled bool
	Force   bool
	// Mode selects the stream transport: ""/"standalone" is the classic
	// direct TLS 1.3 carrier on :443; "nginx" is the Nginx-first HTTP/HTTPS
	// polymorphic carrier behind a UNIX socket.
	Mode       string
	SelfSNI    string
	ListenAddr netip.AddrPort
	// ListenUnix is the server-side UNIX socket for nginx mode
	// (for example "unix:/run/dementia-http.sock" or "/run/dementia-http.sock").
	ListenUnix string
	// FallbackAddr is the local decoy TCP endpoint; FallbackUnix is a unix
	// socket path ("unix:/run/nginx-decoy.sock") and wins when set.
	FallbackAddr  netip.AddrPort
	FallbackUnix  string
	SendQueueSize int
	// Client uTLS profile zoo and ALPN configuration for the stream carrier.
	UTLSProfiles []string
	UTLSSpecFile string
	ALPN         []string
	// HTTPProfiles is the Nginx-first polymorphic HTTP profile pool.
	HTTPProfiles []string
	// Neutral configurable HTTP cookie names and request paths (Nginx-first).
	CookieSession string
	CookieAuth    string
	PathStream    string
	PathEvents    string
	PathUpload    string
	PathWS        string
	// SessionLifetimeMin/Max enable natural per-connection rotation for the
	// Nginx-first HTTP carrier (lognormal lifetime in [min,max]).
	SessionLifetimeMin time.Duration
	SessionLifetimeMax time.Duration
	// FailbackInterval and FailbackTimeout govern the soft UDP probe that
	// runs while the client is on the TCP carrier.
	FailbackInterval time.Duration
	FailbackTimeout  time.Duration
	// IdleTimeout reaps silent TCP peer sessions on the server.
	IdleTimeout time.Duration
	// RemoteAddr overrides the TCP dial target on the client (multi-IP:
	// UDP may live on one server address and TCP on another). Empty means
	// the WireGuard endpoint.
	RemoteAddr netip.AddrPort
}

// TCPCarrierConfig configures a TCPCarrier.
type TCPCarrierConfig struct {
	// Role is "server" (accepts TLS) or "client" (dials).
	Role          string
	SelfSNI       string
	ListenAddr    netip.AddrPort
	FallbackAddr  netip.AddrPort
	FallbackUnix  string
	SendQueueSize int
	// IdleTimeout closes a peer session that received nothing for this long.
	// Zero means defaultTCPIdleTimeout.
	IdleTimeout time.Duration
	// OnPeerClose is called after a peer session is removed (routing hints).
	OnPeerClose func(netip.AddrPort)
	// DialAddr overrides the client's TCP dial target (multi-IP).
	DialAddr netip.AddrPort
	// DialAddrs is a pool of client dial targets rotated per session
	// (multi-IP TCP hopping). It takes precedence over DialAddr.
	DialAddrs []netip.AddrPort
	// Engine derives the per-epoch ClientHello authentication token.
	Engine *EpochEngine
	// Optional client uTLS profile zoo and ALPN override.
	UTLSProfiles []string
	UTLSSpecFile string
	ALPN         []string
}

const (
	// defaultTCPIdleTimeout reaps client sessions that went silent for good.
	defaultTCPIdleTimeout = 3 * time.Minute
	// tcpFlushDelay is the baseline wait before flushing a small batch so
	// one TLS record does not map 1:1 to one WireGuard packet.
	tcpFlushDelay = 2 * time.Millisecond
	// tcpCoalesceTarget is the baseline TLS record coalescing limit.
	tcpCoalesceTarget = 16 * 1024
	// tcpMinRecord is the minimum record floor. Zero disables artificial
	// padding so small control frames keep their natural sizes (matching
	// real HTTPS/HTTP2 short TCP segments in the ML length histogram).
	tcpMinRecord = 0
	// tcpRecordJitter is kept for compatibility with older sequencing.
	tcpRecordJitter = 0
	// tcpFramePadding marks a padding frame: length | 0x8000, then padding.
	tcpFramePadding = 0x8000
	// tcpFrameTailRequest is a zero-length control frame asking the HTTP
	// carrier server to emit its natural end-of-session tail control records.
	tcpFrameTailRequest = 0x4000
	// tcpPriorityMaxBytes is the maximum DTL frame size routed to the
	// interactive/control priority queue (ICMP, DNS, WG handshakes/keepalives,
	// RTP voice, TCP ACKs). Larger frames use the bulk queue so heavy downloads
	// cannot evict or starve interactive traffic.
	tcpPriorityMaxBytes = 256
)

// Diagnostic counters for tests and troubleshooting.
var (
	tcpFramesWritten atomic.Uint64
	tcpFramesRead    atomic.Uint64
)

type tcpInbound struct {
	payload []byte
	addr    netip.AddrPort
}

// tcpSession is one Open/Close generation of the carrier. The device may
// reopen a bind (UAPI listen_port), so goroutines get their generation
// explicitly instead of reading mutable carrier fields.
type tcpSession struct {
	recv chan tcpInbound
	done chan struct{}
}

type tcpPeer struct {
	carrier   *TCPCarrier
	session   *tcpSession
	addr      netip.AddrPort
	conn      net.Conn
	prioQueue chan []byte
	bulkQueue chan []byte
	done      chan struct{}
	once      sync.Once
	// rng drives record padding; only the writer goroutine touches it.
	rng *mrand.Rand
}

func (p *tcpPeer) close() {
	p.once.Do(func() {
		close(p.done)
		p.conn.Close()
		p.carrier.removePeer(p)
		if fn := p.carrier.cfg.OnPeerClose; fn != nil {
			fn(p.addr)
		}
	})
}

// TCPCarrier implements Carrier over TLS 1.3 with a strict self-SNI. DTL
// frames are carried inside TLS Application Data records.
type TCPCarrier struct {
	cfg       TCPCarrierConfig
	tlsServer *tls.Config

	mu        sync.Mutex
	ln        net.Listener
	peers     map[netip.AddrPort]*tcpPeer
	splices   map[net.Conn]struct{}
	mark      uint32
	closed    bool
	session   *tcpSession
	dialIndex atomic.Uint64

	replayMu sync.Mutex
	replay   map[[32]byte]time.Time

	utlsProfiles []UTLSProfile
	utlsZoo      bool
	utlsIndex    atomic.Uint64
}

var _ Carrier = (*TCPCarrier)(nil)

// NewTCPCarrier creates a carrier. The server side generates an ephemeral
// ECDSA certificate for SelfSNI; unauthenticated connections are spliced to
// FallbackAddr before any TLS termination.
func NewTCPCarrier(cfg TCPCarrierConfig) *TCPCarrier {
	if cfg.SendQueueSize <= 0 {
		cfg.SendQueueSize = 32
	}
	c := &TCPCarrier{
		cfg:    cfg,
		peers:  make(map[netip.AddrPort]*tcpPeer),
		replay: make(map[[32]byte]time.Time),
	}
	if len(cfg.UTLSProfiles) > 0 || cfg.UTLSSpecFile != "" || len(cfg.ALPN) > 0 {
		if profiles, err := ParseUTLSProfiles(cfg.UTLSProfiles, cfg.UTLSSpecFile); err == nil && len(profiles) > 0 {
			c.utlsProfiles = profiles
			c.utlsZoo = true
		}
	}
	if cert, err := selfSignedCert(cfg.SelfSNI); err == nil {
		c.tlsServer = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
		}
	}
	return c
}

func epochKey(engine *EpochEngine, now time.Time) [32]byte {
	if engine == nil {
		return [32]byte{}
	}
	return engine.Keys(engine.EpochAt(now)).HeaderKey
}

// sessionMAC authenticates a ClientHello without any visible signature:
// SessionID = 24 random bytes || HMAC(key, self_sni || client_random || first24)[:8].
func sessionMAC(key [32]byte, sni string, random [32]byte, prefix []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("dementia-tcp-v2"))
	mac.Write([]byte(sni))
	mac.Write(random[:])
	mac.Write(prefix)
	return mac.Sum(nil)[:8]
}

func (c *TCPCarrier) validSession(now time.Time, hello clientHelloInfo) bool {
	if c.cfg.Engine == nil || len(hello.sessionID) != 32 {
		return false
	}
	w := c.cfg.Engine.Window(c.cfg.Engine.EpochAt(now))
	for _, id := range w {
		key := c.cfg.Engine.Keys(id).HeaderKey
		if hmac.Equal(sessionMAC(key, c.cfg.SelfSNI, hello.random, hello.sessionID[:24]), hello.sessionID[24:]) {
			return true
		}
	}
	return false
}

// freshRandom rejects replayed ClientHellos.
func (c *TCPCarrier) freshRandom(random [32]byte) bool {
	now := time.Now()
	c.replayMu.Lock()
	defer c.replayMu.Unlock()
	if _, seen := c.replay[random]; seen {
		return false
	}
	c.replay[random] = now
	for k, ts := range c.replay {
		if now.Sub(ts) > 5*time.Minute {
			delete(c.replay, k)
		}
	}
	return true
}

func (c *TCPCarrier) removePeer(p *tcpPeer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peers[p.addr] == p {
		delete(c.peers, p.addr)
	}
}

// Open starts a fresh session and, in server role, the TLS listener. The
// client role has no listener: connections are dialed lazily by SendTo.
func (c *TCPCarrier) Open(port uint16) (uint16, error) {
	c.mu.Lock()
	if c.session != nil {
		c.mu.Unlock()
		return 0, conn.ErrBindAlreadyOpen
	}
	c.session = &tcpSession{recv: make(chan tcpInbound, 1024), done: make(chan struct{})}
	c.peers = make(map[netip.AddrPort]*tcpPeer)
	c.splices = make(map[net.Conn]struct{})
	c.closed = false
	c.mu.Unlock()

	if c.cfg.Role != "server" {
		return port, nil
	}
	addr := c.cfg.ListenAddr
	if !addr.IsValid() {
		addr = netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	}
	lc := net.ListenConfig{Control: tcpControl(0)}
	ln, err := lc.Listen(context.Background(), "tcp", addr.String())
	if err != nil {
		c.mu.Lock()
		c.session = nil
		c.mu.Unlock()
		return 0, err
	}
	c.mu.Lock()
	c.ln = ln
	c.mu.Unlock()
	go c.acceptLoop(ln)
	return ln.Addr().(*net.TCPAddr).AddrPort().Port(), nil
}

func (c *TCPCarrier) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go c.handleInbound(conn)
	}
}

// handleInbound decides between the DTL TLS session and a transparent
// fallback splice, based on the cleartext ClientHello.
func (c *TCPCarrier) handleInbound(conn net.Conn) {
	remote, ok := addrPortOf(conn.RemoteAddr())
	if !ok {
		conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffered, hello, helloOK := readClientHello(conn)
	_ = conn.SetReadDeadline(time.Time{})

	authenticated := helloOK && hello.sni == c.cfg.SelfSNI &&
		c.validSession(time.Now(), hello) && c.freshRandom(hello.random)
	if !authenticated || c.tlsServer == nil {
		c.spliceFallback(conn, buffered)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tlsConn := tls.Server(&replayConn{Conn: conn, buf: buffered}, c.tlsServer)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return
	}
	c.mu.Lock()
	if c.closed || c.session == nil {
		c.mu.Unlock()
		conn.Close()
		return
	}
	peer := &tcpPeer{
		carrier:   c,
		session:   c.session,
		addr:      remote,
		conn:      tlsConn,
		prioQueue: make(chan []byte, c.cfg.SendQueueSize),
		bulkQueue: make(chan []byte, c.cfg.SendQueueSize),
		done:      make(chan struct{}),
		rng:       newPeerRNG(),
	}
	old := c.peers[remote]
	c.peers[remote] = peer
	c.mu.Unlock()
	if old != nil && old != peer {
		old.close()
	}
	c.startPeer(peer)
}

// replayConn replays already-read bytes before the underlying connection.
type replayConn struct {
	net.Conn
	buf []byte
}

func (r *replayConn) Read(p []byte) (int, error) {
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}

type clientHelloInfo struct {
	sni       string
	alpn      []string
	random    [32]byte
	sessionID []byte
}

const (
	maxTLSRecordLen       = 16384 + 2048
	maxClientHelloRecord  = 64 * 1024
	maxClientHelloRecords = 32
)

// readClientHello reads a ClientHello handshake, including one split across
// many TCP segments or (valid but uncommon) several TLS handshake records.
// It always returns every byte read so the fallback can replay them verbatim.
// Malformed or truncated input returns promptly without waiting for extra
// records; the caller's read deadline bounds slow-drip probes.
func readClientHello(conn net.Conn) ([]byte, clientHelloInfo, bool) {
	var buffered []byte
	readRecord := func() ([]byte, bool) {
		var hdr [5]byte
		n, err := io.ReadFull(conn, hdr[:])
		buffered = append(buffered, hdr[:n]...)
		if err != nil {
			return nil, false
		}
		if hdr[0] != 22 { // handshake
			return nil, false
		}
		length := int(binary.BigEndian.Uint16(hdr[3:5]))
		if length <= 0 || length > maxTLSRecordLen {
			return nil, false
		}
		body := make([]byte, length)
		n, err = io.ReadFull(conn, body)
		buffered = append(buffered, body[:n]...)
		if err != nil {
			return nil, false
		}
		return body, true
	}
	rec, ok := readRecord()
	if !ok || len(rec) < 4 {
		return buffered, clientHelloInfo{}, false
	}
	// Handshake header is 1 byte type + 3-byte length. TLS allows a handshake
	// message to span consecutive handshake records; collect payload records
	// until the declared ClientHello length is present.
	handshake := append([]byte(nil), rec...)
	for records := 1; ; records++ {
		if len(handshake) >= 4 {
			if handshake[0] != 1 {
				return buffered, clientHelloInfo{}, false
			}
			hsLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if hsLen <= 0 || hsLen > maxClientHelloRecord {
				return buffered, clientHelloInfo{}, false
			}
			if len(handshake) >= 4+hsLen {
				handshake = handshake[:4+hsLen]
				break
			}
		}
		if records >= maxClientHelloRecords || len(buffered) >= maxClientHelloRecord+maxClientHelloRecords*5 {
			return buffered, clientHelloInfo{}, false
		}
		next, ok := readRecord()
		if !ok || len(next) == 0 {
			return buffered, clientHelloInfo{}, false
		}
		handshake = append(handshake, next...)
		if len(handshake) > maxClientHelloRecord+4 {
			return buffered, clientHelloInfo{}, false
		}
	}
	// parseClientHello expects the conventional single-record layout; feed it
	// the reassembled handshake bytes with a synthesized record header.
	synth := make([]byte, 5+len(handshake))
	synth[0] = 22
	synth[1], synth[2] = 3, 1
	binary.BigEndian.PutUint16(synth[3:5], uint16(len(handshake)))
	copy(synth[5:], handshake)
	info, ok := parseClientHello(synth)
	return buffered, info, ok
}

// parseClientHello extracts SNI, ALPN and the client random.
func parseClientHello(b []byte) (clientHelloInfo, bool) {
	var info clientHelloInfo
	if len(b) < 9 || b[0] != 22 || b[5] != 1 {
		return info, false
	}
	hsLen := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	if len(b) < 9+hsLen {
		return info, false
	}
	p := b[9 : 9+hsLen]
	if len(p) < 35 { // legacy version + random + session id length
		return info, false
	}
	copy(info.random[:], p[2:34])
	off := 34
	sidLen := int(p[off])
	off++
	if len(p) < off+sidLen+2 {
		return info, false
	}
	info.sessionID = append([]byte(nil), p[off:off+sidLen]...)
	off += sidLen
	csLen := int(binary.BigEndian.Uint16(p[off:]))
	off += 2
	if len(p) < off+csLen+1 {
		return info, false
	}
	off += csLen
	compLen := int(p[off])
	off++
	if len(p) < off+compLen+2 {
		return info, false
	}
	off += compLen
	extTotal := int(binary.BigEndian.Uint16(p[off:]))
	off += 2
	if len(p) < off+extTotal {
		return info, false
	}
	ext := p[off : off+extTotal]
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext)
		l := int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+l {
			break
		}
		data := ext[4 : 4+l]
		switch typ {
		case 0: // server_name
			if len(data) >= 5 && data[2] == 0 {
				nameLen := int(binary.BigEndian.Uint16(data[3:]))
				if len(data) >= 5+nameLen {
					info.sni = string(data[5 : 5+nameLen])
				}
			}
		case 16: // ALPN
			if len(data) >= 2 {
				list := data[2:]
				for len(list) >= 1 {
					n := int(list[0])
					if len(list) < 1+n {
						break
					}
					info.alpn = append(info.alpn, string(list[1:1+n]))
					list = list[1+n:]
				}
			}
		}
		ext = ext[4+l:]
	}
	return info, true
}

func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	ta, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	return ta.AddrPort(), true
}

// spliceFallback transparently proxies raw bytes to the decoy service without
// resetting the connection or leaking a distinct timing profile.
func (c *TCPCarrier) spliceFallback(conn net.Conn, buffered []byte) {
	c.mu.Lock()
	if c.closed || c.session == nil {
		c.mu.Unlock()
		conn.Close()
		return
	}
	if c.splices == nil {
		c.splices = make(map[net.Conn]struct{})
	}
	c.splices[conn] = struct{}{}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.splices, conn)
		c.mu.Unlock()
		conn.Close()
	}()
	var (
		up  net.Conn
		err error
	)
	switch {
	case c.cfg.FallbackUnix != "":
		up, err = net.DialTimeout("unix", c.cfg.FallbackUnix, 3*time.Second)
	case c.cfg.FallbackAddr.IsValid():
		up, err = net.DialTimeout("tcp", c.cfg.FallbackAddr.String(), 3*time.Second)
	default:
		return
	}
	if err != nil {
		return
	}
	defer up.Close()
	// Probes are short-lived; the deadline makes sure a silent scanner
	// cannot pin this splice (and its FD) forever.
	idle := c.cfg.IdleTimeout
	if idle <= 0 {
		idle = defaultTCPIdleTimeout
	}
	_ = conn.SetDeadline(time.Now().Add(idle))
	_ = up.SetDeadline(time.Now().Add(idle))
	if len(buffered) > 0 {
		if _, err := up.Write(buffered); err != nil {
			return
		}
	}
	go func() {
		_, _ = io.Copy(up, conn)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, up)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// SendTo enqueues one DTL packet for the peer, dialing it first if needed.
// It never blocks: small interactive/control packets go to a separate bounded
// priority queue so bulk transfers cannot evict them via drop-head.
func (c *TCPCarrier) SendTo(pkt []byte, addr netip.AddrPort) error {
	peer, err := c.peerFor(addr)
	if err != nil {
		return err
	}
	buf := append([]byte(nil), pkt...)
	if len(buf) <= tcpPriorityMaxBytes {
		enqueueDropHead(peer.prioQueue, buf)
	} else {
		enqueueDropHead(peer.bulkQueue, buf)
	}
	return nil
}

func (c *TCPCarrier) peerFor(addr netip.AddrPort) (*tcpPeer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if p := c.peers[addr]; p != nil {
		return p, nil
	}
	if c.cfg.Role != "client" {
		return nil, fmt.Errorf("dtl: no TCP session for %s", addr)
	}
	peer, err := c.dialLocked(addr)
	if err != nil {
		return nil, err
	}
	return peer, nil
}

// dialTarget selects the physical TCP destination: a rotated pool entry
// (multi-IP), a fixed DialAddr override, or the logical peer address.
func (c *TCPCarrier) dialTarget(addr netip.AddrPort) netip.AddrPort {
	if c.cfg.Role != "client" {
		return addr
	}
	if len(c.cfg.DialAddrs) > 0 {
		idx := int(c.dialIndex.Load() % uint64(len(c.cfg.DialAddrs)))
		return c.cfg.DialAddrs[idx]
	}
	if c.cfg.DialAddr.IsValid() {
		return c.cfg.DialAddr
	}
	return addr
}

func (c *TCPCarrier) dialLocked(addr netip.AddrPort) (*tcpPeer, error) {
	if c.session == nil {
		return nil, net.ErrClosed
	}
	logical := addr
	// Multi-IP: the logical peer endpoint stays the UDP endpoint; only
	// the TCP dial target is overridden, so WireGuard, the receive path
	// and the UDP failback probe keep using the original address.
	addr = c.dialTarget(addr)
	session := c.session
	d := net.Dialer{Timeout: 5 * time.Second, Control: tcpControl(c.mark)}
	raw, err := d.Dial("tcp", addr.String())
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(128 * 1024)
		_ = tc.SetWriteBuffer(128 * 1024)
	}
	// Use HelloChrome_120 by default instead of HelloChrome_Auto (Chrome 133):
	// Chrome 133's post-quantum X25519MLKEM768 key_share inflates ClientHello
	// to ~1730 B, splitting it across two TCP segments and triggering nDPI
	// 6.1's NDPI_TLS_SUSPICIOUS_EXTENSION. When UTLSProfiles/ALPN are set,
	// apply the configured profile zoo instead.
	var uconn *utls.UConn
	var uerr error
	if c.utlsZoo {
		prof := c.utlsProfiles[int(c.utlsIndex.Add(1)-1)%len(c.utlsProfiles)]
		alpn := c.cfg.ALPN
		if len(alpn) == 0 {
			alpn = []string{"h2", "http/1.1"}
		}
		uconn, uerr = NewUTLSConn(raw, &utls.Config{
			ServerName:         c.cfg.SelfSNI,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			NextProtos:         alpn,
		}, prof, alpn)
		if uerr == nil {
			uerr = uconn.BuildHandshakeState()
		}
	} else {
		uconn = utls.UClient(raw, &utls.Config{
			ServerName:         c.cfg.SelfSNI,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		}, utls.HelloChrome_120)
		uerr = uconn.BuildHandshakeState()
	}
	if uerr != nil {
		raw.Close()
		return nil, uerr
	}
	hello := uconn.HandshakeState.Hello
	sid := make([]byte, 32)
	if _, err := rand.Read(sid[:24]); err != nil {
		raw.Close()
		return nil, err
	}
	var clientRandom [32]byte
	copy(clientRandom[:], hello.Random)
	copy(sid[24:], sessionMAC(epochKey(c.cfg.Engine, time.Now()), c.cfg.SelfSNI, clientRandom, sid[:24]))
	hello.SessionId = sid
	if err := uconn.MarshalClientHello(); err != nil {
		raw.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := uconn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	peer := &tcpPeer{
		carrier:   c,
		session:   session,
		addr:      logical,
		conn:      uconn,
		prioQueue: make(chan []byte, c.cfg.SendQueueSize),
		bulkQueue: make(chan []byte, c.cfg.SendQueueSize),
		done:      make(chan struct{}),
		rng:       newPeerRNG(),
	}
	c.peers[logical] = peer
	c.startPeer(peer)
	return peer, nil
}

// newPeerRNG seeds record padding per peer from the OS entropy source.
func newPeerRNG() *mrand.Rand {
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	return mrand.New(mrand.NewSource(int64(binary.BigEndian.Uint64(seed[:]))))
}

// flushDelay returns a randomized small-batch flush delay (1-6 ms) so record
// boundaries do not form a fixed periodic signature.
func (p *tcpPeer) flushDelay() time.Duration {
	return sampleLognormalDuration(p.rng, time.Millisecond, 12*time.Millisecond)
}

// coalesceTarget returns a heavy-tailed plaintext coalescing target
// (2-32 KiB) per flush epoch, matching variable HTTP/2 DATA burst sizes.
func (p *tcpPeer) coalesceTarget() int {
	return sampleLognormalInt(p.rng, 2048, 32*1024)
}

func (c *TCPCarrier) startPeer(p *tcpPeer) {
	idle := c.cfg.IdleTimeout
	if idle <= 0 {
		idle = defaultTCPIdleTimeout
	}
	go func() { // writer
		var pending []byte
		var timer *time.Timer
		var timerC <-chan time.Time
		coalesceTarget := p.coalesceTarget()
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		flush := func() error {
			if len(pending) == 0 {
				return nil
			}
			if tcpMinRecord > 0 && len(pending) < tcpMinRecord {
				target := tcpMinRecord + p.rng.Intn(tcpRecordJitter)
				pending = appendPaddingFrame(pending, target-len(pending))
			}
			_, err := p.conn.Write(pending)
			if err == nil {
				tcpFramesWritten.Add(1)
			}
			pending = pending[:0]
			return err
		}
		for {
			var pkt []byte
			var flushedByTimer bool
			// Strict priority: always drain small/interactive frames ahead of bulk.
			select {
			case <-p.done:
				return
			case pkt = <-p.prioQueue:
			default:
				select {
				case <-p.done:
					return
				case pkt = <-p.prioQueue:
				case pkt = <-p.bulkQueue:
				case <-timerC:
					flushedByTimer = true
				}
			}
			if flushedByTimer {
				if err := flush(); err != nil {
					p.close()
					return
				}
				timerC = nil
				continue
			}
			pending = appendDTLFrame(pending, pkt)
			if len(pending) >= coalesceTarget {
				if err := flush(); err != nil {
					p.close()
					return
				}
				coalesceTarget = p.coalesceTarget()
				if timer != nil {
					timer.Stop()
					timerC = nil
				}
				continue
			}
			if timerC == nil {
				if timer == nil {
					timer = time.NewTimer(p.flushDelay())
				} else {
					timer.Reset(p.flushDelay())
				}
				timerC = timer.C
			}
		}
	}()
	go func() { // reader
		br := bufio.NewReader(p.conn)
		for {
			// A peer that stopped sending is reaped instead of pinning
			// a goroutine, an FD and a routing entry forever.
			_ = p.conn.SetReadDeadline(time.Now().Add(idle))
			payload, err := readDTLFrame(br)
			if err != nil {
				p.close()
				return
			}
			_ = p.conn.SetReadDeadline(time.Time{})
			select {
			case p.session.recv <- tcpInbound{payload: payload, addr: p.addr}:
			case <-p.session.done:
				return
			default: // device is not keeping up: drop
			}
		}
	}()
}

// appendDTLFrame appends one length-prefixed DTL frame.
func appendDTLFrame(dst, payload []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

// appendPaddingFrame appends a padding frame the reader discards. It keeps
// small records from exposing tiny handshake/keepalive sizes.
func appendPaddingFrame(dst []byte, n int) []byte {
	for n > 0 {
		chunk := n
		if chunk > 0x7fff {
			chunk = 0x7fff
		}
		dst = binary.BigEndian.AppendUint16(dst, uint16(tcpFramePadding|chunk))
		dst = append(dst, make([]byte, chunk)...)
		n -= chunk
	}
	return dst
}

// appendTailRequestFrame appends a zero-length control frame that tells the
// HTTP carrier server the client is about to close its idle session and wants
// a short burst of small tail control records on the existing streams.
func appendTailRequestFrame(dst []byte) []byte {
	return binary.BigEndian.AppendUint16(dst, uint16(tcpFrameTailRequest))
}

func writeDTLFrame(w io.Writer, payload []byte) error {
	if len(payload) > 0xffff {
		return errors.New("dtl: frame too large")
	}
	buf := appendDTLFrame(nil, payload)
	_, err := w.Write(buf)
	if err == nil {
		tcpFramesWritten.Add(1)
	}
	return err
}

// readDTLFrameEvent is readDTLFrame with an out-of-band tail-request signal.
// The boolean reports a zero-length control frame; ordinary padding frames are
// still consumed transparently.
func readDTLFrameEvent(r *bufio.Reader) ([]byte, bool, error) {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, false, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n&tcpFramePadding != 0 {
			if pad := n &^ tcpFramePadding; pad > 0 {
				if _, err := io.CopyN(io.Discard, r, int64(pad)); err != nil {
					return nil, false, err
				}
			}
			continue
		}
		if n&tcpFrameTailRequest != 0 {
			if l := n &^ tcpFrameTailRequest; l > 0 {
				if _, err := io.CopyN(io.Discard, r, int64(l)); err != nil {
					return nil, false, err
				}
			}
			return nil, true, nil
		}
		if n == 0 {
			return nil, false, nil
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, false, err
		}
		tcpFramesRead.Add(1)
		return payload, false, nil
	}
}

func readDTLFrame(r *bufio.Reader) ([]byte, error) {
	for {
		p, tail, err := readDTLFrameEvent(r)
		if err != nil {
			return nil, err
		}
		if tail {
			continue
		}
		return p, nil
	}
}

// enqueueDropHead pushes pkt, dropping the oldest element when full.
func enqueueDropHead(q chan []byte, pkt []byte) {
	for {
		select {
		case q <- pkt:
			return
		default:
		}
		select {
		case <-q:
		default:
		}
	}
}

// Receive returns the next DTL payload from any TCP session.
func (c *TCPCarrier) Receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s == nil {
		return 0, net.ErrClosed
	}
	select {
	case pkt := <-s.recv:
		n := copy(bufs[0], pkt.payload)
		sizes[0] = n
		eps[0] = &Endpoint{AddrPort: pkt.addr}
		return 1, nil
	case <-s.done:
		return 0, net.ErrClosed
	}
}

func (c *TCPCarrier) BatchSize() int { return 1 }

func (c *TCPCarrier) SetMark(mark uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mark = mark
	return nil
}

// Rotate closes current sessions; the next Send redials with a fresh SNI/epoch token.
func (c *TCPCarrier) Rotate() error {
	c.mu.Lock()
	if c.cfg.Role != "client" {
		// Accepted sessions are owned by the remote side; never rotate them.
		c.mu.Unlock()
		return nil
	}
	c.dialIndex.Add(1)
	peers := make([]*tcpPeer, 0, len(c.peers))
	for _, p := range c.peers {
		peers = append(peers, p)
	}
	c.mu.Unlock()
	for _, p := range peers {
		p.close()
	}
	return nil
}

func (c *TCPCarrier) Prepare() error  { return nil }
func (c *TCPCarrier) Activate() error { return c.Rotate() }

func (c *TCPCarrier) Close() error {
	c.mu.Lock()
	s := c.session
	c.session = nil
	ln := c.ln
	c.ln = nil
	peers := c.peers
	c.peers = nil
	splices := c.splices
	c.splices = nil
	c.closed = true
	c.mu.Unlock()
	if s != nil {
		close(s.done)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, p := range peers {
		p.close()
	}
	for conn := range splices {
		_ = conn.Close()
	}
	return nil
}

// selfSignedCert creates an ephemeral ECDSA certificate for the given name.
func selfSignedCert(sni string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
