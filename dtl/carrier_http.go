package dtl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"dementia/conn"
)

const (
	// Default HTTP/HTTPS path set behind Nginx on the main domain.
	defaultHTTPPathStream = "/api/v1/stream"
	defaultHTTPPathEvents = "/events"
	defaultHTTPPathUpload = "/upload"
	defaultHTTPPathWS     = "/ws"

	httpAuthCookie    = "_st"
	httpSessionCookie = "_sid"
	httpTokenPrefix   = "dementia-http-v1"
	httpPollWait      = 500 * time.Millisecond
	httpStreamWait    = 15 * time.Second
)

var defaultHTTPProfiles = []string{"splithttp", "grpc", "poll", "websocket"}

// HTTPCarrierConfig configures the Nginx-first HTTP/HTTPS polymorphic carrier.
type HTTPCarrierConfig struct {
	Role string // "server" listens on ListenUnix; "client" dials DialAddr/DialAddrs
	// SelfSNI is the main site domain terminated by Nginx.
	SelfSNI string
	// ListenUnix is the server-side UNIX socket (for example
	// unix:/run/dementia-http.sock or /run/dementia-http.sock).
	ListenUnix string
	// DialAddr/DialAddrs are the Nginx HTTPS front-end targets on the client.
	DialAddr  netip.AddrPort
	DialAddrs []netip.AddrPort
	// SendQueueSize bounds the per-session priority and bulk queues.
	SendQueueSize int
	IdleTimeout   time.Duration
	// OnPeerClose receives the synthetic server endpoint of a closed HTTP
	// session (used by dualCarrier routing cleanup).
	OnPeerClose func(netip.AddrPort)
	// Engine supplies the shared epoch keys for dynamic request tokens.
	Engine *EpochEngine
	// Profiles is the polymorphic HTTP profile pool (splithttp, grpc, poll,
	// websocket). Empty means all four.
	Profiles []string
	// UTLSProfiles selects the client uTLS ClientHello zoo; UTLSSpecFile is
	// an optional JSON ClientHelloSpec for the "custom" profile.
	UTLSProfiles []string
	UTLSSpecFile string
	// ALPN is offered to Nginx (default ["h2", "http/1.1"]). gRPC filters to
	// h2, WebSocket filters to http/1.1.
	ALPN []string
	// Path overrides (primarily tests).
	PathStream, PathEvents, PathUpload, PathWS string
	// Neutral configurable cookie names (defaults "_sid" / "_st").
	CookieSession, CookieAuth string
	// SessionLifetimeMin/Max enable natural per-connection rotation (lognormal
	// lifetime in [min,max]); zero disables automatic lifetime closure.
	SessionLifetimeMin time.Duration
	SessionLifetimeMax time.Duration
}

type httpSession struct {
	recv chan tcpInbound
	done chan struct{}
}

type httpPeerSession struct {
	carrier   *HTTPCarrier
	id        string
	addr      netip.AddrPort
	outPrio   chan []byte
	outBulk   chan []byte
	done      chan struct{}
	closeOnce sync.Once
	active    atomic.Int32
	lastSeen  atomic.Int64
	cleanup   *time.Timer
}

func (s *httpPeerSession) touch() { s.lastSeen.Store(time.Now().UnixNano()) }

func (s *httpPeerSession) enter() {
	if s.active.Add(1) == 1 && s.cleanup != nil {
		s.cleanup.Stop()
	}
	s.touch()
}

func (s *httpPeerSession) leave() {
	if s.active.Add(-1) <= 0 {
		s.carrier.mu.Lock()
		if s.cleanup == nil {
			s.cleanup = time.AfterFunc(2*time.Second, func() { s.carrier.expireSession(s) })
		} else {
			s.cleanup.Reset(2 * time.Second)
		}
		s.carrier.mu.Unlock()
	}
}

func (s *httpPeerSession) close() {
	s.closeOnce.Do(func() { close(s.done) })
}

// HTTPCarrier implements Carrier over HTTP/HTTPS profiles behind Nginx.
type HTTPCarrier struct {
	cfg    HTTPCarrierConfig
	engine *EpochEngine

	mu       sync.Mutex
	ln       net.Listener
	srv      *http.Server
	session  *httpSession
	sessions map[string]*httpPeerSession
	byAddr   map[netip.AddrPort]*httpPeerSession
	closed   bool

	// client side
	peers        map[netip.AddrPort]*httpClientPeer
	dialIndex    atomic.Uint64
	profileIndex atomic.Uint64
	utlsIndex    atomic.Uint64
	utlsProfiles []UTLSProfile

	mark uint32

	replayMu sync.Mutex
	replay   map[string]time.Time
}

var _ Carrier = (*HTTPCarrier)(nil)

// NewHTTPCarrier creates a new HTTP/HTTPS carrier.
func NewHTTPCarrier(cfg HTTPCarrierConfig) *HTTPCarrier {
	if cfg.SendQueueSize <= 0 {
		cfg.SendQueueSize = 32
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultTCPIdleTimeout
	}
	if cfg.PathStream == "" {
		cfg.PathStream = defaultHTTPPathStream
	}
	if cfg.PathEvents == "" {
		cfg.PathEvents = defaultHTTPPathEvents
	}
	if cfg.PathUpload == "" {
		cfg.PathUpload = defaultHTTPPathUpload
	}
	if cfg.PathWS == "" {
		cfg.PathWS = defaultHTTPPathWS
	}
	if cfg.CookieSession == "" {
		cfg.CookieSession = httpSessionCookie
	}
	if cfg.CookieAuth == "" {
		cfg.CookieAuth = httpAuthCookie
	}
	if len(cfg.Profiles) == 0 {
		cfg.Profiles = append([]string(nil), defaultHTTPProfiles...)
	}
	profiles, err := ParseUTLSProfiles(cfg.UTLSProfiles, cfg.UTLSSpecFile)
	if err != nil {
		profiles = []UTLSProfile{{Name: "chrome_120", ID: utls.HelloChrome_120}}
	}
	if len(cfg.ALPN) == 0 {
		cfg.ALPN = []string{"h2", "http/1.1"}
	}
	cfg.ListenUnix = strings.TrimPrefix(cfg.ListenUnix, "unix:")
	c := &HTTPCarrier{
		cfg:          cfg,
		engine:       cfg.Engine,
		sessions:     make(map[string]*httpPeerSession),
		byAddr:       make(map[netip.AddrPort]*httpPeerSession),
		peers:        make(map[netip.AddrPort]*httpClientPeer),
		utlsProfiles: profiles,
		replay:       make(map[string]time.Time),
	}
	return c
}

// ActiveProfile returns the client-side HTTP profile selected for the next
// dial (diagnostics/tests).
func (c *HTTPCarrier) ActiveProfile() string {
	if len(c.cfg.Profiles) == 0 {
		return ""
	}
	return c.cfg.Profiles[int(c.profileIndex.Load())%len(c.cfg.Profiles)]
}

// RotateOnEpoch reports that the client rotates its HTTP profile on epoch
// boundaries (wired into Bind.noteEpoch).
func (c *HTTPCarrier) RotateOnEpoch() bool { return c.cfg.Role == "client" }

func (c *HTTPCarrier) Open(port uint16) (uint16, error) {
	c.mu.Lock()
	if c.session != nil {
		c.mu.Unlock()
		return 0, conn.ErrBindAlreadyOpen
	}
	c.session = &httpSession{recv: make(chan tcpInbound, 1024), done: make(chan struct{})}
	c.sessions = make(map[string]*httpPeerSession)
	c.byAddr = make(map[netip.AddrPort]*httpPeerSession)
	c.peers = make(map[netip.AddrPort]*httpClientPeer)
	c.closed = false
	c.mu.Unlock()

	if c.cfg.Role != "server" {
		return port, nil
	}
	if c.cfg.ListenUnix == "" {
		c.mu.Lock()
		c.session = nil
		c.mu.Unlock()
		return 0, errors.New("dtl: HTTP carrier server needs unix listen socket")
	}
	path := c.cfg.ListenUnix
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		c.mu.Lock()
		c.session = nil
		c.mu.Unlock()
		return 0, err
	}
	_ = os.Chmod(path, 0o666)
	srv := &http.Server{
		Handler:           c,
		ReadHeaderTimeout: 10 * time.Second,
	}
	c.mu.Lock()
	c.ln = ln
	c.srv = srv
	c.mu.Unlock()
	go func() {
		_ = srv.Serve(ln)
	}()
	return port, nil
}

func (c *HTTPCarrier) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	s := c.session
	c.session = nil
	srv := c.srv
	c.srv = nil
	ln := c.ln
	c.ln = nil
	sessions := c.sessions
	c.sessions = nil
	byAddr := c.byAddr
	c.byAddr = nil
	peers := c.peers
	c.peers = nil
	c.mu.Unlock()
	if s != nil {
		close(s.done)
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if path := c.cfg.ListenUnix; path != "" && c.cfg.Role == "server" {
		_ = os.Remove(path)
	}
	for _, sess := range sessions {
		sess.close()
	}
	_ = byAddr
	for _, p := range peers {
		p.close()
	}
	return nil
}

func (c *HTTPCarrier) SetMark(mark uint32) error {
	c.mu.Lock()
	c.mark = mark
	c.mu.Unlock()
	return nil
}

func (c *HTTPCarrier) BatchSize() int { return 1 }

func (c *HTTPCarrier) Rotate() error {
	if c.cfg.Role != "client" {
		return nil
	}
	c.profileIndex.Add(1)
	c.dialIndex.Add(1)
	c.mu.Lock()
	peers := make([]*httpClientPeer, 0, len(c.peers))
	for _, p := range c.peers {
		peers = append(peers, p)
	}
	c.peers = make(map[netip.AddrPort]*httpClientPeer)
	c.mu.Unlock()
	for _, p := range peers {
		p.close()
	}
	return nil
}

func (c *HTTPCarrier) Prepare() error  { return nil }
func (c *HTTPCarrier) Activate() error { return c.Rotate() }

func (c *HTTPCarrier) Receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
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

func (c *HTTPCarrier) deliver(addr netip.AddrPort, payload []byte, viaServer bool) {
	if len(payload) == 0 {
		return
	}
	if c.cfg.Role == "client" {
		c.mu.Lock()
		p := c.peers[addr]
		c.mu.Unlock()
		if p != nil {
			p.touch()
		}
	}
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s == nil {
		return
	}
	select {
	case s.recv <- tcpInbound{payload: payload, addr: addr}:
	case <-s.done:
	default:
	}
	if viaServer {
		if sess := c.sessionByAddr(addr); sess != nil {
			sess.touch()
		}
	}
}

func (c *HTTPCarrier) deliverFrames(addr netip.AddrPort, data []byte) {
	if len(data) == 0 {
		return
	}
	r := bufio.NewReader(bytes.NewReader(data))
	for {
		p, err := readDTLFrame(r)
		if err != nil {
			return
		}
		if len(p) == 0 {
			continue
		}
		c.deliver(addr, p, c.cfg.Role == "server")
	}
}

// --- authentication ---------------------------------------------------------

func (c *HTTPCarrier) authToken(sid, method, path string) (string, error) {
	if c.engine == nil {
		return "", errors.New("dtl: HTTP carrier has no epoch engine")
	}
	epochID := c.engine.EpochAt(time.Now())
	key := c.engine.Keys(epochID).HeaderKey
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(httpTokenPrefix))
	mac.Write([]byte("|"))
	mac.Write([]byte(sid))
	mac.Write([]byte("|"))
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], epochID)
	mac.Write(eb[:])
	mac.Write([]byte("|"))
	mac.Write(nonce[:])
	mac.Write([]byte("|"))
	mac.Write([]byte(method))
	mac.Write([]byte("|"))
	mac.Write([]byte(path))
	tag := mac.Sum(nil)[:16]
	raw := make([]byte, 32)
	copy(raw[0:8], eb[:])
	copy(raw[8:16], nonce[:])
	copy(raw[16:32], tag)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (c *HTTPCarrier) newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (c *HTTPCarrier) validateToken(sid, method, path, token string) bool {
	if c.engine == nil || len(sid) != 32 {
		return false
	}
	if _, err := hex.DecodeString(sid); err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return false
	}
	epochID := binary.BigEndian.Uint64(raw[0:8])
	nonce := raw[8:16]
	tag := raw[16:32]
	now := time.Now()
	w := c.engine.Window(c.engine.EpochAt(now))
	matched := false
	for _, id := range w {
		if id != epochID {
			continue
		}
		key := c.engine.Keys(id).HeaderKey
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte(httpTokenPrefix))
		mac.Write([]byte("|"))
		mac.Write([]byte(sid))
		mac.Write([]byte("|"))
		var eb [8]byte
		binary.BigEndian.PutUint64(eb[:], epochID)
		mac.Write(eb[:])
		mac.Write([]byte("|"))
		mac.Write(nonce)
		mac.Write([]byte("|"))
		mac.Write([]byte(method))
		mac.Write([]byte("|"))
		mac.Write([]byte(path))
		if hmac.Equal(mac.Sum(nil)[:16], tag) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	replayKey := sid + ":" + hex.EncodeToString(nonce)
	c.replayMu.Lock()
	defer c.replayMu.Unlock()
	if _, seen := c.replay[replayKey]; seen {
		return false
	}
	c.replay[replayKey] = now
	if len(c.replay) > 8192 {
		for k, ts := range c.replay {
			if now.Sub(ts) > 5*time.Minute {
				delete(c.replay, k)
			}
		}
	}
	return true
}

func (c *HTTPCarrier) authenticate(r *http.Request) (string, bool) {
	sidC, err1 := r.Cookie(c.cfg.CookieSession)
	authC, err2 := r.Cookie(c.cfg.CookieAuth)
	if err1 != nil || err2 != nil {
		return "", false
	}
	if !c.validateToken(sidC.Value, r.Method, r.URL.Path, authC.Value) {
		return "", false
	}
	return sidC.Value, true
}

func (c *HTTPCarrier) notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n")
}

// --- server session management ---------------------------------------------

func syntheticAddr(sid string) netip.AddrPort {
	var h uint32 = 2166136261
	for i := 0; i < len(sid); i++ {
		h ^= uint32(sid[i])
		h *= 16777619
	}
	port := uint16(20000 + h%40000)
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

func (c *HTTPCarrier) sessionByAddr(addr netip.AddrPort) *httpPeerSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byAddr[addr]
}

func (c *HTTPCarrier) getOrCreateSession(sid string) *httpPeerSession {
	c.mu.Lock()
	if s := c.sessions[sid]; s != nil {
		c.mu.Unlock()
		return s
	}
	if c.closed || c.session == nil {
		c.mu.Unlock()
		return nil
	}
	addr := syntheticAddr(sid)
	for {
		if _, ok := c.byAddr[addr]; !ok {
			break
		}
		addr = netip.AddrPortFrom(addr.Addr(), addr.Port()+1)
	}
	s := &httpPeerSession{
		carrier: c,
		id:      sid,
		addr:    addr,
		outPrio: make(chan []byte, c.cfg.SendQueueSize),
		outBulk: make(chan []byte, c.cfg.SendQueueSize),
		done:    make(chan struct{}),
	}
	s.touch()
	c.sessions[sid] = s
	c.byAddr[addr] = s
	c.mu.Unlock()
	return s
}

func (c *HTTPCarrier) expireSession(s *httpPeerSession) {
	if s.active.Load() > 0 {
		return
	}
	c.removeSession(s)
}

func (c *HTTPCarrier) removeSession(s *httpPeerSession) {
	c.mu.Lock()
	if c.sessions[s.id] == s {
		delete(c.sessions, s.id)
	}
	if c.byAddr[s.addr] == s {
		delete(c.byAddr, s.addr)
	}
	c.mu.Unlock()
	s.close()
	if fn := c.cfg.OnPeerClose; fn != nil {
		fn(s.addr)
	}
}

func (c *HTTPCarrier) enqueueSession(s *httpPeerSession, pkt []byte) {
	buf := append([]byte(nil), pkt...)
	if len(buf) <= tcpPriorityMaxBytes {
		enqueueDropHead(s.outPrio, buf)
	} else {
		enqueueDropHead(s.outBulk, buf)
	}
}

// popOutbound collects one batch of framed DTL payloads for a downstream
// consumer, waiting up to wait for the first packet.
func (s *httpPeerSession) popOutbound(wait time.Duration, maxBytes int) ([]byte, bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var first []byte
	select {
	case <-s.done:
		return nil, false
	case pkt := <-s.outPrio:
		first = pkt
	case pkt := <-s.outBulk:
		first = pkt
	case <-timer.C:
		return nil, true // timeout, no data
	}
	buf := appendDTLFrame(nil, first)
	count := 1
	for count < 64 && len(buf) < maxBytes {
		select {
		case pkt := <-s.outPrio:
			buf = appendDTLFrame(buf, pkt)
			count++
		case pkt := <-s.outBulk:
			buf = appendDTLFrame(buf, pkt)
			count++
		default:
			return buf, true
		}
	}
	return buf, true
}

// --- HTTP server dispatch ---------------------------------------------------

func (c *HTTPCarrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid, ok := c.authenticate(r)
	if !ok {
		c.notFound(w)
		return
	}
	sess := c.getOrCreateSession(sid)
	if sess == nil {
		c.notFound(w)
		return
	}
	sess.enter()
	defer sess.leave()
	path := r.URL.Path
	switch {
	case path == c.cfg.PathWS:
		if r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c.notFound(w)
			return
		}
		c.handleServerWS(sess, w, r)
	case path == c.cfg.PathStream && r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc"):
		c.handleServerGRPC(sess, w, r)
	case path == c.cfg.PathStream && r.Method == http.MethodGet:
		c.handleServerSSE(sess, w, r)
	case path == c.cfg.PathEvents && r.Method == http.MethodGet:
		if r.URL.Query().Get("mode") == "poll" {
			c.handleServerPollGet(sess, w, r)
		} else {
			c.handleServerSSE(sess, w, r)
		}
	case path == c.cfg.PathUpload && r.Method == http.MethodPost:
		if r.URL.Query().Get("mode") == "poll" {
			c.handleServerPollPost(sess, w, r)
		} else {
			c.handleServerUpload(sess, w, r)
		}
	default:
		c.notFound(w)
	}
}

func enableFullDuplex(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
}

func (c *HTTPCarrier) readBodyFrames(sess *httpPeerSession, body io.Reader) error {
	br := bufio.NewReaderSize(body, 32*1024)
	for {
		p, err := readDTLFrame(br)
		if err != nil {
			return err
		}
		if len(p) > 0 {
			c.deliver(sess.addr, p, true)
		}
	}
}

func (c *HTTPCarrier) handleServerUpload(sess *httpPeerSession, w http.ResponseWriter, r *http.Request) {
	enableFullDuplex(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	_ = c.readBodyFrames(sess, r.Body)
}

func (c *HTTPCarrier) handleServerPollPost(sess *httpPeerSession, w http.ResponseWriter, r *http.Request) {
	_ = c.readBodyFrames(sess, r.Body)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
}

func (c *HTTPCarrier) handleServerPollGet(sess *httpPeerSession, w http.ResponseWriter, r *http.Request) {
	buf, ok := sess.popOutbound(httpPollWait, 64*1024)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	if len(buf) == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(buf)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf)
}

func (c *HTTPCarrier) handleServerSSE(sess *httpPeerSession, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	ctx := r.Context()
	for {
		buf, ok := sess.popOutbound(httpStreamWait, 64*1024)
		if !ok {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-sess.done:
			return
		default:
		}
		if len(buf) == 0 {
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			continue
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", base64.StdEncoding.EncodeToString(buf)); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func writeGRPCMessage(w io.Writer, payload []byte) error {
	var hdr [5]byte
	hdr[0] = 0
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readGRPCMessage(r *bufio.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, errors.New("dtl: compressed gRPC frame unsupported")
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > 4<<20 {
		return nil, errors.New("dtl: gRPC message too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func (c *HTTPCarrier) handleServerGRPC(sess *httpPeerSession, w http.ResponseWriter, r *http.Request) {
	enableFullDuplex(w)
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	ctx := r.Context()
	// Request reader goroutine.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		br := bufio.NewReaderSize(r.Body, 32*1024)
		for {
			msg, err := readGRPCMessage(br)
			if err != nil {
				return
			}
			c.deliverFrames(sess.addr, msg)
		}
	}()
	for {
		buf, ok := sess.popOutbound(httpStreamWait, 64*1024)
		if !ok {
			break
		}
		select {
		case <-ctx.Done():
			goto done
		case <-sess.done:
			goto done
		default:
		}
		if err := writeGRPCMessage(w, buf); err != nil {
			goto done
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
done:
	w.Header().Set("Grpc-Status", "0")
	<-readDone
}

// --- WebSocket framing ------------------------------------------------------

func wsAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func writeWSFrame(w io.Writer, opcode byte, payload []byte, mask bool) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	n := len(payload)
	idx := 2
	if n <= 125 {
		hdr[1] = byte(n)
	} else if n <= 65535 {
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	} else {
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	if mask {
		hdr[1] |= 0x80
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return err
		}
		copy(hdr[idx:idx+4], key[:])
		idx += 4
		out := make([]byte, n)
		for i := range payload {
			out[i] = payload[i] ^ key[i%4]
		}
		if _, err := w.Write(hdr[:idx]); err != nil {
			return err
		}
		_, err := w.Write(out)
		return err
	}
	if _, err := w.Write(hdr[:idx]); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readWSFrame(r *bufio.Reader) (opcode byte, payload []byte, err error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	opcode = h[0] & 0x0f
	masked := h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > 4<<20 {
		return 0, nil, errors.New("dtl: websocket frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func (c *HTTPCarrier) handleServerWS(sess *httpPeerSession, w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		c.notFound(w)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		c.notFound(w)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	br := rw.Reader
	var writeMu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			op, payload, err := readWSFrame(br)
			if err != nil {
				return
			}
			switch op {
			case 0x1, 0x2:
				c.deliverFrames(sess.addr, payload)
			case 0x8:
				return
			case 0x9:
				writeMu.Lock()
				_ = writeWSFrame(conn, 0xA, payload, false)
				writeMu.Unlock()
			}
		}
	}()
	for {
		buf, ok := sess.popOutbound(httpStreamWait, 64*1024)
		if !ok {
			conn.Close()
			<-done
			return
		}
		select {
		case <-r.Context().Done():
			conn.Close()
			<-done
			return
		case <-sess.done:
			conn.Close()
			<-done
			return
		case <-done:
			return
		default:
		}
		if len(buf) == 0 {
			writeMu.Lock()
			err := writeWSFrame(conn, 0x9, []byte("keepalive"), false)
			writeMu.Unlock()
			if err != nil {
				conn.Close()
				<-done
				return
			}
			continue
		}
		writeMu.Lock()
		err := writeWSFrame(conn, 0x2, buf, false)
		writeMu.Unlock()
		if err != nil {
			conn.Close()
			<-done
			return
		}
	}
}

// --- server SendTo / client SendTo ------------------------------------------

func (c *HTTPCarrier) SendTo(pkt []byte, addr netip.AddrPort) error {
	if c.cfg.Role == "server" {
		sess := c.sessionByAddr(addr)
		if sess == nil {
			return fmt.Errorf("dtl: no HTTP session for %s", addr)
		}
		c.enqueueSession(sess, pkt)
		return nil
	}
	peer, err := c.peerFor(addr)
	if err != nil {
		return err
	}
	peer.touch()
	buf := append([]byte(nil), pkt...)
	if len(buf) <= tcpPriorityMaxBytes {
		enqueueDropHead(peer.prioQueue, buf)
	} else {
		enqueueDropHead(peer.bulkQueue, buf)
	}
	return nil
}

// --- client side ------------------------------------------------------------

type httpClientPeer struct {
	carrier      *HTTPCarrier
	addr         netip.AddrPort
	profile      string
	sessionID    string
	prioQueue    chan []byte
	bulkQueue    chan []byte
	done         chan struct{}
	closeOnce    sync.Once
	rng          *mrand.Rand
	cancel       context.CancelFunc
	connMu       sync.Mutex
	transports   []*http.Transport
	conns        map[net.Conn]struct{}
	closed       bool
	wsConn       net.Conn
	wsWin        chan struct{}
	ready        chan error
	lastActivity atomic.Int64
}

func (p *httpClientPeer) touch() { p.lastActivity.Store(time.Now().UnixNano()) }

// watchIdle closes a client HTTP session after it has been idle for the
// sampled window, producing natural short-lived connections between user
// bursts without cutting an active transfer mid-flight. A fresh session is
// dialed by peerFor on the next WireGuard packet.
func (p *httpClientPeer) watchIdle(idle time.Duration) {
	if idle <= 0 {
		return
	}
	for {
		timer := time.NewTimer(idle)
		select {
		case <-p.done:
			timer.Stop()
			return
		case <-timer.C:
		}
		last := time.Unix(0, p.lastActivity.Load())
		if time.Since(last) >= idle {
			p.close()
			return
		}
	}
}

func (p *httpClientPeer) close() {
	p.closeOnce.Do(func() {
		close(p.done)
		if p.cancel != nil {
			p.cancel()
		}
		if p.wsConn != nil {
			_ = p.wsConn.Close()
		}
		p.connMu.Lock()
		p.closed = true
		transports := append([]*http.Transport(nil), p.transports...)
		conns := make([]net.Conn, 0, len(p.conns))
		for c := range p.conns {
			conns = append(conns, c)
		}
		p.conns = nil
		p.connMu.Unlock()
		for _, t := range transports {
			t.CloseIdleConnections()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		p.carrier.mu.Lock()
		if p.carrier.peers[p.addr] == p {
			delete(p.carrier.peers, p.addr)
		}
		p.carrier.mu.Unlock()
	})
}

func (p *httpClientPeer) trackConn(c net.Conn) error {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	if p.conns == nil {
		p.conns = make(map[net.Conn]struct{})
	}
	p.conns[c] = struct{}{}
	return nil
}

func (c *HTTPCarrier) nextUTLSProfile() UTLSProfile {
	if len(c.utlsProfiles) == 0 {
		return UTLSProfile{Name: "chrome_120", ID: utls.HelloChrome_120}
	}
	idx := int(c.utlsIndex.Add(1)-1) % len(c.utlsProfiles)
	return c.utlsProfiles[idx]
}

func (c *HTTPCarrier) alpnForProfile(profile string) []string {
	base := append([]string(nil), c.cfg.ALPN...)
	if len(base) == 0 {
		base = []string{"h2", "http/1.1"}
	}
	has := func(s string) bool {
		for _, v := range base {
			if v == s {
				return true
			}
		}
		return false
	}
	switch profile {
	case "websocket":
		return []string{"http/1.1"}
	case "grpc":
		if has("h2") {
			return []string{"h2"}
		}
		return base
	default:
		return base
	}
}

func (c *HTTPCarrier) dialTargetFor(addr netip.AddrPort) netip.AddrPort {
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

func (c *HTTPCarrier) dialRaw(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, Control: tcpControl(c.mark)}
	raw, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(128 * 1024)
		_ = tc.SetWriteBuffer(128 * 1024)
	}
	return raw, nil
}

func (c *HTTPCarrier) dialUTLS(ctx context.Context, target netip.AddrPort, alpn []string) (*utls.UConn, error) {
	raw, err := c.dialRaw(ctx, target)
	if err != nil {
		return nil, err
	}
	prof := c.nextUTLSProfile()
	cfg := &utls.Config{
		ServerName:         c.cfg.SelfSNI,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		NextProtos:         alpn,
	}
	uconn, err := NewUTLSConn(raw, cfg, prof, alpn)
	if err != nil {
		raw.Close()
		return nil, err
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := uconn.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, err
	}
	return uconn, nil
}

func (c *HTTPCarrier) newTransportForPeer(p *httpClientPeer, alpn []string) *http.Transport {
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			target := c.dialTargetFor(p.addr)
			uconn, err := c.dialUTLS(ctx, target, alpn)
			if err != nil {
				return nil, err
			}
			if err := p.trackConn(uconn); err != nil {
				_ = uconn.Close()
				return nil, err
			}
			return &utlsConnAdapter{uconn}, nil
		},
	}
	p.connMu.Lock()
	if p.closed {
		p.connMu.Unlock()
		tr.CloseIdleConnections()
		return tr
	}
	p.transports = append(p.transports, tr)
	p.connMu.Unlock()
	return tr
}

func (c *HTTPCarrier) cookieHeader(p *httpClientPeer, method, path string) (string, error) {
	tok, err := c.authToken(p.sessionID, method, path)
	if err != nil {
		return "", err
	}
	return c.cfg.CookieSession + "=" + p.sessionID + "; " + c.cfg.CookieAuth + "=" + tok, nil
}

func (c *HTTPCarrier) peerFor(addr netip.AddrPort) (*httpClientPeer, error) {
	c.mu.Lock()
	if c.closed || c.session == nil {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if p := c.peers[addr]; p != nil {
		c.mu.Unlock()
		return p, nil
	}
	if c.cfg.Role != "client" {
		c.mu.Unlock()
		return nil, fmt.Errorf("dtl: no HTTP session for %s", addr)
	}
	c.mu.Unlock()
	profile := c.ActiveProfile()
	if profile == "" {
		profile = "splithttp"
	}
	sid, err := c.newSessionID()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &httpClientPeer{
		carrier:   c,
		addr:      addr,
		profile:   profile,
		sessionID: sid,
		prioQueue: make(chan []byte, c.cfg.SendQueueSize),
		bulkQueue: make(chan []byte, c.cfg.SendQueueSize),
		done:      make(chan struct{}),
		rng:       newPeerRNG(),
		cancel:    cancel,
		ready:     make(chan error, 1),
	}
	c.mu.Lock()
	if existing := c.peers[addr]; existing != nil {
		c.mu.Unlock()
		cancel()
		return existing, nil
	}
	c.peers[addr] = p
	p.touch()
	c.mu.Unlock()
	if idle := p.sampleLifetime(); idle > 0 {
		go p.watchIdle(idle)
	}
	switch profile {
	case "splithttp":
		go c.runSplitHTTP(ctx, p)
	case "grpc":
		go c.runGRPC(ctx, p)
	case "poll":
		go c.runPoll(ctx, p)
	case "websocket":
		if err := c.startWebSocket(ctx, p); err != nil {
			p.ready <- err
			p.close()
			return nil, err
		}
	default:
		p.close()
		return nil, fmt.Errorf("dtl: unknown HTTP profile %q", profile)
	}
	// Wait briefly for the upstream leg to establish; this surfaces dial and
	// auth failures to Bind.Send instead of silently dropping packets.
	select {
	case err := <-p.ready:
		if err != nil {
			p.close()
			return nil, err
		}
	case <-time.After(6 * time.Second):
		// Polling profiles may not have sent a request yet; not fatal.
		if profile != "poll" {
			// keep going: the writer will report errors and close the peer
		}
	}
	return p, nil
}

// flushDelay returns a randomized small-batch flush delay for HTTP profiles.
func (p *httpClientPeer) flushDelay() time.Duration {
	return sampleLognormalDuration(p.rng, time.Millisecond, 12*time.Millisecond)
}

// coalesceTarget returns a heavy-tailed plaintext coalescing target per flush
// (2-32 KiB), widening bursts while keeping A5-style variability.
func (p *httpClientPeer) coalesceTarget() int {
	return sampleLognormalInt(p.rng, 2048, 32*1024)
}

// sampleLifetime returns a lognormal connection lifetime in the configured
// range; zero means automatic lifetime rotation is disabled.
func (p *httpClientPeer) sampleLifetime() time.Duration {
	lo := p.carrier.cfg.SessionLifetimeMin
	hi := p.carrier.cfg.SessionLifetimeMax
	if lo <= 0 || hi <= 0 {
		return 0
	}
	return sampleLognormalDuration(p.rng, lo, hi)
}

func (p *httpClientPeer) nextBatch(wait time.Duration, maxBytes int, pad bool) ([]byte, bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var first []byte
	select {
	case <-p.done:
		return nil, false
	case pkt := <-p.prioQueue:
		first = pkt
	case pkt := <-p.bulkQueue:
		first = pkt
	case <-timer.C:
		return nil, true
	}
	buf := appendDTLFrame(nil, first)
	count := 1
	// Drain immediately available frames (priority first).
	for count < 64 && len(buf) < maxBytes {
		select {
		case pkt := <-p.prioQueue:
			buf = appendDTLFrame(buf, pkt)
			count++
		case pkt := <-p.bulkQueue:
			buf = appendDTLFrame(buf, pkt)
			count++
		default:
			goto flush
		}
	}
flush:
	if pad && tcpMinRecord > 0 && len(buf) < tcpMinRecord {
		target := tcpMinRecord + p.rng.Intn(tcpRecordJitter)
		buf = appendPaddingFrame(buf, target-len(buf))
	}
	return buf, true
}

func (c *HTTPCarrier) makeURL(p *httpClientPeer, path string) string {
	host := c.cfg.SelfSNI
	if host == "" {
		host = p.addr.Addr().String()
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return "https://" + host + path
}

func (c *HTTPCarrier) newPeerClient(p *httpClientPeer, profile string) (*http.Client, *http.Transport) {
	alpn := c.alpnForProfile(profile)
	tr := c.newTransportForPeer(p, alpn)
	return &http.Client{Transport: tr}, tr
}

func (c *HTTPCarrier) runSplitHTTP(ctx context.Context, p *httpClientPeer) {
	client, _ := c.newPeerClient(p, "splithttp")
	// Downstream SSE GET.
	go func() {
		cookie, err := c.cookieHeader(p, http.MethodGet, c.cfg.PathStream)
		if err != nil {
			p.close()
			return
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.makeURL(p, c.cfg.PathStream), nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Cookie", cookie)
		resp, err := client.Do(req)
		if err != nil {
			p.close()
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			p.close()
			return
		}
		br := bufio.NewReaderSize(resp.Body, 64*1024)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				p.close()
				return
			}
			if strings.HasPrefix(line, "data: ") {
				enc := strings.TrimSpace(strings.TrimPrefix(line, "data: "))
				raw, err := base64.StdEncoding.DecodeString(enc)
				if err != nil {
					continue
				}
				c.deliverFrames(p.addr, raw)
			}
		}
	}()
	// Upstream streaming POST.
	pr, pw := io.Pipe()
	cookie, err := c.cookieHeader(p, http.MethodPost, c.cfg.PathUpload)
	if err != nil {
		p.ready <- err
		p.close()
		return
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.makeURL(p, c.cfg.PathUpload), pr)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cookie", cookie)
	respCh := make(chan error, 1)
	go func() {
		resp, err := client.Do(req)
		if err != nil {
			respCh <- err
			return
		}
		respCh <- nil
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		p.close()
	}()
	select {
	case err := <-respCh:
		if err != nil {
			p.ready <- err
			p.close()
			return
		}
		p.ready <- nil
	case <-ctx.Done():
		p.ready <- ctx.Err()
		return
	case <-time.After(5 * time.Second):
		p.ready <- nil
	}
	// Writer loop feeds the pipe.
	var pending []byte
	var timer *time.Timer
	var timerC <-chan time.Time
	coalesceTarget := p.coalesceTarget()
	flush := func() bool {
		if len(pending) == 0 {
			return true
		}
		if _, err := pw.Write(pending); err != nil {
			p.close()
			return false
		}
		pending = pending[:0]
		return true
	}
	for {
		select {
		case <-p.done:
			_ = pw.Close()
			return
		case <-ctx.Done():
			_ = pw.Close()
			return
		case pkt := <-p.prioQueue:
			pending = appendDTLFrame(pending, pkt)
		case pkt := <-p.bulkQueue:
			pending = appendDTLFrame(pending, pkt)
		case <-timerC:
			timerC = nil
			if !flush() {
				return
			}
			continue
		}
		if len(pending) >= coalesceTarget {
			if !flush() {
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
}

func (c *HTTPCarrier) runPoll(ctx context.Context, p *httpClientPeer) {
	client, _ := c.newPeerClient(p, "poll")
	p.ready <- nil
	// Upstream loop: batch queued frames and POST them.
	go func() {
		for {
			buf, ok := p.nextBatch(p.flushDelay(), p.coalesceTarget(), false)
			if !ok {
				return
			}
			if len(buf) == 0 {
				continue
			}
			path := c.cfg.PathUpload + "?mode=poll"
			cookie, err := c.cookieHeader(p, http.MethodPost, c.cfg.PathUpload)
			if err != nil {
				p.close()
				return
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.makeURL(p, path), bytes.NewReader(buf))
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Cookie", cookie)
			resp, err := client.Do(req)
			if err != nil {
				p.close()
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	// Downstream polling loop.
	go func() {
		for {
			select {
			case <-p.done:
				return
			case <-ctx.Done():
				return
			default:
			}
			path := c.cfg.PathEvents + "?mode=poll"
			cookie, err := c.cookieHeader(p, http.MethodGet, c.cfg.PathEvents)
			if err != nil {
				p.close()
				return
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.makeURL(p, path), nil)
			req.Header.Set("Cache-Control", "no-cache")
			req.Header.Set("Cookie", cookie)
			resp, err := client.Do(req)
			if err != nil {
				p.close()
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				p.close()
				return
			}
			if len(body) > 0 {
				c.deliverFrames(p.addr, body)
			}
		}
	}()
}

func (c *HTTPCarrier) runGRPC(ctx context.Context, p *httpClientPeer) {
	client, _ := c.newPeerClient(p, "grpc")
	pr, pw := io.Pipe()
	cookie, err := c.cookieHeader(p, http.MethodPost, c.cfg.PathStream)
	if err != nil {
		p.ready <- err
		p.close()
		return
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.makeURL(p, c.cfg.PathStream), pr)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("grpc-accept-encoding", "identity")
	req.Header.Set("Cookie", cookie)
	respCh := make(chan error, 1)
	go func() {
		resp, err := client.Do(req)
		if err != nil {
			respCh <- err
			return
		}
		respCh <- nil
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			p.close()
			return
		}
		br := bufio.NewReaderSize(resp.Body, 64*1024)
		for {
			msg, err := readGRPCMessage(br)
			if err != nil {
				p.close()
				return
			}
			c.deliverFrames(p.addr, msg)
		}
	}()
	select {
	case err := <-respCh:
		if err != nil {
			p.ready <- err
			p.close()
			return
		}
		p.ready <- nil
	case <-ctx.Done():
		p.ready <- ctx.Err()
		return
	case <-time.After(5 * time.Second):
		p.ready <- nil
	}
	var pending []byte
	var timer *time.Timer
	var timerC <-chan time.Time
	coalesceTarget := p.coalesceTarget()
	flush := func() bool {
		if len(pending) == 0 {
			return true
		}
		var msg []byte
		msg = append(msg, 0)
		msg = binary.BigEndian.AppendUint32(msg, uint32(len(pending)))
		msg = append(msg, pending...)
		if _, err := pw.Write(msg); err != nil {
			p.close()
			return false
		}
		pending = pending[:0]
		return true
	}
	for {
		select {
		case <-p.done:
			_ = pw.Close()
			return
		case <-ctx.Done():
			_ = pw.Close()
			return
		case pkt := <-p.prioQueue:
			pending = appendDTLFrame(pending, pkt)
		case pkt := <-p.bulkQueue:
			pending = appendDTLFrame(pending, pkt)
		case <-timerC:
			timerC = nil
			if !flush() {
				return
			}
			continue
		}
		if len(pending) >= coalesceTarget {
			if !flush() {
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
}

func (c *HTTPCarrier) startWebSocket(ctx context.Context, p *httpClientPeer) error {
	alpn := c.alpnForProfile("websocket")
	target := c.dialTargetFor(p.addr)
	uconn, err := c.dialUTLS(ctx, target, alpn)
	if err != nil {
		return err
	}
	// HTTP/1.1 upgrade handshake over the uTLS connection.
	cookie, err := c.cookieHeader(p, http.MethodGet, c.cfg.PathWS)
	if err != nil {
		uconn.Close()
		return err
	}
	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		uconn.Close()
		return err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes[:])
	host := c.cfg.SelfSNI
	if host == "" {
		host = target.Addr().String()
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nCookie: %s\r\n\r\n", c.cfg.PathWS, host, key, cookie)
	if _, err := uconn.Write([]byte(req)); err != nil {
		uconn.Close()
		return err
	}
	br := bufio.NewReaderSize(uconn, 64*1024)
	status, err := br.ReadString('\n')
	if err != nil {
		uconn.Close()
		return err
	}
	if !strings.Contains(status, " 101 ") {
		uconn.Close()
		return fmt.Errorf("dtl: websocket upgrade failed: %s", strings.TrimSpace(status))
	}
	foundAccept := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			uconn.Close()
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:") {
			val := strings.TrimSpace(line[len("sec-websocket-accept:"):])
			if val == wsAccept(key) {
				foundAccept = true
			}
		}
	}
	if !foundAccept {
		uconn.Close()
		return errors.New("dtl: invalid Sec-WebSocket-Accept")
	}
	p.wsConn = uconn
	var writeMu sync.Mutex
	p.ready <- nil
	// Reader.
	go func() {
		defer p.close()
		for {
			op, payload, err := readWSFrame(br)
			if err != nil {
				return
			}
			switch op {
			case 0x1, 0x2:
				c.deliverFrames(p.addr, payload)
			case 0x8:
				return
			case 0x9:
				writeMu.Lock()
				_ = writeWSFrame(uconn, 0xA, payload, true)
				writeMu.Unlock()
			}
		}
	}()
	// Writer.
	go func() {
		defer p.close()
		for {
			buf, ok := p.nextBatch(p.flushDelay(), p.coalesceTarget(), false)
			if !ok {
				return
			}
			if len(buf) == 0 {
				continue
			}
			writeMu.Lock()
			err := writeWSFrame(uconn, 0x2, buf, true)
			writeMu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return nil
}

// streamListenConfigured reports whether the server side of the stream
// fallback has a listener configured (standalone TCP or Nginx UNIX socket).
func streamListenConfigured(tf TCPFallbackConfig) bool {
	if tf.ListenAddr.IsValid() {
		return true
	}
	return tf.ListenUnix != "" && tf.ListenUnix != "unix:"
}

func (tf TCPFallbackConfig) isNginxMode() bool {
	m := strings.ToLower(strings.TrimSpace(tf.Mode))
	return m == "nginx" || m == "http"
}

func newStreamCarrier(cfg *BindConfig, engine *EpochEngine, role string, onClose func(netip.AddrPort)) Carrier {
	tf := cfg.TCPFallback
	if tf.isNginxMode() {
		return NewHTTPCarrier(HTTPCarrierConfig{
			Role:               role,
			SelfSNI:            tf.SelfSNI,
			ListenUnix:         tf.ListenUnix,
			DialAddr:           tf.RemoteAddr,
			DialAddrs:          cfg.tcpDialAddrs(),
			SendQueueSize:      tf.SendQueueSize,
			IdleTimeout:        tf.IdleTimeout,
			OnPeerClose:        onClose,
			Engine:             engine,
			Profiles:           tf.HTTPProfiles,
			UTLSProfiles:       tf.UTLSProfiles,
			UTLSSpecFile:       tf.UTLSSpecFile,
			ALPN:               tf.ALPN,
			CookieSession:      tf.CookieSession,
			CookieAuth:         tf.CookieAuth,
			PathStream:         tf.PathStream,
			PathEvents:         tf.PathEvents,
			PathUpload:         tf.PathUpload,
			PathWS:             tf.PathWS,
			SessionLifetimeMin: tf.SessionLifetimeMin,
			SessionLifetimeMax: tf.SessionLifetimeMax,
		})
	}
	return NewTCPCarrier(TCPCarrierConfig{
		Role:          role,
		SelfSNI:       tf.SelfSNI,
		ListenAddr:    tf.ListenAddr,
		FallbackAddr:  tf.FallbackAddr,
		FallbackUnix:  tf.FallbackUnix,
		SendQueueSize: tf.SendQueueSize,
		IdleTimeout:   tf.IdleTimeout,
		OnPeerClose:   onClose,
		DialAddr:      tf.RemoteAddr,
		DialAddrs:     cfg.tcpDialAddrs(),
		Engine:        engine,
		UTLSProfiles:  tf.UTLSProfiles,
		UTLSSpecFile:  tf.UTLSSpecFile,
		ALPN:          tf.ALPN,
	})
}
