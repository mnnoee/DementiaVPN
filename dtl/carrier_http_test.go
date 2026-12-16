package dtl

import (
	"context"
	"crypto/tls"
	"fmt"
	utls "github.com/refraction-networking/utls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dementia/conn"
)

func newTestHTTPFront(t *testing.T, sock string) (netip.AddrPort, func()) {
	t.Helper()
	target := &url.URL{Scheme: "http", Host: "unix"}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	proxy.Transport = &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	orig := proxy.Director
	proxy.Director = func(r *http.Request) {
		orig(r)
		r.Host = "unix"
	}
	srv := httptest.NewUnstartedServer(proxy)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	addr, err := netip.ParseAddrPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("bad listener addr: %v", err)
	}
	return addr, srv.Close
}

func startHTTPTestCarrier(t *testing.T, profile string) (*HTTPCarrier, *HTTPCarrier, netip.AddrPort, func()) {
	t.Helper()
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role:          "server",
		SelfSNI:       "vpn.test.lab",
		ListenUnix:    sock,
		SendQueueSize: 64,
		Engine:        engine,
		Profiles:      []string{profile},
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	front, stopFront := newTestHTTPFront(t, sock)
	cli := NewHTTPCarrier(HTTPCarrierConfig{
		Role:          "client",
		SelfSNI:       "vpn.test.lab",
		DialAddr:      front,
		SendQueueSize: 64,
		Engine:        engine,
		Profiles:      []string{profile},
		UTLSProfiles:  []string{"chrome_120"},
	})
	if _, err := cli.Open(0); err != nil {
		stopFront()
		srv.Close()
		t.Fatal(err)
	}
	cleanup := func() {
		_ = cli.Close()
		stopFront()
		_ = srv.Close()
	}
	return srv, cli, front, cleanup
}

func recvHTTP(t *testing.T, c Carrier, timeout time.Duration) ([]byte, *Endpoint) {
	t.Helper()
	type res struct {
		payload []byte
		ep      *Endpoint
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		n, err := c.Receive([][]byte{buf}, sizes, eps)
		if err != nil || n == 0 || sizes[0] == 0 {
			ch <- res{}
			return
		}
		ep, _ := eps[0].(*Endpoint)
		ch <- res{payload: append([]byte(nil), buf[:sizes[0]]...), ep: ep}
	}()
	select {
	case r := <-ch:
		if r.payload == nil {
			t.Fatal("HTTP carrier returned no payload")
		}
		return r.payload, r.ep
	case <-time.After(timeout):
		t.Fatal("timeout waiting for HTTP carrier data")
		return nil, nil
	}
}

func TestHTTPCarrierProfilesRoundTrip(t *testing.T) {
	for _, profile := range []string{"splithttp", "grpc", "poll", "websocket"} {
		t.Run(profile, func(t *testing.T) {
			srv, cli, _, cleanup := startHTTPTestCarrier(t, profile)
			defer cleanup()
			logical := netip.MustParseAddrPort("203.0.113.10:443")
			want := []byte("hello from " + profile)
			start := time.Now()
			if err := cli.SendTo(want, logical); err != nil {
				t.Fatalf("client SendTo: %v", err)
			}
			got, ep := recvHTTP(t, srv, 8*time.Second)
			if string(got) != string(want) {
				t.Fatalf("server got %q want %q", got, want)
			}
			reply := []byte("reply from " + profile)
			if err := srv.SendTo(reply, ep.AddrPort); err != nil {
				t.Fatalf("server SendTo: %v", err)
			}
			g2, _ := recvHTTP(t, cli, 8*time.Second)
			if string(g2) != string(reply) {
				t.Fatalf("client got %q want %q", g2, reply)
			}
			// Bulk-ish sequence in both directions.
			for i := 0; i < 5; i++ {
				msg := []byte(fmt.Sprintf("bulk-%s-%d", profile, i))
				if err := cli.SendTo(msg, logical); err != nil {
					t.Fatal(err)
				}
				if got, _ := recvHTTP(t, srv, 8*time.Second); string(got) != string(msg) {
					t.Fatalf("bulk %d server got %q", i, got)
				}
			}
			t.Logf("%s first round trip %v", profile, time.Since(start))
		})
	}
}

func TestHTTPCarrierUnauthorized404(t *testing.T) {
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", ListenUnix: sock, Engine: engine,
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	front, stop := newTestHTTPFront(t, sock)
	defer stop()
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
	for _, path := range []string{"/api/v1/stream", "/events", "/ws"} {
		resp, err := client.Get("https://" + front.String() + path)
		// Host header isn't the self-SNI; TLS client dials IP, SNI empty; still
		// the test front forwards to our handler.
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestHTTPCarrierAuthReplayRejected(t *testing.T) {
	engine := newTCPEngine()
	c := NewHTTPCarrier(HTTPCarrierConfig{Role: "server", Engine: engine})
	sid, err := c.newSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := c.authToken(sid, "GET", "/api/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	if !c.validateToken(sid, "GET", "/api/v1/stream", tok) {
		t.Fatal("fresh token rejected")
	}
	if c.validateToken(sid, "GET", "/api/v1/stream", tok) {
		t.Fatal("replayed token accepted")
	}
	if c.validateToken(sid, "POST", "/api/v1/stream", tok) {
		t.Fatal("token reused for different method accepted")
	}
	if c.validateToken(sid, "GET", "/api/v1/stream", "bogus") {
		t.Fatal("bogus token accepted")
	}
}

func TestParseUTLSProfiles(t *testing.T) {
	profiles, err := ParseUTLSProfiles([]string{"chrome_120", "firefox_120", "safari_16", "edge_106"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 4 {
		t.Fatalf("got %d profiles", len(profiles))
	}
	if _, err := ParseUTLSProfiles([]string{"nope"}, ""); err == nil {
		t.Fatal("unknown profile accepted")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "spec.json")
	// Minimal hand-written spec using uTLS JSON extension names.
	spec := `{"cipher_suites":["TLS_AES_128_GCM_SHA256"],"compression_methods":["NULL"],"extensions":[{"name":"GREASE"},{"name":"server_name"},{"name":"application_layer_protocol_negotiation","protocol_name_list":["h2","http/1.1"]}]}`
	if err := os.WriteFile(path, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	profiles, err = ParseUTLSProfiles([]string{"custom"}, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].Name != "custom" || len(profiles[0].SpecJSON) == 0 {
		t.Fatalf("custom profile not loaded: %+v", profiles)
	}
}

func TestHTTPCarrierRotateChangeProfile(t *testing.T) {
	c := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab",
		Engine:   newTCPEngine(),
		Profiles: []string{"splithttp", "grpc", "poll", "websocket"},
	})
	if c.ActiveProfile() != "splithttp" {
		t.Fatalf("initial profile %q", c.ActiveProfile())
	}
	want := []string{"grpc", "poll", "websocket", "splithttp"}
	for _, w := range want {
		if err := c.Rotate(); err != nil {
			t.Fatal(err)
		}
		if got := c.ActiveProfile(); got != w {
			t.Fatalf("profile after rotate = %q, want %q", got, w)
		}
	}
	var _ sync.Mutex
}

func TestBindNginxFirstHTTPCarrierAndProfileSwitch(t *testing.T) {
	engineSecret := testSecret()
	// Start the HTTP carrier server behind a TLS front proxy (test Nginx).
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srvCfg := testBindConfig()
	srvCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		Mode:          "nginx",
		SelfSNI:       "vpn.test.lab",
		ListenUnix:    sock,
		SendQueueSize: 64,
	}
	srv := NewBind(engineSecret, srvCfg)
	port := openTestBind(t, srv)
	front, stopFront := newTestHTTPFront(t, sock)
	defer stopFront()

	cliCfg := testBindConfig()
	cliCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	cliCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		Force:         true,
		Mode:          "nginx",
		SelfSNI:       "vpn.test.lab",
		RemoteAddr:    front,
		SendQueueSize: 64,
		UTLSProfiles:  []string{"chrome_120", "firefox_120"},
		ALPN:          []string{"h2", "http/1.1"},
		HTTPProfiles:  []string{"splithttp", "grpc", "poll", "websocket"},
	}
	cli := NewBind(engineSecret, cliCfg)
	openTestBind(t, cli)
	httpCli, ok := cli.getCarrier().(*HTTPCarrier)
	if !ok {
		t.Fatalf("client carrier = %T, want *HTTPCarrier", cli.getCarrier())
	}
	serverAddr := &Endpoint{AddrPort: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}
	// Exercise each HTTP profile by rotating the carrier between sends.
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		prof := httpCli.ActiveProfile()
		seen[prof] = true
		msg := []byte(fmt.Sprintf("nginx-%s-%d", prof, i))
		if err := cli.Send([][]byte{msg}, serverAddr); err != nil {
			t.Fatalf("%s Send: %v", prof, err)
		}
		got, srvEP := receivePayloadFrom(t, srv.receive)
		if string(got) != string(msg) {
			t.Fatalf("%s server got %q want %q", prof, got, msg)
		}
		reply := []byte(fmt.Sprintf("reply-%s-%d", prof, i))
		if err := srv.Send([][]byte{reply}, srvEP); err != nil {
			t.Fatalf("%s server Send: %v", prof, err)
		}
		if got := receivePayload(t, cli.receive); string(got) != string(reply) {
			t.Fatalf("%s client got %q want %q", prof, got, reply)
		}
		if err := httpCli.Rotate(); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 4 {
		t.Fatalf("profile rotation did not cover all 4 profiles: %v", seen)
	}
	if !cli.usingTCP() || !srv.carrierHasTCP() {
		t.Fatal("Bind did not recognize HTTP carrier as TCP/stream transport")
	}
}

func TestHTTPCarrierCustomUTLSSpecRoundTrip(t *testing.T) {
	specPath := filepath.Join("testdata", "utls-chrome102.json")
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", ListenUnix: sock, Engine: engine,
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	front, stop := newTestHTTPFront(t, sock)
	defer stop()
	cli := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", DialAddr: front, Engine: engine,
		Profiles: []string{"splithttp"}, UTLSProfiles: []string{"custom"}, UTLSSpecFile: specPath,
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.SendTo([]byte("custom-spec"), netip.MustParseAddrPort("203.0.113.1:443")); err != nil {
		t.Fatal(err)
	}
	got, ep := recvHTTP(t, srv, 8*time.Second)
	if string(got) != "custom-spec" {
		t.Fatalf("server got %q", got)
	}
	if err := srv.SendTo([]byte("custom-reply"), ep.AddrPort); err != nil {
		t.Fatal(err)
	}
	if got, _ := recvHTTP(t, cli, 8*time.Second); string(got) != "custom-reply" {
		t.Fatalf("client got %q", got)
	}
}

func TestHTTPCarrierPQHybridProfileRoundTrip(t *testing.T) {
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", ListenUnix: sock, Engine: engine,
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	front, stop := newTestHTTPFront(t, sock)
	defer stop()
	cli := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", DialAddr: front, Engine: engine,
		Profiles: []string{"splithttp"}, UTLSProfiles: []string{"pq_hybrid"},
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.SendTo([]byte("pq-hello"), netip.MustParseAddrPort("203.0.113.1:443")); err != nil {
		t.Fatal(err)
	}
	got, ep := recvHTTP(t, srv, 8*time.Second)
	if string(got) != "pq-hello" {
		t.Fatalf("server got %q", got)
	}
	if err := srv.SendTo([]byte("pq-reply"), ep.AddrPort); err != nil {
		t.Fatal(err)
	}
	if got, _ := recvHTTP(t, cli, 8*time.Second); string(got) != "pq-reply" {
		t.Fatalf("client got %q", got)
	}
}

func TestPQHybridClientHelloLength(t *testing.T) {
	profiles, err := ParseUTLSProfiles([]string{"pq_hybrid"}, "")
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := c1.Read(buf); err != nil {
				return
			}
		}
	}()
	u, err := NewUTLSConn(c2, &utls.Config{ServerName: "vpn.test.lab", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}, profiles[0], []string{"h2", "http/1.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if err := u.MarshalClientHello(); err != nil {
		t.Fatal(err)
	}
	if n := len(u.HandshakeState.Hello.Raw) + 5; n > 1460 {
		t.Fatalf("PQ hybrid TLS record %d bytes exceeds one TCP segment", n)
	} else {
		t.Logf("PQ hybrid TLS record = %d bytes", n)
	}
}

func TestHTTPCarrierDefaultNeutralCookies(t *testing.T) {
	c := NewHTTPCarrier(HTTPCarrierConfig{Role: "server", Engine: newTCPEngine()})
	if c.cfg.CookieSession != "_sid" || c.cfg.CookieAuth != "_st" {
		t.Fatalf("unexpected default cookies: %q %q", c.cfg.CookieSession, c.cfg.CookieAuth)
	}
}

func TestHTTPCarrierCustomCookiesAndPathsRoundTrip(t *testing.T) {
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", ListenUnix: sock, Engine: engine,
		Profiles:      []string{"splithttp"},
		CookieSession: "_id", CookieAuth: "_tk",
		PathStream: "/p/s", PathEvents: "/p/e", PathUpload: "/p/u", PathWS: "/p/w",
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	front, stopFront := newTestHTTPFront(t, sock)
	cli := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", DialAddr: front, Engine: engine,
		Profiles:      []string{"splithttp"},
		UTLSProfiles:  []string{"chrome_120"},
		CookieSession: "_id", CookieAuth: "_tk",
		PathStream: "/p/s", PathEvents: "/p/e", PathUpload: "/p/u", PathWS: "/p/w",
	})
	if _, err := cli.Open(0); err != nil {
		stopFront()
		_ = srv.Close()
		t.Fatal(err)
	}
	defer func() { _ = cli.Close(); stopFront(); _ = srv.Close() }()
	logical := netip.MustParseAddrPort("203.0.113.10:443")
	if err := cli.SendTo([]byte("custom-path-hello"), logical); err != nil {
		t.Fatal(err)
	}
	got, _ := recvHTTP(t, srv, 8*time.Second)
	if string(got) != "custom-path-hello" {
		t.Fatalf("server got %q", got)
	}
	// Unauthenticated requests to old default path are still 404.
	hc := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
	}}
	resp, err := hc.Get("https://" + front.String() + "/api/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("old path status = %d, want 404", resp.StatusCode)
	}
}

func TestHTTPSessionLifetimeAndChunkDistribution(t *testing.T) {
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", ListenUnix: sock, Engine: engine,
		Profiles: []string{"splithttp"},
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	front, stopFront := newTestHTTPFront(t, sock)
	cli := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", DialAddr: front, Engine: engine,
		Profiles: []string{"splithttp"}, UTLSProfiles: []string{"chrome_120"},
		SessionLifetimeMin: 20 * time.Millisecond,
		SessionLifetimeMax: 300 * time.Millisecond,
	})
	if _, err := cli.Open(0); err != nil {
		stopFront()
		_ = srv.Close()
		t.Fatal(err)
	}
	defer func() { _ = cli.Close(); stopFront(); _ = srv.Close() }()
	p := &httpClientPeer{carrier: cli, rng: newPeerRNG()}
	short, long := 0, 0
	for i := 0; i < 200; i++ {
		life := p.sampleLifetime()
		if life < 20*time.Millisecond || life > 300*time.Millisecond {
			t.Fatalf("lifetime %v out of range", life)
		}
		if life < 60*time.Millisecond {
			short++
		}
		if life > 180*time.Millisecond {
			long++
		}
	}
	if short == 0 || long == 0 {
		t.Fatalf("lifetime not heavy-tailed: short=%d long=%d", short, long)
	}
	for i := 0; i < 200; i++ {
		ct := p.coalesceTarget()
		if ct < 4096 || ct > 32*1024 {
			t.Fatalf("coalesce target %d out of range", ct)
		}
		fd := p.flushDelay()
		if fd < 2*time.Millisecond || fd > 18*time.Millisecond {
			t.Fatalf("flush delay %v out of range", fd)
		}
	}
	// The carrier still exchanges data with lifetime rotation enabled.
	logical := netip.MustParseAddrPort("203.0.113.10:443")
	for i := 0; i < 3; i++ {
		msg := []byte(fmt.Sprintf("life-%d", i))
		if err := cli.SendTo(msg, logical); err != nil {
			t.Fatal(err)
		}
		got, _ := recvHTTP(t, srv, 8*time.Second)
		if string(got) != string(msg) {
			t.Fatalf("got %q want %q", got, msg)
		}
	}
}

type resetTrackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *resetTrackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.conns = append(l.conns, c)
	l.mu.Unlock()
	return c, nil
}

func (l *resetTrackingListener) resetAll() {
	l.mu.Lock()
	conns := append([]net.Conn(nil), l.conns...)
	l.conns = nil
	l.mu.Unlock()
	for _, c := range conns {
		raw := c
		for {
			unwrapper, ok := raw.(interface{ Unwrap() net.Conn })
			if !ok {
				break
			}
			raw = unwrapper.Unwrap()
		}
		if tc, ok := raw.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
		_ = raw.Close()
	}
}

func newResettableHTTPFront(t *testing.T, sock string) (netip.AddrPort, *resetTrackingListener, func()) {
	t.Helper()
	target := &url.URL{Scheme: "http", Host: "unix"}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	proxy.Transport = &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	orig := proxy.Director
	proxy.Director = func(r *http.Request) {
		orig(r)
		r.Host = "unix"
	}
	srv := httptest.NewUnstartedServer(proxy)
	srv.EnableHTTP2 = true
	tracker := &resetTrackingListener{Listener: srv.Listener}
	srv.Listener = tracker
	srv.StartTLS()
	addr, err := netip.ParseAddrPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("bad listener addr: %v", err)
	}
	return addr, tracker, srv.Close
}

func TestHTTPCarrierReconnectsAfterRST(t *testing.T) {
	engine := newTCPEngine()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srv := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", ListenUnix: sock, Engine: engine,
		Profiles: []string{"splithttp", "grpc"},
	})
	if _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	front, tracker, stopFront := newResettableHTTPFront(t, sock)
	defer stopFront()
	cli := NewHTTPCarrier(HTTPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", DialAddr: front, Engine: engine,
		Profiles:      []string{"splithttp", "grpc"},
		UTLSProfiles:  []string{"chrome_120"},
		SendQueueSize: 64,
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	logical := netip.MustParseAddrPort("203.0.113.10:443")
	beforeProfile := cli.ActiveProfile()
	if err := cli.SendTo([]byte("before-rst"), logical); err != nil {
		t.Fatal(err)
	}
	got, ep := recvHTTP(t, srv, 8*time.Second)
	if string(got) != "before-rst" {
		t.Fatalf("before got %q", got)
	}
	// Continuous receiver for the server carrier.
	type inbound struct {
		payload []byte
		ep      *Endpoint
	}
	recvCh := make(chan inbound, 64)
	go func() {
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		for {
			n, err := srv.Receive([][]byte{buf}, sizes, eps)
			if err != nil {
				return
			}
			if n == 0 || sizes[0] == 0 {
				continue
			}
			ep, _ := eps[0].(*Endpoint)
			recvCh <- inbound{append([]byte(nil), buf[:sizes[0]]...), ep}
		}
	}()
	// Inject active RSTs on the front's accepted TLS connections. The client
	// must rotate profile/IP pool and reconnect without a Bind restart.
	tracker.resetAll()
	deadline := time.Now().Add(8 * time.Second)
	var reconnected bool
	var want string
	nextSend := time.Now()
	for time.Now().Before(deadline) && !reconnected {
		if time.Now().After(nextSend) {
			want = fmt.Sprintf("after-rst-%d", time.Now().UnixNano())
			_ = cli.SendTo([]byte(want), logical)
			nextSend = time.Now().Add(50 * time.Millisecond)
		}
		select {
		case r := <-recvCh:
			if string(r.payload) == want {
				ep = r.ep
				reconnected = true
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !reconnected {
		t.Fatal("HTTP carrier did not reconnect after injected RST")
	}
	if cli.ActiveProfile() == beforeProfile {
		t.Fatalf("profile did not rotate after RST: still %q", cli.ActiveProfile())
	}
	if err := srv.SendTo([]byte("reply-after-rst"), ep.AddrPort); err != nil {
		t.Fatal(err)
	}
	got, _ = recvHTTP(t, cli, 8*time.Second)
	if string(got) != "reply-after-rst" {
		t.Fatalf("after reply got %q", got)
	}
}

type coalesceRecorder struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	writes int
}

func (c *coalesceRecorder) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	c.buf = append(c.buf, p...)
	n := len(p)
	c.mu.Unlock()
	return n, nil
}

func TestCoalescingConnBatchesSmallWrites(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	rec := &coalesceRecorder{Conn: client}
	cc := newCoalescingConn(rec)
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 3; i++ {
		if _, err := cc.Write([]byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		rec.mu.Lock()
		got := string(rec.buf)
		writes := rec.writes
		rec.mu.Unlock()
		if got == "abc" {
			if writes != 1 {
				t.Fatalf("small writes were not coalesced into one raw write: %d writes", writes)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("coalesced bytes not flushed: %q", got)
		}
		time.Sleep(time.Millisecond)
	}
	if err := cc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPCarrierTailRequestServesWithoutCorruption(t *testing.T) {
	for _, profile := range []string{"splithttp", "grpc", "poll", "websocket"} {
		t.Run(profile, func(t *testing.T) {
			srv, cli, _, cleanup := startHTTPTestCarrier(t, profile)
			defer cleanup()
			logical := netip.MustParseAddrPort("203.0.113.10:443")
			if err := cli.SendTo([]byte("pre-tail"), logical); err != nil {
				t.Fatal(err)
			}
			got, ep := recvHTTP(t, srv, 8*time.Second)
			if string(got) != "pre-tail" {
				t.Fatalf("got %q", got)
			}
			cli.mu.Lock()
			p := cli.peers[httpPeerKey{addr: logical}]
			cli.mu.Unlock()
			if p == nil {
				t.Fatal("missing client peer")
			}
			p.requestTail()
			time.Sleep(25 * time.Millisecond)
			if err := cli.SendTo([]byte("post-tail"), logical); err != nil {
				t.Fatal(err)
			}
			got, _ = recvHTTP(t, srv, 8*time.Second)
			if string(got) != "post-tail" {
				t.Fatalf("post tail got %q", got)
			}
			if err := srv.SendTo([]byte("after-tail"), ep.AddrPort); err != nil {
				t.Fatal(err)
			}
			got, _ = recvHTTP(t, cli, 8*time.Second)
			if string(got) != "after-tail" {
				t.Fatalf("reply after tail got %q", got)
			}
		})
	}
}
