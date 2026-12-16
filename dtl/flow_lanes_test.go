package dtl

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"net/netip"
)

func startHTTPLaneTestCarrier(t *testing.T, profile string, lanes int) (*HTTPCarrier, *HTTPCarrier, netip.AddrPort, func()) {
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
		FlowLanes:     lanes,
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
		FlowLanes:     lanes,
	})
	if _, err := cli.Open(0); err != nil {
		stopFront()
		_ = srv.Close()
		t.Fatal(err)
	}
	cleanup := func() {
		_ = cli.Close()
		stopFront()
		_ = srv.Close()
	}
	return srv, cli, front, cleanup
}

func TestHTTPCarrierFlowLanesSeparateSessions(t *testing.T) {
	srv, cli, _, cleanup := startHTTPLaneTestCarrier(t, "splithttp", 4)
	defer cleanup()
	logical := netip.MustParseAddrPort("203.0.113.10:443")
	if err := cli.SendToLane([]byte("lane-one"), logical, 1); err != nil {
		t.Fatalf("lane 1 send: %v", err)
	}
	got1, ep1 := recvHTTP(t, srv, 8*time.Second)
	if string(got1) != "lane-one" {
		t.Fatalf("lane 1 got %q", got1)
	}
	if err := cli.SendToLane([]byte("lane-two"), logical, 2); err != nil {
		t.Fatalf("lane 2 send: %v", err)
	}
	got2, ep2 := recvHTTP(t, srv, 8*time.Second)
	if string(got2) != "lane-two" {
		t.Fatalf("lane 2 got %q", got2)
	}
	if ep1.AddrPort == ep2.AddrPort {
		t.Fatalf("lanes 1 and 2 share synthetic session address %v", ep1.AddrPort)
	}
	cli.mu.Lock()
	nPeers := len(cli.peers)
	cli.mu.Unlock()
	if nPeers != 2 {
		t.Fatalf("client peers = %d, want 2 lane sessions", nPeers)
	}
	srv.mu.Lock()
	nSessions := len(srv.sessions)
	laneSessions := len(srv.laneSessions)
	srv.mu.Unlock()
	if nSessions != 2 || laneSessions != 2 {
		t.Fatalf("server sessions=%d laneSessions=%d, want 2/2", nSessions, laneSessions)
	}
	// Replies must return through the matching lane session.
	if err := srv.SendToLane([]byte("reply-one"), ep1.AddrPort, 1); err != nil {
		t.Fatalf("lane 1 reply: %v", err)
	}
	if r, _ := recvHTTP(t, cli, 8*time.Second); string(r) != "reply-one" {
		t.Fatalf("client lane 1 got %q", r)
	}
	if err := srv.SendToLane([]byte("reply-two"), ep2.AddrPort, 2); err != nil {
		t.Fatalf("lane 2 reply: %v", err)
	}
	if r, _ := recvHTTP(t, cli, 8*time.Second); string(r) != "reply-two" {
		t.Fatalf("client lane 2 got %q", r)
	}
}

func TestBindFlowLanesHTTPRoundTrip(t *testing.T) {
	secret := testSecret()
	sock := filepath.Join(t.TempDir(), "dementia-http.sock")
	srvCfg := testBindConfig()
	srvCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	srvCfg.FlowLanes = 4
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		Mode:          "nginx",
		SelfSNI:       "vpn.test.lab",
		ListenUnix:    sock,
		SendQueueSize: 64,
	}
	srv := NewBind(secret, srvCfg)
	port := openTestBind(t, srv)
	front, stopFront := newTestHTTPFront(t, sock)
	// Register before the client cleanup so LIFO closes the client carrier
	// (and its active HTTP sessions) before the test front shuts down.
	t.Cleanup(stopFront)

	cliCfg := testBindConfig()
	cliCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	cliCfg.FlowLanes = 4
	cliCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		Force:         true,
		Mode:          "nginx",
		SelfSNI:       "vpn.test.lab",
		RemoteAddr:    front,
		SendQueueSize: 64,
		UTLSProfiles:  []string{"chrome_120"},
		ALPN:          []string{"h2", "http/1.1"},
		HTTPProfiles:  []string{"splithttp"},
	}
	cli := NewBind(secret, cliCfg)
	openTestBind(t, cli)
	httpCli, ok := cli.getCarrier().(*HTTPCarrier)
	if !ok {
		t.Fatalf("client carrier = %T", cli.getCarrier())
	}
	serverAddr := &Endpoint{AddrPort: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}
	if err := cli.SendLanes([][]byte{[]byte("flow-A")}, serverAddr, []uint32{1}); err != nil {
		t.Fatalf("SendLanes A: %v", err)
	}
	gotA, epA := receivePayloadFrom(t, srv.receive)
	if string(gotA) != "flow-A" {
		t.Fatalf("server got %q", gotA)
	}
	if err := cli.SendLanes([][]byte{[]byte("flow-B")}, serverAddr, []uint32{2}); err != nil {
		t.Fatalf("SendLanes B: %v", err)
	}
	gotB, epB := receivePayloadFrom(t, srv.receive)
	if string(gotB) != "flow-B" {
		t.Fatalf("server got %q", gotB)
	}
	httpCli.mu.Lock()
	nPeers := len(httpCli.peers)
	httpCli.mu.Unlock()
	if nPeers < 2 {
		t.Fatalf("client HTTP peers = %d, want lane sessions", nPeers)
	}
	if err := srv.SendLanes([][]byte{[]byte("reply-A")}, epA, []uint32{1}); err != nil {
		t.Fatalf("server SendLanes A: %v", err)
	}
	if got := receivePayload(t, cli.receive); string(got) != "reply-A" {
		t.Fatalf("client got %q", got)
	}
	if err := srv.SendLanes([][]byte{[]byte("reply-B")}, epB, []uint32{2}); err != nil {
		t.Fatalf("server SendLanes B: %v", err)
	}
	if got := receivePayload(t, cli.receive); string(got) != "reply-B" {
		t.Fatalf("client got %q", got)
	}
}

func TestFlowLanesConfigTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl]
flow_lanes = 6
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := BindConfigFromTOML(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowLanes != 6 {
		t.Fatalf("flow_lanes = %d, want 6", cfg.FlowLanes)
	}
}
