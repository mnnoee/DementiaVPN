package dtl

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dementia/conn"
)

func TestMultiIPTomlConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.multi_ip]
enabled = true
role = "client"
udp_in = ["10.30.2.10", "10.30.2.11", "10.30.2.12", "10.30.2.13"]
udp_out = ["10.30.2.11", "10.30.2.12", "10.30.2.13", "10.30.2.10"]
tcp_in = ["10.30.2.10", "10.30.2.11"]
tcp_out = ["10.30.2.12", "10.30.2.13"]

[dtl.tcp_fallback]
enabled = true
remote_addr = "10.30.2.10:443"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := LoadBindConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.MultiIP
	if !m.Enabled || m.Role != "client" {
		t.Fatalf("unexpected multi_ip: %+v", m)
	}
	if len(m.UDPIn) != 4 || m.UDPIn[0].String() != "10.30.2.10" || m.UDPIn[3].String() != "10.30.2.13" {
		t.Fatalf("unexpected udp_in: %v", m.UDPIn)
	}
	if len(m.UDPOut) != 4 || m.UDPOut[0].String() != "10.30.2.11" {
		t.Fatalf("unexpected udp_out: %v", m.UDPOut)
	}
	if len(m.TCPIn) != 2 || m.TCPIn[1].String() != "10.30.2.11" {
		t.Fatalf("unexpected tcp_in: %v", m.TCPIn)
	}
	addrs := cfg.tcpDialAddrs()
	if len(addrs) != 2 || addrs[0].String() != "10.30.2.10:443" || addrs[1].String() != "10.30.2.11:443" {
		t.Fatalf("unexpected tcp dial pool: %v", addrs)
	}
	if _, err := NewBindFromFile(path); err != nil {
		t.Fatalf("NewBindFromFile: %v", err)
	}
}

func TestMultiIPConfigValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	header := `[master]
secret_hex = "00112233445566778899aabbccddeeff"
`
	if _, _, err := LoadBindConfig(write("bad-role.toml", header+`
[dtl.multi_ip]
enabled = true
role = "middlebox"
udp_in = ["10.0.0.1"]`)); err == nil {
		t.Fatal("invalid role accepted")
	}
	if _, _, err := LoadBindConfig(write("bad-len.toml", header+`
[dtl.multi_ip]
enabled = true
role = "server"
udp_in = ["10.0.0.1", "10.0.0.2"]
udp_out = ["10.0.0.3"]`)); err == nil {
		t.Fatal("mismatched udp_out length accepted")
	}
	if _, _, err := LoadBindConfig(write("bad-ip.toml", header+`
[dtl.multi_ip]
enabled = true
role = "client"
udp_in = ["not-an-ip"]`)); err == nil {
		t.Fatal("invalid IP accepted")
	}
}

func TestMultiIPClientSlotHopping(t *testing.T) {
	cfg := testBindConfig()
	cfg.Carrier = noopCarrier{}
	cfg.MultiIP = MultiIPConfig{
		Enabled: true,
		Role:    "client",
		UDPIn: []netip.Addr{
			netip.MustParseAddr("10.30.2.10"),
			netip.MustParseAddr("10.30.2.11"),
			netip.MustParseAddr("10.30.2.12"),
			netip.MustParseAddr("10.30.2.13"),
		},
	}
	b := NewBind(testSecret(), cfg)
	keys := b.cache.currentKeys(b.now())
	base := netip.MustParseAddrPort("10.30.2.10:23000")
	var seen []string
	for i := 0; i < 8; i++ {
		got := b.sendDestination(base, keys)
		seen = append(seen, got.Addr().String())
		b.markPairRotated()
	}
	want := []string{
		"10.30.2.10", "10.30.2.11", "10.30.2.12", "10.30.2.13",
		"10.30.2.10", "10.30.2.11", "10.30.2.12", "10.30.2.13",
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("slot %d destination IP = %s, want %s (all: %v)", i, seen[i], want[i], seen)
		}
	}
}

func TestMultiIPServerDoesNotRewriteDestination(t *testing.T) {
	cfg := testBindConfig()
	cfg.Carrier = noopCarrier{}
	cfg.MultiIP = MultiIPConfig{
		Enabled: true,
		Role:    "server",
		UDPIn:   []netip.Addr{netip.MustParseAddr("10.30.2.10"), netip.MustParseAddr("10.30.2.11")},
	}
	b := NewBind(testSecret(), cfg)
	keys := b.cache.currentKeys(b.now())
	client := netip.MustParseAddrPort("10.30.1.2:23456")
	for i := 0; i < 4; i++ {
		if got := b.sendDestination(client, keys); got != client {
			t.Fatalf("server rewrote reply destination to %s", got)
		}
		b.markPairRotated()
	}
}

func TestUDPCarrierMultiBindAsymmetric(t *testing.T) {
	serverIPs := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.0.0.2"),
	}
	replyIPs := []netip.Addr{serverIPs[1], serverIPs[0]}

	srv := NewUDPCarrier(false)
	srv.SetMultiBind(serverIPs, replyIPs)
	port, err := srv.Open(0)
	if err != nil {
		t.Fatalf("multi-bind open: %v", err)
	}
	defer srv.Close()

	cli, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	for i, dstIP := range serverIPs {
		dst := netip.AddrPortFrom(dstIP, port)
		if _, err := cli.WriteToUDPAddrPort([]byte("ping"), dst); err != nil {
			t.Fatalf("client send to %s: %v", dstIP, err)
		}
		buf := make([]byte, 64)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		type recvRes struct {
			n   int
			err error
			ep  *Endpoint
		}
		ch := make(chan recvRes, 1)
		go func() {
			n, err := srv.Receive([][]byte{buf}, sizes, eps)
			ep, _ := eps[0].(*Endpoint)
			ch <- recvRes{n: n, err: err, ep: ep}
		}()
		var res recvRes
		select {
		case res = <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout receiving on %s", dstIP)
		}
		if res.err != nil || res.n != 1 || res.ep == nil {
			t.Fatalf("receive on %s: n=%d err=%v ep=%v", dstIP, res.n, res.err, res.ep)
		}
		if string(buf[:sizes[0]]) != "ping" {
			t.Fatalf("payload = %q", buf[:sizes[0]])
		}
		if err := srv.SendTo([]byte("pong"), res.ep.AddrPort); err != nil {
			t.Fatalf("server reply: %v", err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := cli.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("client read reply for %s: %v", dstIP, err)
		}
		if string(buf[:n]) != "pong" {
			t.Fatalf("reply payload = %q", buf[:n])
		}
		if from.Addr().Unmap() != replyIPs[i].Unmap() {
			t.Fatalf("reply for ingress %s came from %s, want %s", dstIP, from.Addr(), replyIPs[i])
		}
	}
}

func TestTCPCarrierDialAddrsRotation(t *testing.T) {
	cfg := BindConfig{
		MultiIP: MultiIPConfig{
			Enabled: true,
			Role:    "client",
			TCPIn: []netip.Addr{
				netip.MustParseAddr("10.30.2.10"),
				netip.MustParseAddr("10.30.2.11"),
				netip.MustParseAddr("10.30.2.12"),
				netip.MustParseAddr("10.30.2.13"),
			},
		},
		TCPFallback: TCPFallbackConfig{RemoteAddr: netip.MustParseAddrPort("10.30.2.10:443")},
	}
	pool := cfg.tcpDialAddrs()
	c := NewTCPCarrier(TCPCarrierConfig{
		Role:      "client",
		SelfSNI:   "vpn.test.lab",
		Engine:    newTCPEngine(),
		DialAddrs: pool,
	})
	logical := netip.MustParseAddrPort("10.30.2.10:443")
	for i := 0; i < 2*len(pool); i++ {
		want := pool[i%len(pool)]
		if got := c.dialTarget(logical); got != want {
			t.Fatalf("dial %d target = %s, want %s", i, got, want)
		}
		if err := c.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
	}
}
