package dtl

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dementia/conn"
)

func TestUDPCarrierSendBatchLoopback(t *testing.T) {
	if !batchEnabled() {
		t.Skip("batch path is Linux-only")
	}
	sender := NewUDPCarrier(false)
	if _, err := sender.Open(0); err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	dst := receiver.LocalAddr().(*net.UDPAddr).AddrPort()

	const n = 64
	pkts := make([][]byte, n)
	for i := range pkts {
		pkts[i] = bytes.Repeat([]byte{byte(i + 1)}, 128+i)
	}
	if err := sender.SendBatch(pkts, dst); err != nil {
		t.Fatalf("SendBatch: %v", err)
	}
	_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	seen := make(map[int]bool)
	buf := make([]byte, 2048)
	for len(seen) < n {
		m, _, err := receiver.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("receiver: %v (got %d/%d)", err, len(seen), n)
		}
		seen[m-1] = true
	}
}

func TestUDPCarrierReceiveBatchLoopback(t *testing.T) {
	if !batchEnabled() {
		t.Skip("batch path is Linux-only")
	}
	c := NewUDPCarrier(false)
	port, err := c.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	const n = 64
	for i := 0; i < n; i++ {
		if _, err := sender.WriteToUDPAddrPort([]byte{byte(i + 1)}, dst); err != nil {
			t.Fatal(err)
		}
	}
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, len(bufs))
	eps := make([]conn.Endpoint, len(bufs))
	got, err := c.Receive(bufs, sizes, eps)
	if err != nil {
		t.Fatal(err)
	}
	if got < 2 {
		t.Fatalf("expected a batch, got %d packets", got)
	}
	for i := 0; i < got; i++ {
		if sizes[i] <= 0 || eps[i] == nil {
			t.Fatalf("packet %d missing size/endpoint", i)
		}
	}
}

func BenchmarkUDPCarrierBatchSend(b *testing.B) {
	if !batchEnabled() {
		b.Skip("batch path is Linux-only")
	}
	sender := NewUDPCarrier(false)
	if _, err := sender.Open(0); err != nil {
		b.Fatal(err)
	}
	defer sender.Close()
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer receiver.Close()
	dst := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
				_, _, _ = receiver.ReadFromUDPAddrPort(buf)
			}
		}
	}()
	defer close(stop)
	const n = 128
	pkts := make([][]byte, n)
	for i := range pkts {
		pkts[i] = bytes.Repeat([]byte{'x'}, 1024)
	}
	b.ReportAllocs()
	b.SetBytes(n * 1024)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := sender.SendBatch(pkts, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUDPCarrierBatchReceive(b *testing.B) {
	if !batchEnabled() {
		b.Skip("batch path is Linux-only")
	}
	c := NewUDPCarrier(false)
	port, err := c.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	pkt := make([]byte, 1024)
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, len(bufs))
	eps := make([]conn.Endpoint, len(bufs))
	b.ReportAllocs()
	b.ResetTimer()
	total := 0
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		for j := 0; j < conn.IdealBatchSize; j++ {
			_, _ = sender.WriteToUDPAddrPort(pkt, dst)
		}
		b.StartTimer()
		n, err := c.Receive(bufs, sizes, eps)
		if err != nil {
			b.Fatal(err)
		}
		if n == 0 {
			b.Fatal("no packets received")
		}
		total += n
	}
	b.StopTimer()
	b.ReportMetric(float64(total)/float64(b.N), "pkts/op")
	b.ReportMetric(float64(total)*1024/b.Elapsed().Seconds()/1e6, "MB/s")
}

func TestUDPCarrierBatchIPv6Loopback(t *testing.T) {
	if !batchEnabled() {
		t.Skip("batch path is Linux-only")
	}
	sender := NewUDPCarrier(false)
	if _, err := sender.Open(0); err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer receiver.Close()
	dst := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	pkts := [][]byte{[]byte("v6-one"), []byte("v6-two"), []byte("v6-three")}
	if err := sender.SendBatch(pkts, dst); err != nil {
		t.Fatalf("IPv6 SendBatch: %v", err)
	}
	_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	got := 0
	for got < len(pkts) {
		n, from, err := receiver.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("IPv6 receiver: %v", err)
		}
		if !from.Addr().Is6() || n == 0 {
			t.Fatalf("unexpected IPv6 receive from=%v n=%d", from, n)
		}
		got++
	}
}

func TestMultiIPIPv6Config(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client6.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.multi_ip]
enabled = true
role = "client"
udp_in = ["fd30:2::10", "fd30:2::11"]
tcp_in = ["fd30:2::10"]

[dtl.tcp_fallback]
enabled = true
remote_addr = "[fd30:2::10]:443"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := LoadBindConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TCPFallback.RemoteAddr.String() != "[fd30:2::10]:443" {
		t.Fatalf("remote_addr = %s", cfg.TCPFallback.RemoteAddr)
	}
	if len(cfg.MultiIP.UDPIn) != 2 || !cfg.MultiIP.UDPIn[0].Is6() || cfg.MultiIP.UDPIn[0].String() != "fd30:2::10" {
		t.Fatalf("udp_in = %v", cfg.MultiIP.UDPIn)
	}
	addrs := cfg.tcpDialAddrs()
	if len(addrs) != 1 || addrs[0].String() != "[fd30:2::10]:443" {
		t.Fatalf("tcp dial pool = %v", addrs)
	}
	b := NewBind(testSecret(), cfg)
	ep, err := b.ParseEndpoint("[fd30:2::10]:443")
	if err != nil {
		t.Fatalf("ParseEndpoint IPv6: %v", err)
	}
	if ep.DstIP().String() != "fd30:2::10" {
		t.Fatalf("parsed IPv6 endpoint = %s", ep.DstToString())
	}
}
