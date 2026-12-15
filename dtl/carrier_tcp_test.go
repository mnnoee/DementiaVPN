package dtl

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dementia/conn"
)

func newTCPEngine() *EpochEngine {
	return NewEpochEngine([]byte("tcp-test-secret"), EpochConfig{})
}

func receiveTCP(t *testing.T, c *TCPCarrier) ([]byte, *Endpoint) {
	t.Helper()
	type result struct {
		payload []byte
		ep      *Endpoint
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		_, err := c.Receive([][]byte{buf}, sizes, eps)
		if err != nil || sizes[0] == 0 {
			ch <- result{}
			return
		}
		ep, _ := eps[0].(*Endpoint)
		ch <- result{payload: append([]byte(nil), buf[:sizes[0]]...), ep: ep}
	}()
	select {
	case r := <-ch:
		if r.payload == nil {
			t.Fatal("TCP carrier returned no payload")
		}
		return r.payload, r.ep
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for TCP carrier data")
		return nil, nil
	}
}

func TestTCPCarrierExchange(t *testing.T) {
	engine := newTCPEngine()
	srv := NewTCPCarrier(TCPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", SendQueueSize: 8, Engine: engine,
	})
	port, err := srv.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli := NewTCPCarrier(TCPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", SendQueueSize: 8, Engine: engine,
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	serverAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	if err := cli.SendTo([]byte("hello tcp"), serverAddr); err != nil {
		t.Fatal(err)
	}
	got, ep := receiveTCP(t, srv)
	if string(got) != "hello tcp" {
		t.Fatalf("server received %q", got)
	}
	if ep == nil || ep.AddrPort.Port() == 0 {
		t.Fatal("missing client endpoint")
	}
	if err := srv.SendTo([]byte("world tcp"), ep.AddrPort); err != nil {
		t.Fatal(err)
	}
	got, _ = receiveTCP(t, cli)
	if string(got) != "world tcp" {
		t.Fatalf("client received %q", got)
	}
}

func TestTCPCarrierDialAddrOverride(t *testing.T) {
	// Multi-IP: the UDP endpoint and the TCP carrier can live on different
	// server addresses. SendTo receives the UDP endpoint, but the client
	// must dial DialAddr.
	engine := newTCPEngine()
	srv := NewTCPCarrier(TCPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", SendQueueSize: 8, Engine: engine,
	})
	port, err := srv.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli := NewTCPCarrier(TCPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", SendQueueSize: 8, Engine: engine,
		DialAddr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// The address handed to SendTo is deliberately unreachable: only the
	// DialAddr override can make this succeed.
	udpEndpoint := netip.MustParseAddrPort("127.0.0.2:1")
	if err := cli.SendTo([]byte("hello multi-ip"), udpEndpoint); err != nil {
		t.Fatal(err)
	}
	got, ep := receiveTCP(t, srv)
	if string(got) != "hello multi-ip" {
		t.Fatalf("server received %q", got)
	}
	if err := srv.SendTo([]byte("world multi-ip"), ep.AddrPort); err != nil {
		t.Fatal(err)
	}
	got, clientEP := receiveTCP(t, cli)
	if string(got) != "world multi-ip" {
		t.Fatalf("client received %q", got)
	}
	if clientEP == nil || clientEP.AddrPort != udpEndpoint {
		t.Fatalf("client endpoint = %v, want logical UDP endpoint %v", clientEP, udpEndpoint)
	}
}

func TestTCPCarrierFallback(t *testing.T) {
	// Decoy HTTPS-like service: greets and echoes.
	decoy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoy.Close()
	go func() {
		for {
			c, err := decoy.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("DECOY-BANNER\n"))
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	srv := NewTCPCarrier(TCPCarrierConfig{
		Role:         "server",
		SelfSNI:      "vpn.test.lab",
		FallbackAddr: decoy.Addr().(*net.TCPAddr).AddrPort(),
		Engine:       newTCPEngine(),
	})
	port, err := srv.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	request := "GET / HTTP/1.0\r\nHost: vpn.test.lab\r\n\r\n"
	if _, err := raw.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := raw.Read(buf)
	if err != nil {
		t.Fatalf("probe was not spliced to the fallback: %v", err)
	}
	if !strings.HasPrefix(string(buf[:n]), "DECOY-BANNER") {
		t.Fatalf("unexpected fallback response %q", buf[:n])
	}
}

// TestTCPFramePaddingRoundTrip verifies that coalesced records with padding
// frames are read back as the original DTL payloads.
func TestTCPFramePaddingRoundTrip(t *testing.T) {
	want := [][]byte{
		[]byte("a"),
		bytes.Repeat([]byte{0x11}, 100),
		[]byte("hello"),
		[]byte("after padding"),
	}
	var stream []byte
	stream = appendDTLFrame(stream, want[0])
	stream = appendDTLFrame(stream, want[1])
	stream = appendDTLFrame(stream, want[2])
	stream = appendPaddingFrame(stream, 300)
	stream = appendDTLFrame(stream, want[3])

	r := bufio.NewReader(bytes.NewReader(stream))
	for i, w := range want {
		got, err := readDTLFrame(r)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if !bytes.Equal(got, w) {
			t.Fatalf("frame %d: got %d bytes, want %d", i, len(got), len(w))
		}
	}
}

// TestParseClientHelloShort is the regression for the fuzz finding: a
// handshake body of exactly 34 bytes has no session-id length byte.
func TestParseClientHelloShort(t *testing.T) {
	msg := []byte{22, 3, 1, 0, 0x22, 1, 0, 0, 0x22}
	msg = append(msg, make([]byte, 34)...)
	if _, ok := parseClientHello(msg); ok {
		t.Fatal("34-byte ClientHello accepted")
	}
}

func TestTCPCarrierFallbackUnix(t *testing.T) {
	sock := t.TempDir() + "/decoy.sock"
	decoy, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer decoy.Close()
	go func() {
		for {
			c, err := decoy.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("UNIX-BANNER\n"))
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	srv := NewTCPCarrier(TCPCarrierConfig{
		Role:         "server",
		SelfSNI:      "vpn.test.lab",
		FallbackUnix: sock,
		Engine:       newTCPEngine(),
	})
	port, err := srv.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := raw.Write([]byte("GET / HTTP/1.0\r\nHost: vpn.test.lab\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := raw.Read(buf)
	if err != nil {
		t.Fatalf("probe was not spliced to the unix fallback: %v", err)
	}
	if !strings.HasPrefix(string(buf[:n]), "UNIX-BANNER") {
		t.Fatalf("unexpected fallback response %q", buf[:n])
	}
}

func TestEnqueueDropHead(t *testing.T) {
	q := make(chan []byte, 2)
	enqueueDropHead(q, []byte("a"))
	enqueueDropHead(q, []byte("b"))
	done := make(chan struct{})
	go func() {
		enqueueDropHead(q, []byte("c"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("enqueue blocked on a full queue")
	}
	if got := string(<-q); got != "b" {
		t.Fatalf("oldest packet not dropped: %q", got)
	}
	if got := string(<-q); got != "c" {
		t.Fatalf("newest packet missing: %q", got)
	}
}

func TestBindTCPDelivery(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled: true, Force: true, SelfSNI: "vpn.test.lab",
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), SendQueueSize: 8,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cliCfg := testBindConfig()
	cliCfg.TCPFallback = TCPFallbackConfig{
		Enabled: true, Force: true, SelfSNI: "vpn.test.lab", SendQueueSize: 8,
	}
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	serverAddr := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
	payload := []byte("delivery c2s")
	if err := cli.Send([][]byte{payload}, serverAddr); err != nil {
		t.Fatal(err)
	}
	got, clientAddr := receivePayloadFrom(t, srv.receive)
	if !bytes.Equal(got, payload) {
		t.Fatalf("server got %q", got)
	}

	reply := []byte("delivery s2c")
	if err := srv.Send([][]byte{reply}, clientAddr); err != nil {
		t.Fatal(err)
	}
	if got := receivePayload(t, cli.receive); !bytes.Equal(got, reply) {
		t.Fatalf("client got %q", got)
	}
}

// TestTCPCarrierPriorityUnderBulkFlood is the regression test for the 30% ping
// loss observed under force-TCP + parallel 4MB downloads: a tight bounded
// SendQueueSize must drop excess bulk 1280B frames without evicting or starving
// small interactive frames (<= 256B, e.g. ICMP/DNS/WG handshakes).
func TestTCPCarrierPriorityUnderBulkFlood(t *testing.T) {
	const (
		queueSize  = 16
		smallCount = 40
		bulkBurst  = 600
	)
	engine := newTCPEngine()
	srv := NewTCPCarrier(TCPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", SendQueueSize: queueSize, Engine: engine,
	})
	port, err := srv.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli := NewTCPCarrier(TCPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", SendQueueSize: queueSize, Engine: engine,
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	serverAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)

	// Warm up the TLS session with one small frame so the flood hits an active peer.
	if err := cli.SendTo([]byte("warmup"), serverAddr); err != nil {
		t.Fatal(err)
	}
	if got, _ := receiveTCP(t, srv); string(got) != "warmup" {
		t.Fatalf("warmup got %q", got)
	}

	// Receiver drains the server continuously and counts interactive vs bulk frames.
	var (
		smallRecv atomic.Int32
		bulkRecv  atomic.Int32
		seenMu    sync.Mutex
		seenSmall = make(map[uint32]bool, smallCount)
		stopRecv  = make(chan struct{})
		recvDone  = make(chan struct{})
	)
	go func() {
		defer close(recvDone)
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
			pkt := buf[:sizes[0]]
			if len(pkt) <= tcpPriorityMaxBytes && len(pkt) >= 8 && string(pkt[:4]) == "PING" {
				seq := binary.BigEndian.Uint32(pkt[4:8])
				seenMu.Lock()
				if !seenSmall[seq] {
					seenSmall[seq] = true
					smallRecv.Add(1)
				}
				seenMu.Unlock()
			} else if len(pkt) > tcpPriorityMaxBytes {
				bulkRecv.Add(1)
			}
			select {
			case <-stopRecv:
				return
			default:
			}
		}
	}()

	// Hammer SendTo with 4 concurrent bulk producers while interleaving small pings.
	bulkPayload := bytes.Repeat([]byte{0xAB}, 1280)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < bulkBurst; i++ {
				if err := cli.SendTo(bulkPayload, serverAddr); err != nil {
					return
				}
			}
		}()
	}

	// Send interactive frames concurrently with the bulk flood.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for seq := uint32(0); seq < smallCount; seq++ {
			pkt := make([]byte, 96)
			copy(pkt[:4], "PING")
			binary.BigEndian.PutUint32(pkt[4:8], seq)
			if err := cli.SendTo(pkt, serverAddr); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	wg.Wait()

	// Verify peer queues stay strictly bounded by SendQueueSize.
	cli.mu.Lock()
	peer := cli.peers[serverAddr]
	cli.mu.Unlock()
	if peer == nil {
		t.Fatal("missing client peer")
	}
	if cap(peer.prioQueue) != queueSize || cap(peer.bulkQueue) != queueSize {
		t.Fatalf("queue caps = (%d, %d), want (%d, %d)", cap(peer.prioQueue), cap(peer.bulkQueue), queueSize, queueSize)
	}

	// Wait briefly for in-flight interactive frames to arrive.
	deadline := time.Now().Add(3 * time.Second)
	for smallRecv.Load() < smallCount && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	close(stopRecv)
	_ = srv.Close()
	<-recvDone

	gotSmall := int(smallRecv.Load())
	if gotSmall < smallCount-1 {
		t.Fatalf("interactive delivery under bulk flood: got %d/%d (want >= %d; bulk received=%d)",
			gotSmall, smallCount, smallCount-1, bulkRecv.Load())
	}
	if bulkRecv.Load() == 0 {
		t.Fatal("expected some bulk frames to be delivered alongside interactive frames")
	}
}

// TestTCPClientHelloNDPI61Clean captures the raw ClientHello emitted by
// TCPCarrier and validates it against nDPI 6.1's exact checkExtensions() rules
// (temp/refs/nDPI/src/lib/protocols/tls.c:2285-2366):
//  1. Fits in a single TCP segment (<= 1200 B) so extension_payload_offset +
//     extension_len never exceeds packet->payload_packet_len ("Invalid extension len").
//  2. Every extension ID is allowed (<= 59 and not DTLS-only 53/54, or 65281,
//     65037, or in nDPI's allowed_non_iana_extensions table).
//  3. Keeps 32-byte SessionID HMAC auth and standard ALPN ("h2", "http/1.1").
func TestTCPClientHelloNDPI61Clean(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	captured := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		raw, _, _ := readClientHello(c)
		captured <- raw
	}()

	engine := newTCPEngine()
	cli := NewTCPCarrier(TCPCarrierConfig{
		Role: "client", SelfSNI: "vpn.test.lab", Engine: engine,
	})
	if _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// SendTo dials and sends ClientHello; handshake fails when our capture listener closes.
	_ = cli.SendTo([]byte("probe"), ln.Addr().(*net.TCPAddr).AddrPort())

	var raw []byte
	select {
	case raw = <-captured:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout capturing ClientHello")
	}

	if len(raw) == 0 || len(raw) > 1200 {
		t.Fatalf("ClientHello record len = %d, want (0, 1200] to fit in one TCP segment", len(raw))
	}

	info, ok := parseClientHello(raw)
	if !ok {
		t.Fatalf("parseClientHello failed on %d-byte record", len(raw))
	}
	if info.sni != "vpn.test.lab" {
		t.Fatalf("SNI = %q, want vpn.test.lab", info.sni)
	}
	if len(info.alpn) != 2 || info.alpn[0] != "h2" || info.alpn[1] != "http/1.1" {
		t.Fatalf("ALPN = %v, want [h2 http/1.1]", info.alpn)
	}
	srv := NewTCPCarrier(TCPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", Engine: engine,
	})
	if !srv.validSession(time.Now(), info) {
		t.Fatal("SessionID HMAC did not validate")
	}

	// Exact allowed_non_iana_extensions table from nDPI 6.1 tls.c:2295-2312.
	allowedNonIANA := map[uint16]bool{
		13172: true, 30032: true, 65445: true,
		2570: true, 6682: true, 10794: true, 14906: true, 19018: true, 23130: true, 27242: true,
		31354: true, 35466: true, 39578: true, 43690: true, 47802: true, 51914: true, 56026: true,
		60138: true, 64250: true,
		1035: true, 16696: true,
		102: true, 129: true, 52243: true, 52244: true, 57363: true, 65279: true, 65413: true,
		17513: true, 17613: true, 51764: true, 4832: true,
		65281: true, 65037: true,
	}

	// Walk all extensions in the captured ClientHello and verify none trip nDPI 6.1.
	hsLen := int(raw[6])<<16 | int(raw[7])<<8 | int(raw[8])
	p := raw[9 : 9+hsLen]
	off := 34
	off += 1 + int(p[off])                           // session_id
	off += 2 + int(binary.BigEndian.Uint16(p[off:])) // cipher_suites
	off += 1 + int(p[off])                           // compression_methods
	extTotal := int(binary.BigEndian.Uint16(p[off:]))
	off += 2
	ext := p[off : off+extTotal]
	extCount := 0
	for len(ext) >= 4 {
		extID := binary.BigEndian.Uint16(ext[0:2])
		extLen := int(binary.BigEndian.Uint16(ext[2:4]))
		if len(ext) < 4+extLen {
			t.Fatalf("extension %d truncated: len=%d remaining=%d", extID, extLen, len(ext)-4)
		}
		if extID == 53 || extID == 54 {
			t.Fatalf("DTLS-only extension %d emitted in TLS ClientHello", extID)
		}
		if extID > 59 && !allowedNonIANA[extID] {
			t.Fatalf("nDPI 6.1 would flag NDPI_TLS_SUSPICIOUS_EXTENSION for ext id %d", extID)
		}
		ext = ext[4+extLen:]
		extCount++
	}
	if extCount < 8 {
		t.Fatalf("too few extensions parsed: %d", extCount)
	}
}

// TestBindTCPNoSpuriousByteBudgetRotation is the regression test for Bug 2:
// with a 10 KB UDP byte-budget hopping schedule and tcp_fallback.force = true,
// sending >256 KB must keep a single persistent TCP/TLS connection (0 spurious
// rotations) with 0% interactive packet loss.
func TestBindTCPNoSpuriousByteBudgetRotation(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled: true, Force: true, SelfSNI: "vpn.test.lab",
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), SendQueueSize: 64,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cliCfg := testBindConfig()
	cliCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	cliCfg.PortHopping = true
	cliCfg.SourcePortHopping = true
	cliCfg.Hopping = HoppingSchedule{
		Mode:     HoppingBytes,
		BytesMin: 10_000,
		BytesMax: 10_000,
	}
	cliCfg.TCPFallback = TCPFallbackConfig{
		Enabled: true, Force: true, SelfSNI: "vpn.test.lab", SendQueueSize: 64,
	}
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	serverAddr := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}

	// Establish the single TLS session and capture the initial *tcpPeer pointer.
	if err := cli.Send([][]byte{[]byte("init")}, serverAddr); err != nil {
		t.Fatal(err)
	}
	if got := receivePayload(t, srv.receive); string(got) != "init" {
		t.Fatalf("init got %q", got)
	}

	tcpCli := cli.getCarrier().(*TCPCarrier)
	tcpCli.mu.Lock()
	initialPeer := tcpCli.peers[serverAddr.AddrPort]
	tcpCli.mu.Unlock()
	if initialPeer == nil {
		t.Fatal("missing initial client tcpPeer")
	}

	const (
		bulkFrames = 240 // 240 * 1200 B = 288 KB (> 256 KB, > 28x the 10 KB budget)
		pingCount  = 24
	)

	var (
		gotBytes atomic.Int64
		gotPings atomic.Int32
		doneRecv = make(chan struct{})
	)
	go func() {
		defer close(doneRecv)
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		for gotBytes.Load() < 256*1024 || gotPings.Load() < pingCount {
			n, err := srv.receive([][]byte{buf}, sizes, eps)
			if err != nil {
				return
			}
			if n == 0 || sizes[0] == 0 {
				continue
			}
			p := buf[:sizes[0]]
			if len(p) >= 4 && string(p[:4]) == "PING" {
				gotPings.Add(1)
			} else {
				gotBytes.Add(int64(len(p)))
			}
		}
	}()

	bulk := bytes.Repeat([]byte{0x42}, 1200)
	for i := 0; i < bulkFrames; i++ {
		if err := cli.Send([][]byte{bulk}, serverAddr); err != nil {
			t.Fatal(err)
		}
		if i%10 == 0 {
			ping := make([]byte, 64)
			copy(ping[:4], "PING")
			if err := cli.Send([][]byte{ping}, serverAddr); err != nil {
				t.Fatal(err)
			}
		}
		// Pace slightly so we don't overflow SendQueueSize=64 on loopback.
		if i%16 == 15 {
			time.Sleep(2 * time.Millisecond)
		}
	}

	select {
	case <-doneRecv:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout: got %d bytes and %d/%d pings", gotBytes.Load(), gotPings.Load(), pingCount)
	}

	tcpCli.mu.Lock()
	finalPeer := tcpCli.peers[serverAddr.AddrPort]
	tcpCli.mu.Unlock()
	if finalPeer != initialPeer {
		t.Fatalf("TCPCarrier rotated peer during >256KB transfer (initial=%p final=%p)", initialPeer, finalPeer)
	}
	if gotPings.Load() != pingCount {
		t.Fatalf("pings = %d/%d, want 0%% loss", gotPings.Load(), pingCount)
	}
}
