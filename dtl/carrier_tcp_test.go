package dtl

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strings"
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
