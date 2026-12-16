package dtl

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dementia/conn"
)

func testSecret() []byte { return bytes.Repeat([]byte{0x42}, 32) }

func testBindConfig() BindConfig {
	return BindConfig{Epoch: EpochConfig{PortSpan: 0}}
}

func openTestBind(t *testing.T, b *Bind) uint16 {
	t.Helper()
	_, port, err := b.Open(0)
	if err != nil {
		t.Fatalf("open bind: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	return port
}

func receiveOne(t *testing.T, fn conn.ReceiveFunc) ([]byte, bool) {
	t.Helper()
	buf := make([]byte, 2048)
	sizes := []int{0}
	eps := []conn.Endpoint{nil}
	n, err := fn([][]byte{buf}, sizes, eps)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if n != 1 {
		t.Fatalf("receive returned %d packets, want 1", n)
	}
	if sizes[0] == 0 {
		return nil, false
	}
	return append([]byte(nil), buf[:sizes[0]]...), true
}

// receivePayload skips decoy packets (zero size) until real data arrives.
func receivePayload(t *testing.T, fn conn.ReceiveFunc) []byte {
	t.Helper()
	payload, _ := receivePayloadFrom(t, fn)
	return payload
}

// receivePayloadFrom also returns the endpoint of the sender.
func receivePayloadFrom(t *testing.T, fn conn.ReceiveFunc) ([]byte, conn.Endpoint) {
	t.Helper()
	type result struct {
		payload []byte
		ep      conn.Endpoint
	}
	ch := make(chan result, 1)
	go func() {
		for i := 0; i < 64; i++ {
			buf := make([]byte, 2048)
			sizes := []int{0}
			eps := []conn.Endpoint{nil}
			n, err := fn([][]byte{buf}, sizes, eps)
			if err != nil {
				ch <- result{}
				return
			}
			if n != 1 || sizes[0] == 0 {
				continue
			}
			ch <- result{payload: append([]byte(nil), buf[:sizes[0]]...), ep: eps[0]}
			return
		}
		ch <- result{}
	}()
	select {
	case r := <-ch:
		if r.payload == nil {
			t.Fatal("no payload packet received")
		}
		return r.payload, r.ep
	case <-time.After(15 * time.Second):
		t.Fatal("timeout waiting for a payload packet")
		return nil, nil
	}
}

func endpointFor(t *testing.T, b *Bind, port uint16) conn.Endpoint {
	t.Helper()
	ep, err := b.ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("parse endpoint: %v", err)
	}
	return ep
}

func TestBindLoopback(t *testing.T) {
	a := NewBind(testSecret(), testBindConfig())
	b := NewBind(testSecret(), testBindConfig())
	openTestBind(t, a)
	portB := openTestBind(t, b)
	fnsB, _, err := b.Open(0) // already open: must fail
	if err == nil {
		t.Fatal("second Open on the same bind succeeded")
	}
	_ = fnsB

	ep := endpointFor(t, b, portB)
	for _, size := range []int{32, 100, 500, 1200, 1312} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		if err := a.Send([][]byte{payload}, ep); err != nil {
			t.Fatalf("send %d bytes: %v", size, err)
		}
		got := receivePayload(t, b.receive)
		if !bytes.Equal(got, payload) {
			t.Fatalf("receive %d bytes: payload mismatch (%d bytes)", size, len(got))
		}
	}
}

func TestBindWrongSecret(t *testing.T) {
	a := NewBind(testSecret(), testBindConfig())
	b := NewBind(bytes.Repeat([]byte{0x43}, 32), testBindConfig())
	openTestBind(t, a)
	portB := openTestBind(t, b)

	if err := a.Send([][]byte{[]byte("hello")}, endpointFor(t, b, portB)); err != nil {
		t.Fatal(err)
	}
	if _, ok := receiveOne(t, b.receive); ok {
		t.Fatal("packet decrypted with a wrong secret")
	}
}

func TestBindReplay(t *testing.T) {
	a := NewBind(testSecret(), testBindConfig())
	b := NewBind(testSecret(), testBindConfig())
	openTestBind(t, a)
	portB := openTestBind(t, b)
	dst := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", portB))

	keys := a.engine.Keys(a.engine.EpochAt(time.Now()))
	payload := []byte("replay me")
	first, err := a.seal(keys, 7, FlagData, payload, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.seal(keys, 7, FlagData, payload, false)
	if err != nil {
		t.Fatal(err)
	}
	uc := udpCarrier(t, a)
	uc.mu.Lock()
	udp := uc.udp
	uc.mu.Unlock()
	if _, err := udp.WriteToUDPAddrPort(first, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := udp.WriteToUDPAddrPort(second, dst); err != nil {
		t.Fatal(err)
	}

	if got, ok := receiveOne(t, b.receive); !ok || !bytes.Equal(got, payload) {
		t.Fatal("first packet was not accepted")
	}
	if _, ok := receiveOne(t, b.receive); ok {
		t.Fatal("replayed packet was accepted")
	}
}

func TestBindPortHopping(t *testing.T) {
	for attempt := 0; attempt < 5; attempt++ {
		if hoppedDelivery(t) {
			return
		}
	}
	t.Fatal("port hopping delivery failed after 5 attempts")
}

// tryReceivePayload reads until real data arrives or the timeout hits.
func tryReceivePayload(t *testing.T, fn conn.ReceiveFunc) []byte {
	t.Helper()
	ch := make(chan []byte, 1)
	go func() {
		for i := 0; i < 64; i++ {
			buf := make([]byte, 2048)
			sizes := []int{0}
			eps := []conn.Endpoint{nil}
			n, err := fn([][]byte{buf}, sizes, eps)
			if err != nil {
				ch <- nil
				return
			}
			if n == 1 && sizes[0] > 0 {
				ch <- append([]byte(nil), buf[:sizes[0]]...)
				return
			}
		}
		ch <- nil
	}()
	select {
	case p := <-ch:
		return p
	case <-time.After(3 * time.Second):
		return nil
	}
}

func hoppedDelivery(t *testing.T) bool {
	b := NewBind(testSecret(), testBindConfig())
	portB := openTestBind(t, b)

	cfg := testBindConfig()
	cfg.PortHopping = true
	cfg.Ports = mustPortSpec(t, fmt.Sprintf("%d", portB))
	cfg.Hopping = HoppingSchedule{Mode: HoppingOff, Selection: SelectEpochDeterministic}
	// Use a protocol that is recognized on any port: canonical protocols
	// (QUIC:443, DNS:53, ...) deliberately ignore the hopping pool.
	cfg.Disguises = []Disguise{stunDisguise{}}
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)

	// Deliberately wrong destination port: hopping must override it.
	wrong := &Endpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:9")}
	payload := []byte("hopped")
	// Send several times: the point is that packets arrive through the
	// hopped port, and a single datagram is occasionally lost in the
	// background-rotation race on a loaded machine.
	for i := 0; i < 5; i++ {
		if err := a.Send([][]byte{payload}, wrong); err != nil {
			t.Fatal(err)
		}
	}
	got := tryReceivePayload(t, b.receive)
	return bytes.Equal(got, payload)
}

func TestBindMTUGuard(t *testing.T) {
	cfg := testBindConfig()
	cfg.FragmentMaxPacketSize = -1 // legacy mode: reject instead of fragmenting
	a := NewBind(testSecret(), cfg)
	b := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	portB := openTestBind(t, b)

	err := a.Send([][]byte{make([]byte, MaxUDPPayload)}, endpointFor(t, b, portB))
	if !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("oversized packet error = %v, want ErrPacketTooLarge", err)
	}
}

func TestSealPacketBounds(t *testing.T) {
	a := NewBind(testSecret(), testBindConfig())
	keys := a.engine.Keys(a.engine.EpochAt(time.Now()))
	pkt, err := a.seal(keys, 1, FlagData, make([]byte, 1000), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) > MaxUDPPayload {
		t.Fatalf("sealed packet %d bytes exceeds %d", len(pkt), MaxUDPPayload)
	}
	if len(pkt) < 1000+HeaderSize {
		t.Fatalf("sealed packet %d bytes is too short", len(pkt))
	}
}

func TestParseEndpointErrors(t *testing.T) {
	b := NewBind(testSecret(), testBindConfig())
	if _, err := b.ParseEndpoint("not-an-endpoint"); err == nil {
		t.Fatal("invalid endpoint accepted")
	}
}

func readRaw(t *testing.T, b *Bind, timeout time.Duration) []byte {
	t.Helper()
	uc := udpCarrier(t, b)
	uc.mu.Lock()
	udp := uc.udp
	uc.mu.Unlock()
	if udp == nil {
		t.Fatal("bind is not open")
	}
	udp.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _, err := udp.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

func TestProbeDefense(t *testing.T) {
	cfg := testBindConfig()
	cfg.ProbeDefense = true
	srv := NewBind(testSecret(), cfg)
	port := openTestBind(t, srv)
	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)

	uc := udpCarrier(t, cli)
	uc.mu.Lock()
	udp := uc.udp
	uc.mu.Unlock()
	garbage := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 4)
	if _, err := udp.WriteToUDPAddrPort(garbage, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))); err != nil {
		t.Fatal(err)
	}
	if _, ok := receiveOne(t, srv.receive); ok {
		t.Fatal("garbage packet accepted as authentic")
	}
	reply := readRaw(t, cli, time.Second)
	if reply == nil {
		t.Fatal("server did not answer the active probe")
	}
	valid := false
	for _, d := range srv.disguises {
		if r := d.BuildProbeReply(garbage); len(r) > 0 && len(reply) == len(r) {
			valid = true
			break
		}
	}
	if !valid {
		t.Fatalf("cover reply of %d bytes does not match any template", len(reply))
	}
}

func TestProbeDefenseDisabled(t *testing.T) {
	srv := NewBind(testSecret(), testBindConfig())
	port := openTestBind(t, srv)
	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)

	uc := udpCarrier(t, cli)
	uc.mu.Lock()
	udp := uc.udp
	uc.mu.Unlock()
	garbage := bytes.Repeat([]byte{0xde, 0xad}, 8)
	if _, err := udp.WriteToUDPAddrPort(garbage, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))); err != nil {
		t.Fatal(err)
	}
	receiveOne(t, srv.receive)
	if reply := readRaw(t, cli, 100*time.Millisecond); reply != nil {
		t.Fatalf("unexpected reply of %d bytes with probe defense disabled", len(reply))
	}
}

func TestProbeDefenseRateLimit(t *testing.T) {
	cfg := testBindConfig()
	cfg.ProbeDefense = true
	cfg.ProbeRate = 0.001
	cfg.ProbeBurst = 2
	srv := NewBind(testSecret(), cfg)
	port := openTestBind(t, srv)
	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)

	uc := udpCarrier(t, cli)
	uc.mu.Lock()
	udp := uc.udp
	uc.mu.Unlock()
	dst := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))
	for i := 0; i < 5; i++ {
		if _, err := udp.WriteToUDPAddrPort([]byte("garbage-probe-payload"), dst); err != nil {
			t.Fatal(err)
		}
		receiveOne(t, srv.receive)
	}
	for i := 0; i < 2; i++ {
		if reply := readRaw(t, cli, time.Second); reply == nil {
			t.Fatalf("reply %d missing within the burst", i)
		}
	}
	if reply := readRaw(t, cli, 100*time.Millisecond); reply != nil {
		t.Fatalf("rate limit exceeded: got an extra %d-byte reply", len(reply))
	}
}

func TestDecoyBurstBeforeHandshake(t *testing.T) {
	cfg := testBindConfig()
	cfg.DecoyBurst = 2
	a := NewBind(testSecret(), cfg)
	b := NewBind(testSecret(), testBindConfig())
	openTestBind(t, a)
	a.initPending.Store(false)
	a.lastEpoch.Store(a.cache.currentKeys(time.Now()).EpochID)
	a.hasEpoch.Store(true)
	portB := openTestBind(t, b)
	ep := endpointFor(t, b, portB)

	handshake := make([]byte, 148)
	handshake[0] = 1 // WireGuard handshake initiation
	if err := a.Send([][]byte{handshake}, ep); err != nil {
		t.Fatal(err)
	}

	decoys := 0
	for i := 0; i < 5; i++ {
		got, ok := receiveOne(t, b.receive)
		if !ok {
			decoys++
			continue
		}
		if !bytes.Equal(got, handshake) {
			t.Fatal("unexpected payload after decoys")
		}
		break
	}
	if decoys != 2 {
		t.Fatalf("got %d decoys, want 2", decoys)
	}

	// A second handshake within five seconds must not produce decoys.
	if err := a.Send([][]byte{handshake}, ep); err != nil {
		t.Fatal(err)
	}
	got, ok := receiveOne(t, b.receive)
	if !ok || !bytes.Equal(got, handshake) {
		t.Fatal("second handshake did not arrive directly")
	}
}

func TestSourcePortHoppingRoundTrip(t *testing.T) {
	cfg := testBindConfig()
	cfg.SourcePortHopping = true
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	b := NewBind(testSecret(), testBindConfig())
	portB := openTestBind(t, b)
	ep := endpointFor(t, b, portB)

	payload := []byte("source hopping payload")
	if err := a.Send([][]byte{payload}, ep); err != nil {
		t.Fatal(err)
	}

	got, src := receivePayloadFrom(t, b.receive)
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch on the server side")
	}

	// The reply must arrive on the rotated source socket.
	reply := []byte("reply back")
	if err := b.Send([][]byte{reply}, src); err != nil {
		t.Fatal(err)
	}
	got = receivePayload(t, a.receive)
	if !bytes.Equal(got, reply) {
		t.Fatal("reply did not arrive through the hopped source port")
	}
}

func udpCarrier(t *testing.T, b *Bind) *UDPCarrier {
	t.Helper()
	c, ok := b.carrier.(*UDPCarrier)
	if !ok {
		t.Fatal("bind does not use a UDP carrier")
	}
	return c
}

func TestSocketRotationRetiresOldSockets(t *testing.T) {
	cfg := testBindConfig()
	cfg.SourcePortHopping = true
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	uc := udpCarrier(t, a)

	uc.mu.Lock()
	uc.hopper.grace = 0
	first := uc.hopper.current
	uc.mu.Unlock()
	portFirst := first.LocalAddr().(*net.UDPAddr).Port

	if err := uc.Rotate(); err != nil {
		t.Fatal(err)
	}
	uc.mu.Lock()
	c1 := uc.hopper.current
	uc.mu.Unlock()
	port1 := c1.LocalAddr().(*net.UDPAddr).Port

	if err := uc.Rotate(); err != nil {
		t.Fatal(err)
	}
	uc.mu.Lock()
	c2 := uc.hopper.current
	_, keptFirst := uc.hopper.sockets[first]
	_, kept1 := uc.hopper.sockets[c1]
	uc.mu.Unlock()
	port2 := c2.LocalAddr().(*net.UDPAddr).Port

	if portFirst == port1 || port1 == port2 || portFirst == port2 {
		t.Fatalf("source ports did not rotate: %d %d %d", portFirst, port1, port2)
	}
	if keptFirst {
		t.Fatal("socket from two rotations ago was not retired")
	}
	// The previous socket is protected while it is current; the next
	// rotation reaps it.
	if err := uc.Rotate(); err != nil {
		t.Fatal(err)
	}
	uc.mu.Lock()
	_, kept1 = uc.hopper.sockets[c1]
	uc.mu.Unlock()
	if kept1 {
		t.Fatal("previous socket was not retired on the next rotation")
	}
}

func TestSocketGraceKeepsOldSocket(t *testing.T) {
	cfg := testBindConfig()
	cfg.SourcePortHopping = true
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	uc := udpCarrier(t, a)

	uc.mu.Lock()
	first := uc.hopper.current
	uc.mu.Unlock()
	if err := uc.Rotate(); err != nil {
		t.Fatal(err)
	}
	uc.mu.Lock()
	_, kept := uc.hopper.sockets[first]
	uc.mu.Unlock()
	if !kept {
		t.Fatal("previous socket was closed before the grace period")
	}
}

func TestPreparedSocketActivation(t *testing.T) {
	cfg := testBindConfig()
	cfg.SourcePortHopping = true
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	uc := udpCarrier(t, a)

	uc.mu.Lock()
	first := uc.hopper.current
	uc.mu.Unlock()

	if err := uc.Prepare(); err != nil {
		t.Fatal(err)
	}
	uc.mu.Lock()
	prepared := uc.prepared
	current := uc.hopper.current
	uc.mu.Unlock()
	if prepared == nil || current != first {
		t.Fatal("Prepare changed the active socket or prepared nothing")
	}
	if err := uc.Activate(); err != nil {
		t.Fatal(err)
	}
	uc.mu.Lock()
	current = uc.hopper.current
	remaining := uc.prepared
	uc.mu.Unlock()
	if current != prepared || remaining != nil {
		t.Fatal("Activate did not switch to the prepared socket")
	}
}

func TestDisguiseFixedPerSlot(t *testing.T) {
	b := NewBind(testSecret(), BindConfig{
		Epoch:     testEpochConfig(),
		Disguises: []Disguise{quicDisguise{}, stunDisguise{}},
	})
	openTestBind(t, b)
	b.activeDisguise.Store(0)
	b.beginSlot()
	before := b.currentDisguise().Name()

	b.switchPersonality() // changes the next slot only
	if got := b.currentDisguise().Name(); got != before {
		t.Fatalf("disguise changed mid-slot: %s -> %s", before, got)
	}
	b.beginSlot()
	if got := b.currentDisguise().Name(); got == before {
		t.Fatal("new slot did not pick up the switched disguise")
	}
}

func TestAutoSwitchToTCP(t *testing.T) {
	engine := NewEpochEngine(testSecret(), testEpochConfig())
	tcpServer := NewTCPCarrier(TCPCarrierConfig{
		Role: "server", SelfSNI: "vpn.test.lab", SendQueueSize: 8, Engine: engine,
	})
	port, err := tcpServer.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpServer.Close()

	cfg := testBindConfig()
	cfg.TCPFallback = TCPFallbackConfig{Enabled: true, SelfSNI: "vpn.test.lab"}
	cli := NewBind(testSecret(), cfg)
	openTestBind(t, cli)

	// Simulate a UDP path that stopped answering.
	cli.rotationsWithoutRx.Store(2)
	cli.recvMark.Store(time.Now().Add(-time.Minute).UnixNano())
	cli.sentSinceMark.Store(20000)
	cli.lastRotate.Store(0)
	cli.maybeRotate(cli.cache.currentKeys(cli.now()))

	if _, ok := cli.getCarrier().(*TCPCarrier); !ok {
		t.Fatal("bind did not switch to the TCP carrier")
	}

	// The carrier switched; the packet is accepted by it. Actual delivery
	// over TCP is covered by TestTCPCarrierExchange.
	ep := &Endpoint{AddrPort: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}
	if err := cli.Send([][]byte{[]byte("over tcp")}, ep); err != nil {
		t.Fatal(err)
	}
}

func dualCarrierOf(t *testing.T, b *Bind) *dualCarrier {
	t.Helper()
	c, ok := b.getCarrier().(*dualCarrier)
	if !ok {
		t.Fatal("bind does not use a dual carrier")
	}
	return c
}

// TestDualListenUDPToTCPFailover is the end-to-end version of the Phase 7
// exam: the server listens on UDP and TCP at once, the client starts on UDP,
// UDP dies, the client's FSM moves to the TCP carrier and the exchange keeps
// going without any server-side action.
func TestDualListenUDPToTCPFailover(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		SelfSNI:       "vpn.test.lab",
		ListenAddr:    netip.MustParseAddrPort("127.0.0.1:0"),
		SendQueueSize: 8,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cliCfg := testBindConfig()
	cliCfg.TCPFallback = TCPFallbackConfig{Enabled: true, SelfSNI: "vpn.test.lab", SendQueueSize: 8}
	cliCfg.StallTimeoutMS = 100
	cliCfg.StallBytes = 512
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	serverAddr := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}

	// UDP phase, both directions.
	for i := 0; i < 3; i++ {
		payload := []byte(fmt.Sprintf("udp-payload-%d", i))
		if err := cli.Send([][]byte{payload}, serverAddr); err != nil {
			t.Fatalf("udp send: %v", err)
		}
		got, cliEp := receivePayloadFrom(t, srv.receive)
		if !bytes.Equal(got, payload) {
			t.Fatalf("server got %q over UDP", got)
		}
		reply := []byte(fmt.Sprintf("udp-reply-%d", i))
		if err := srv.Send([][]byte{reply}, cliEp); err != nil {
			t.Fatalf("udp reply: %v", err)
		}
		if got := receivePayload(t, cli.receive); !bytes.Equal(got, reply) {
			t.Fatalf("client got %q over UDP", got)
		}
	}

	// Break UDP on the server only: its socket stops reading. Nothing else
	// changes on the server; the client must find the TCP path itself.
	dc := dualCarrierOf(t, srv)
	dc.udp.mu.Lock()
	udpSock := dc.udp.udp
	dc.udp.mu.Unlock()
	if udpSock == nil {
		t.Fatal("server UDP socket is not open")
	}
	if err := udpSock.Close(); err != nil {
		t.Fatalf("close server UDP socket: %v", err)
	}

	// Keep the stall counters moving; the background watchdog performs the
	// two blind rotations and then the switch.
	for i := 0; i < 3; i++ {
		if err := cli.Send([][]byte{bytes.Repeat([]byte{0xA5}, 256)}, serverAddr); err != nil {
			t.Fatalf("send during UDP blackout: %v", err)
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, ok := cli.getCarrier().(*TCPCarrier); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client did not switch to the TCP carrier")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// TCP phase: the server was not touched, the exchange continues.
	payload := bytes.Repeat([]byte{0xC3}, 700)
	if err := cli.Send([][]byte{payload}, serverAddr); err != nil {
		t.Fatalf("tcp send: %v", err)
	}
	cliTCPEp := receivePayloadEqual(t, srv.receive, payload)
	reply := bytes.Repeat([]byte{0x5A}, 300)
	if err := srv.Send([][]byte{reply}, cliTCPEp); err != nil {
		t.Fatalf("tcp reply: %v", err)
	}
	receivePayloadEqual(t, cli.receive, reply)
}

// receivePayloadEqual skips earlier real payloads (for example packets that
// raced the carrier switch) until want arrives.
func receivePayloadEqual(t *testing.T, fn conn.ReceiveFunc, want []byte) conn.Endpoint {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		got, ep := receivePayloadFrom(t, fn)
		if bytes.Equal(got, want) {
			return ep
		}
		if time.Now().After(deadline) {
			t.Fatalf("wanted %d bytes, last payload was %d bytes", len(want), len(got))
		}
	}
}

// TestReceiveSurvivesCarrierSwitch mirrors the device receive loop: it is
// blocked on the UDP carrier when the FSM swaps to TCP. The same call must
// resume on the new carrier instead of returning net.ErrClosed.
func TestReceiveSurvivesCarrierSwitch(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		SelfSNI:       "vpn.test.lab",
		ListenAddr:    netip.MustParseAddrPort("127.0.0.1:0"),
		SendQueueSize: 8,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cliCfg := testBindConfig()
	cliCfg.TCPFallback = TCPFallbackConfig{Enabled: true, SelfSNI: "vpn.test.lab", SendQueueSize: 8}
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	serverAddr := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}

	// Establish a UDP path and an authenticated receive mark.
	if err := cli.Send([][]byte{[]byte("hello udp")}, serverAddr); err != nil {
		t.Fatal(err)
	}
	_, cliEp := receivePayloadFrom(t, srv.receive)
	if err := srv.Send([][]byte{[]byte("udp ack")}, cliEp); err != nil {
		t.Fatal(err)
	}
	if got := receivePayload(t, cli.receive); string(got) != "udp ack" {
		t.Fatalf("client got %q over UDP", got)
	}

	// The receive loop blocks on UDP, as the device's routine does.
	type recvResult struct {
		payload []byte
		err     error
	}
	ch := make(chan recvResult, 1)
	go func() {
		buf := make([]byte, 2048)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		n, err := cli.receive([][]byte{buf}, sizes, eps)
		if err != nil {
			ch <- recvResult{err: err}
			return
		}
		if n == 1 && sizes[0] > 0 {
			ch <- recvResult{payload: append([]byte(nil), buf[:sizes[0]]...)}
			return
		}
		ch <- recvResult{}
	}()

	// Force the UDP -> TCP switch while the loop is blocked.
	cli.rotationsWithoutRx.Store(2)
	cli.recvMark.Store(time.Now().Add(-time.Minute).UnixNano())
	cli.sentSinceMark.Store(20000)
	cli.lastRotate.Store(0)
	cli.maybeRotate(cli.cache.currentKeys(cli.now()))
	if _, ok := cli.getCarrier().(*TCPCarrier); !ok {
		t.Fatal("bind did not switch to the TCP carrier")
	}

	// Traffic over TCP: the first client packet teaches the server the new
	// peer endpoint, then the server answers it.
	if err := cli.Send([][]byte{[]byte("hello tcp")}, serverAddr); err != nil {
		t.Fatal(err)
	}
	_, tcpEp := receivePayloadFrom(t, srv.receive)
	if err := srv.Send([][]byte{[]byte("tcp ack")}, tcpEp); err != nil {
		t.Fatal(err)
	}

	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("receive returned after carrier switch: %v", r.err)
		}
		if string(r.payload) != "tcp ack" {
			t.Fatalf("receive got %q, want tcp ack", r.payload)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("blocked receive did not resume on the TCP carrier")
	}
}

// TestTCPFallbackUsesCanonicalPort covers the live-lab failure mode: WireGuard
// roams its endpoint to a hopped UDP source port, but the TCP fallback must
// dial the configured TLS port.
func TestTCPFallbackUsesCanonicalPort(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		SelfSNI:       "vpn.test.lab",
		ListenAddr:    netip.MustParseAddrPort("127.0.0.1:0"),
		SendQueueSize: 8,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cliCfg := testBindConfig()
	cliCfg.TCPFallback = TCPFallbackConfig{Enabled: true, SelfSNI: "vpn.test.lab", SendQueueSize: 8}
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	if _, err := cli.ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Fatal(err)
	}

	// Force the switch without any UDP traffic.
	cli.rotationsWithoutRx.Store(2)
	cli.recvMark.Store(time.Now().Add(-time.Minute).UnixNano())
	cli.sentSinceMark.Store(20000)
	cli.lastRotate.Store(0)
	cli.maybeRotate(cli.cache.currentKeys(cli.now()))
	if _, ok := cli.getCarrier().(*TCPCarrier); !ok {
		t.Fatal("bind did not switch to the TCP carrier")
	}

	// The WireGuard endpoint roamed to a hopped UDP port (dead here).
	roamed := &Endpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:9")}
	payload := []byte("canonical tcp")
	if err := cli.Send([][]byte{payload}, roamed); err != nil {
		t.Fatalf("send over TCP: %v", err)
	}
	receivePayloadEqual(t, srv.receive, payload)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTCPFailbackToUDP is the full UDP -> TCP -> UDP cycle: UDP dies, the
// client moves to TCP, UDP comes back and the soft probe returns the client
// to UDP without touching wg0 (in this test: without touching the Bind).
func TestTCPFailbackToUDP(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		SelfSNI:       "vpn.test.lab",
		ListenAddr:    netip.MustParseAddrPort("127.0.0.1:0"),
		SendQueueSize: 8,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cliCfg := testBindConfig()
	cliCfg.TCPFallback = TCPFallbackConfig{
		Enabled:          true,
		SelfSNI:          "vpn.test.lab",
		SendQueueSize:    8,
		FailbackInterval: 50 * time.Millisecond,
		FailbackTimeout:  time.Second,
	}
	cliCfg.StallTimeoutMS = 100
	cliCfg.StallBytes = 512
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	serverAddr := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
	if _, err := cli.ParseEndpoint(serverAddr.AddrPort.String()); err != nil {
		t.Fatal(err)
	}

	// Run the server's receive side like the device does: the failback probe
	// is answered from inside Bind.receive, so it needs a live consumer.
	type inbound struct {
		payload []byte
		ep      conn.Endpoint
	}
	inCh := make(chan inbound, 64)
	go func() {
		for {
			buf := make([]byte, 2048)
			sizes := []int{0}
			eps := []conn.Endpoint{nil}
			n, err := srv.receive([][]byte{buf}, sizes, eps)
			if err != nil {
				return
			}
			if n == 1 && sizes[0] > 0 {
				inCh <- inbound{payload: append([]byte(nil), buf[:sizes[0]]...), ep: eps[0]}
			}
		}
	}()

	exchange := func(payload []byte) {
		t.Helper()
		if err := cli.Send([][]byte{payload}, serverAddr); err != nil {
			t.Fatalf("send %q: %v", payload, err)
		}
		var ep conn.Endpoint
		deadline := time.After(15 * time.Second)
		for ep == nil {
			select {
			case in := <-inCh:
				if bytes.Equal(in.payload, payload) {
					ep = in.ep
				}
			case <-deadline:
				t.Fatalf("server did not get %q", payload)
			}
		}
		reply := append([]byte("re:"), payload...)
		if err := srv.Send([][]byte{reply}, ep); err != nil {
			t.Fatalf("reply %q: %v", reply, err)
		}
		receivePayloadEqual(t, cli.receive, reply)
	}

	exchange([]byte("udp-1"))

	// Break server UDP, then let the stall FSM move the client to TCP.
	dc := dualCarrierOf(t, srv)
	dc.udp.mu.Lock()
	udpSock := dc.udp.udp
	dc.udp.mu.Unlock()
	if udpSock == nil {
		t.Fatal("server UDP socket is not open")
	}
	if err := udpSock.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = cli.Send([][]byte{bytes.Repeat([]byte{0xA5}, 256)}, serverAddr)
	}
	waitFor(t, 15*time.Second, func() bool {
		_, ok := cli.getCarrier().(*TCPCarrier)
		return ok
	}, "client switch to TCP")
	exchange([]byte("tcp-1"))

	// Restore server UDP on the same port and start its pump again.
	newSock, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		t.Fatalf("reopen server UDP: %v", err)
	}
	dc.udp.mu.Lock()
	dc.udp.udp = newSock
	dc.udp.mu.Unlock()
	dc.mu.Lock()
	recv, done := dc.recv, dc.done
	dc.mu.Unlock()
	dc.wg.Add(1)
	go dc.pump(dc.udp, transportUDP, recv, done)

	// The soft probe must notice UDP and move the client back.
	waitFor(t, 15*time.Second, func() bool {
		_, ok := cli.getCarrier().(*UDPCarrier)
		return ok
	}, "client failback to UDP")
	exchange([]byte("udp-2"))
}

// TestTCPServerReapsIdleSession checks that a silent TCP peer is closed by
// the read deadline and removed from both the peer and routing maps.
func TestTCPServerReapsIdleSession(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.TCPFallback = TCPFallbackConfig{
		Enabled:       true,
		SelfSNI:       "vpn.test.lab",
		ListenAddr:    netip.MustParseAddrPort("127.0.0.1:0"),
		SendQueueSize: 8,
		IdleTimeout:   150 * time.Millisecond,
	}
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)
	dc := dualCarrierOf(t, srv)

	cliCfg := testBindConfig()
	cliCfg.TCPFallback = TCPFallbackConfig{Enabled: true, Force: true, SelfSNI: "vpn.test.lab", SendQueueSize: 8}
	cli := NewBind(testSecret(), cliCfg)
	openTestBind(t, cli)

	payload := []byte("idle peer")
	serverAddr := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
	if err := cli.Send([][]byte{payload}, serverAddr); err != nil {
		t.Fatal(err)
	}
	receivePayloadEqual(t, srv.receive, payload)

	peerCount := func() int {
		dc.tcp.mu.Lock()
		defer dc.tcp.mu.Unlock()
		return len(dc.tcp.peers)
	}
	routeCount := func() int {
		dc.mu.Lock()
		defer dc.mu.Unlock()
		return len(dc.peers)
	}
	if peerCount() != 1 || routeCount() != 1 {
		t.Fatalf("before reap: peers=%d routes=%d, want 1/1", peerCount(), routeCount())
	}
	waitFor(t, 5*time.Second, func() bool { return peerCount() == 0 && routeCount() == 0 },
		"idle TCP session cleanup")
}

// TestCarrierReopenAfterClose mirrors device.BindUpdate: the same Bind (and
// the same carrier objects) is closed and reopened when listen_port is set.
func TestCarrierReopenAfterClose(t *testing.T) {
	srv := NewBind(testSecret(), BindConfig{
		Epoch: testEpochConfig(),
		TCPFallback: TCPFallbackConfig{
			Enabled:    true,
			SelfSNI:    "vpn.test.lab",
			ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		},
	})
	if _, _, err := srv.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: the old closeOnce/done state deadlocked here.
	type openResult struct {
		port uint16
		err  error
	}
	ch := make(chan openResult, 1)
	go func() {
		_, port, err := srv.Open(0)
		ch <- openResult{port: port, err: err}
	}()
	var port uint16
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		port = r.port
	case <-time.After(5 * time.Second):
		t.Fatal("reopen after close hung")
	}

	// The reopened carrier still moves packets.
	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)
	payload := []byte("after reopen")
	if err := cli.Send([][]byte{payload}, endpointFor(t, srv, port)); err != nil {
		t.Fatal(err)
	}
	if got := receivePayload(t, srv.receive); !bytes.Equal(got, payload) {
		t.Fatalf("server got %q after reopen", got)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDualCarrierCloseStopsPumps(t *testing.T) {
	srv := NewBind(testSecret(), BindConfig{
		Epoch: testEpochConfig(),
		TCPFallback: TCPFallbackConfig{
			Enabled:    true,
			SelfSNI:    "vpn.test.lab",
			ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		},
	})
	openTestBind(t, srv)
	dualCarrierOf(t, srv)

	done := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not stop the dual-carrier pumps")
	}
	// A second Close is a no-op and must not hang either.
	if err := srv.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestStallRotationCap(t *testing.T) {
	cfg := testBindConfig()
	cfg.PortHopping = true
	cfg.SourcePortHopping = true
	cfg.Epoch.BasePort = 20000
	cfg.Epoch.PortSpan = 100
	cfg.StallTimeoutMS = 1000
	cfg.StallBytes = 1024
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	keys := a.cache.currentKeys(time.Now())

	a.recvMark.Store(time.Now().Add(-2 * time.Second).UnixNano())
	a.sentSinceMark.Store(4096)
	a.lastRotate.Store(0)
	a.rotationsWithoutRx.Store(2)
	a.maybeRotate(keys)
	if a.lastRotate.Load() != 0 {
		t.Fatal("rotated after two silent rotations")
	}

	a.markReceived()
	a.recvMark.Store(time.Now().Add(-2 * time.Second).UnixNano())
	a.sentSinceMark.Store(4096)
	a.maybeRotate(keys)
	if a.lastRotate.Load() == 0 {
		t.Fatal("did not rotate after a receive reset the counter")
	}
}

func TestStallRotation(t *testing.T) {
	cfg := testBindConfig()
	cfg.PortHopping = true
	cfg.SourcePortHopping = true
	cfg.Epoch.BasePort = 20000
	cfg.Epoch.PortSpan = 100
	cfg.StallTimeoutMS = 1000
	cfg.StallBytes = 1024
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)

	keys := a.cache.currentKeys(time.Now())

	// Before any authenticated receive, a stall must not rotate.
	a.recvMark.Store(0)
	a.sentSinceMark.Store(4096)
	a.maybeRotate(keys)
	if _, ok := a.currentPortOverride(keys.EpochID); ok {
		t.Fatal("rotated before any authenticated receive")
	}

	uc := udpCarrier(t, a)
	uc.mu.Lock()
	first := uc.hopper.current
	uc.mu.Unlock()

	// A silent peer while sending triggers rotation.
	a.recvMark.Store(time.Now().Add(-2 * time.Second).UnixNano())
	a.sentSinceMark.Store(4096)
	a.maybeRotate(keys)

	port, ok := a.currentPortOverride(keys.EpochID)
	if !ok {
		t.Fatal("destination port was not overridden")
	}
	if port < 20000 || port >= 20100 {
		t.Fatalf("override port %d outside the pool", port)
	}
	uc.mu.Lock()
	rotated := uc.hopper.current
	uc.mu.Unlock()
	if rotated == first {
		t.Fatal("source port was not rotated")
	}

	// Receiving again keeps the recovered port for this epoch...
	a.markReceived()
	if _, ok := a.currentPortOverride(keys.EpochID); !ok {
		t.Fatal("override dropped after a successful receive within the epoch")
	}
	// ...but it must not leak into the next epoch.
	if _, ok := a.currentPortOverride(keys.EpochID + 1); ok {
		t.Fatal("override leaked into the next epoch")
	}
}

// TestQUICUsesCanonicalPort: nDPI 6.1 flags QUIC on a random hopping port as
// "Known Proto on Non Std Port" (risk score 50). QUIC must leave via 443 even
// with port hopping enabled.
func TestQUICUsesCanonicalPort(t *testing.T) {
	b := NewBind(testSecret(), BindConfig{
		Disguises:   []Disguise{quicDisguise{}},
		PortHopping: true,
	})
	defer b.Close()
	if got := b.destinationPort(EpochKeys{}); got != 443 {
		t.Fatalf("QUIC destination port = %d, want 443", got)
	}
}

// TestForceDisablesFailback: tcp_fallback.force pins the client to TCP; the
// soft UDP probe must not switch it back behind the user's back.
func TestForceDisablesFailback(t *testing.T) {
	b := NewBind(testSecret(), BindConfig{
		TCPFallback: TCPFallbackConfig{Enabled: true, Force: true, SelfSNI: "vpn.test.lab", SendQueueSize: 8},
	})
	defer b.Close()
	if !b.tcpOnly() {
		t.Fatal("Force=true did not select the TCP carrier")
	}
	b.lastPeer.Store(&Endpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:9")})
	b.maybeFailbackToUDP()
	if b.lastFailbackProbe.Load() != 0 {
		t.Fatal("failback probe started despite Force=true")
	}
}

// quotaNet simulates a strict per-5-tuple bidirectional UDP byte quota
// (like `nft ct bytes greater 16384 drop` in Exam D1).
type quotaNet struct {
	mu       sync.Mutex
	quota    int
	flows    map[[2]uint16]int
	dropped  int
	prewarms int
	rotates  int
	nextPort uint16
	cliPort  uint16
	warmPort uint16
	srvPort  uint16
	toCli    chan quotaPkt
	toSrv    chan quotaPkt
	closed   bool
	done     chan struct{}
}

type quotaPkt struct {
	data []byte
	from netip.AddrPort
}

func newQuotaNet(quota int) *quotaNet {
	return &quotaNet{
		quota:    quota,
		flows:    make(map[[2]uint16]int),
		nextPort: 40000,
		cliPort:  39999,
		srvPort:  51820,
		toCli:    make(chan quotaPkt, 256),
		toSrv:    make(chan quotaPkt, 256),
		done:     make(chan struct{}),
	}
}

func (q *quotaNet) close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.done)
	}
	q.mu.Unlock()
}

type quotaCarrier struct {
	net    *quotaNet
	server bool
}

func (c *quotaCarrier) Open(port uint16) (uint16, error) {
	if c.server {
		return c.net.srvPort, nil
	}
	return c.net.cliPort, nil
}

func (c *quotaCarrier) Close() error {
	c.net.close()
	return nil
}

func (c *quotaCarrier) SetMark(uint32) error { return nil }
func (c *quotaCarrier) BatchSize() int       { return 1 }

func (c *quotaCarrier) Prepare() error {
	if c.server {
		return nil
	}
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	if c.net.warmPort == 0 {
		c.net.warmPort = c.net.nextPort
		c.net.nextPort++
		c.net.prewarms++
	}
	return nil
}

func (c *quotaCarrier) Activate() error {
	if c.server {
		return nil
	}
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	if c.net.warmPort != 0 {
		c.net.cliPort = c.net.warmPort
		c.net.warmPort = 0
	} else {
		c.net.cliPort = c.net.nextPort
		c.net.nextPort++
	}
	c.net.rotates++
	return nil
}

func (c *quotaCarrier) Rotate() error { return c.Activate() }

func (c *quotaCarrier) SendTo(pkt []byte, dst netip.AddrPort) error {
	c.net.mu.Lock()
	if c.net.closed {
		c.net.mu.Unlock()
		return net.ErrClosed
	}
	var key [2]uint16
	var from netip.AddrPort
	var ch chan quotaPkt
	if c.server {
		key = [2]uint16{dst.Port(), c.net.srvPort}
		from = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.net.srvPort)
		ch = c.net.toCli
	} else {
		key = [2]uint16{c.net.cliPort, dst.Port()}
		from = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.net.cliPort)
		ch = c.net.toSrv
	}
	if c.net.flows[key]+len(pkt) > c.net.quota {
		c.net.dropped++
		c.net.mu.Unlock()
		return nil
	}
	c.net.flows[key] += len(pkt)
	c.net.mu.Unlock()

	cp := append([]byte(nil), pkt...)
	select {
	case ch <- quotaPkt{data: cp, from: from}:
	case <-c.net.done:
		return net.ErrClosed
	}
	return nil
}

func (c *quotaCarrier) Receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	ch := c.net.toCli
	if c.server {
		ch = c.net.toSrv
	}
	select {
	case p := <-ch:
		n := copy(bufs[0], p.data)
		sizes[0] = n
		eps[0] = &Endpoint{AddrPort: p.from}
		return 1, nil
	case <-c.net.done:
		return 0, net.ErrClosed
	}
}

// TestBindUDP16KBQuotaBulkDownload is the regression test for Exam D1 (Bug 3):
// under a strict 16,384-byte bidirectional per-5-tuple quota, a 200 KB bulk
// download (server->client heavy, with client ACKs) must complete cleanly
// without stalling or exceeding the quota on any 5-tuple, even when
// MaxRotationsPerEpoch is small (4) and traffic runs faster than 50 ms/hop.
func TestBindUDP16KBQuotaBulkDownload(t *testing.T) {
	qnet := newQuotaNet(16384)
	defer qnet.close()

	srvCfg := testBindConfig()
	srvCfg.Carrier = &quotaCarrier{net: qnet, server: true}
	srvCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	srv := NewBind(testSecret(), srvCfg)
	if _, _, err := srv.Open(qnet.srvPort); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cliCfg := testBindConfig()
	cliCfg.Carrier = &quotaCarrier{net: qnet, server: false}
	cliCfg.SourcePortHopping = true
	cliCfg.MaxRotationsPerEpoch = 4 // must NOT cap genuine byte-budget rotations
	cliCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	cliCfg.Hopping = HoppingSchedule{
		Mode:        HoppingHybrid,
		Selection:   SelectEpochDeterministic,
		IntervalMin: 5 * time.Second,
		IntervalMax: 10 * time.Second,
		BytesMin:    8192,
		BytesMax:    10240,
	}
	cli := NewBind(testSecret(), cliCfg)
	if _, _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	serverEP := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), qnet.srvPort)}

	// Track server's latest known client endpoint (simulating WireGuard roaming).
	var peerMu sync.Mutex
	var latestClientEP *Endpoint
	clientReady := make(chan struct{}, 1)

	// Server receive loop: updates roaming endpoint whenever client sends an ACK.
	srvRecvDone := make(chan struct{})
	go func() {
		defer close(srvRecvDone)
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		for {
			n, err := srv.receive([][]byte{buf}, sizes, eps)
			if err != nil {
				return
			}
			if n == 0 || sizes[0] == 0 {
				continue
			}
			if ep, ok := eps[0].(*Endpoint); ok {
				peerMu.Lock()
				first := latestClientEP == nil
				latestClientEP = ep
				peerMu.Unlock()
				if first {
					clientReady <- struct{}{}
				}
			}
		}
	}()

	// Client sends initial request to establish the server's peer endpoint.
	if err := cli.Send([][]byte{[]byte("GET /200kb")}, serverEP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-clientReady:
	case <-time.After(2 * time.Second):
		t.Fatal("server never received initial request")
	}

	const (
		chunkSize   = 1200
		totalChunks = 175 // 175 * 1200 B = 210 KB (> 200 KB)
	)

	// Client receive loop: receives bulk chunks and sends an ACK every 2 chunks
	// (like TCP delayed ACK), triggering WireGuard roaming after each rotation.
	var recvBytes atomic.Int64
	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		ack := make([]byte, 64)
		copy(ack, "ACK")
		chunks := 0
		for chunks < totalChunks {
			n, err := cli.receive([][]byte{buf}, sizes, eps)
			if err != nil {
				return
			}
			if n == 0 || sizes[0] == 0 {
				continue
			}
			recvBytes.Add(int64(sizes[0]))
			chunks++
			if chunks%2 == 0 {
				if err := cli.Send([][]byte{ack}, serverEP); err != nil {
					return
				}
			}
		}
	}()

	// Server blasts 210 KB at high rate (2 chunks per tiny pacing step so ACKs
	// interleave realistically without stalling).
	chunk := bytes.Repeat([]byte{0x55}, chunkSize)
	for i := 0; i < totalChunks; i++ {
		peerMu.Lock()
		ep := latestClientEP
		peerMu.Unlock()
		if err := srv.Send([][]byte{chunk}, ep); err != nil {
			t.Fatal(err)
		}
		if i%2 == 1 {
			time.Sleep(time.Millisecond)
		}
	}

	select {
	case <-cliDone:
	case <-time.After(5 * time.Second):
		qnet.mu.Lock()
		dropped, rotates, prewarms := qnet.dropped, qnet.rotates, qnet.prewarms
		qnet.mu.Unlock()
		t.Fatalf("200 KB download stalled: got %d/%d bytes (dropped=%d rotates=%d prewarms=%d)",
			recvBytes.Load(), totalChunks*chunkSize, dropped, rotates, prewarms)
	}

	qnet.close()
	<-srvRecvDone

	qnet.mu.Lock()
	dropped := qnet.dropped
	rotates := qnet.rotates
	prewarms := qnet.prewarms
	maxFlow := 0
	for _, b := range qnet.flows {
		if b > maxFlow {
			maxFlow = b
		}
	}
	qnet.mu.Unlock()

	if dropped != 0 {
		t.Fatalf("quota dropped %d packets (rotates=%d prewarms=%d maxFlow=%d)", dropped, rotates, prewarms, maxFlow)
	}
	if maxFlow > 16384 {
		t.Fatalf("max flow bytes = %d, exceeds 16384 quota", maxFlow)
	}
	if rotates <= cliCfg.MaxRotationsPerEpoch {
		t.Fatalf("expected >%d byte-budget rotations for 210 KB download, got %d", cliCfg.MaxRotationsPerEpoch, rotates)
	}
	if prewarms == 0 {
		t.Fatal("expected Prepare() pre-warming to run during byte-budget hopping")
	}
}

func TestCoverOnlyOneWayFlowSkipsStallRotation(t *testing.T) {
	cfg := testBindConfig()
	cfg.PortHopping = true
	cfg.SourcePortHopping = true
	cfg.Epoch.BasePort = 20000
	cfg.Epoch.PortSpan = 100
	cfg.StallTimeoutMS = 100
	cfg.StallBytes = 1024
	b := NewBind(testSecret(), cfg)
	openTestBind(t, b)
	keys := b.cache.currentKeys(time.Now())
	b.recvMark.Store(time.Now().Add(-time.Second).UnixNano())
	b.sentSinceMark.Store(4096)
	b.slotSawCover.Store(true)
	b.slotHasReply.Store(false)
	b.maybeRotate(keys)
	if b.lastRotate.Load() != 0 {
		t.Fatal("cover-only one-way flow triggered emergency stall rotation")
	}
	// A real WG payload reply re-enables normal stall detection.
	b.slotHasReply.Store(true)
	b.maybeRotate(keys)
	if b.lastRotate.Load() == 0 {
		t.Fatal("flow with a WG reply did not rotate on stall")
	}
}

func TestAdaptiveQuotaLowByteStallResetsAndRotates(t *testing.T) {
	cfg := testBindConfig()
	cfg.PortHopping = true
	cfg.SourcePortHopping = true
	cfg.Epoch.BasePort = 20000
	cfg.Epoch.PortSpan = 100
	cfg.StallTimeoutMS = 100
	cfg.Hopping = HoppingSchedule{
		Mode: HoppingHybrid, Selection: SelectEpochDeterministic,
		IntervalMin: time.Second, IntervalMax: 90 * time.Second,
		BytesMin: 128 << 10, BytesMax: 4 << 20,
		Adaptive: true, QuotaBytesMin: 8192, QuotaBytesMax: 11264,
		QuotaTriggerMin: 12 << 10, QuotaTriggerMax: 32 << 10, QuotaRecoverAfter: 4,
	}
	b := NewBind(testSecret(), cfg)
	openTestBind(t, b)
	b.enterQuotaMode(16 << 10)
	b.adaptive.mu.Lock()
	b.adaptive.level = 3 // normal-budget recovery probe
	b.adaptive.mu.Unlock()
	b.bytesOnPair.Store(4096) // below nominal 12 KiB trigger
	b.recvMark.Store(time.Now().Add(-200 * time.Millisecond).UnixNano())
	b.lastSend.Store(time.Now().Add(-200 * time.Millisecond).UnixNano())
	b.lastRotate.Store(0)
	b.maybeAdaptiveQuotaStall()
	st := b.AdaptiveHoppingState()
	if st.Mode != "quota" || st.Level != 0 {
		t.Fatalf("low-byte stall did not reset to quota level 0: %+v", st)
	}
	if b.lastRotate.Load() == 0 {
		t.Fatal("low-byte stall did not rotate")
	}
}
