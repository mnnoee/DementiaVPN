package dtl

import (
	"testing"
	"time"

	"dementia/conn"
)

type bindRecvResult struct {
	payload []byte
	size    int
	err     error
}

func tryReceiveBind(b *Bind, timeout time.Duration) (bindRecvResult, bool) {
	ch := make(chan bindRecvResult, 1)
	go func() {
		buf := make([]byte, 2048)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		n, err := b.receive([][]byte{buf}, sizes, eps)
		if n > 0 && sizes[0] > 0 {
			ch <- bindRecvResult{payload: append([]byte(nil), buf[:sizes[0]]...), size: sizes[0], err: err}
			return
		}
		ch <- bindRecvResult{size: 0, err: err}
	}()
	select {
	case r := <-ch:
		return r, true
	case <-time.After(timeout):
		return bindRecvResult{}, false
	}
}

func TestReverseCoverDecoyOnNewTuple(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.Ephemeral = EphemeralSettings{Enabled: true, Role: "server"}
	srvCfg.ReverseCoverDelay = 20 * time.Millisecond
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)

	ep := endpointFor(t, srv, port)
	if err := cli.Send([][]byte{[]byte("upload")}, ep); err != nil {
		t.Fatal(err)
	}
	if got := receivePayload(t, srv.receive); string(got) != "upload" {
		t.Fatalf("server got %q", got)
	}
	// No WG reply was sent. Within the delay the server must send one
	// authenticated FlagDecoy; the client's Bind.receive consumes it as a
	// zero-length payload (sizes[0] == 0).
	res, ok := tryReceiveBind(cli, 500*time.Millisecond)
	if !ok {
		t.Fatal("timeout waiting for reverse cover decoy")
	}
	if res.err != nil {
		t.Fatalf("receive decoy: %v", res.err)
	}
	if res.size != 0 {
		t.Fatalf("expected zero-length decoy, got %d bytes", res.size)
	}
}

func TestReverseCoverSuppressedByReply(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.Ephemeral = EphemeralSettings{Enabled: true, Role: "server"}
	srvCfg.ReverseCoverDelay = 20 * time.Millisecond
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)

	ep := endpointFor(t, srv, port)
	if err := cli.Send([][]byte{[]byte("ping")}, ep); err != nil {
		t.Fatal(err)
	}
	gotPayload, gotEP := receivePayloadFrom(t, srv.receive)
	if string(gotPayload) != "ping" {
		t.Fatalf("server got %q, want ping", gotPayload)
	}
	if err := srv.Send([][]byte{[]byte("pong")}, gotEP); err != nil {
		t.Fatal(err)
	}
	// The first Bind.Send also emits the initial FlagDecoy; skip it until the
	// real pong arrives.
	deadline := time.Now().Add(time.Second)
	var payload []byte
	for {
		res, ok := tryReceiveBind(cli, time.Until(deadline))
		if !ok {
			t.Fatal("timeout waiting for pong")
		}
		if res.err != nil {
			t.Fatalf("client receive: %v", res.err)
		}
		if res.size > 0 {
			payload = res.payload
			break
		}
	}
	if string(payload) != "pong" {
		t.Fatalf("client got %q, want pong", payload)
	}
	// Wait past the cover delay: no extra decoy should follow a real reply.
	time.Sleep(60 * time.Millisecond)
	if res, ok := tryReceiveBind(cli, 50*time.Millisecond); ok && res.err == nil {
		t.Fatalf("unexpected extra packet after real reply (size=%d, err=%v)", res.size, res.err)
	}
}

func receiveBind(t *testing.T, b *Bind, timeout time.Duration) ([]byte, int) {
	t.Helper()
	res, ok := tryReceiveBind(b, timeout)
	if !ok {
		t.Fatal("timeout waiting for bind packet")
	}
	if res.err != nil {
		t.Fatalf("receive: %v", res.err)
	}
	return res.payload, res.size
}

func TestReverseCoverNewFlowAfterQuietGap(t *testing.T) {
	srvCfg := testBindConfig()
	srvCfg.Ephemeral = EphemeralSettings{Enabled: true, Role: "server"}
	srvCfg.ReverseCoverDelay = 10 * time.Millisecond
	srv := NewBind(testSecret(), srvCfg)
	port := openTestBind(t, srv)

	cli := NewBind(testSecret(), testBindConfig())
	openTestBind(t, cli)

	ep := endpointFor(t, srv, port)
	for round := 0; round < 2; round++ {
		if err := cli.Send([][]byte{[]byte("upload")}, ep); err != nil {
			t.Fatal(err)
		}
		if got := receivePayload(t, srv.receive); string(got) != "upload" {
			t.Fatalf("round %d server got %q", round, got)
		}
		res, ok := tryReceiveBind(cli, 500*time.Millisecond)
		if !ok {
			t.Fatalf("round %d timeout waiting for decoy", round)
		}
		if res.err != nil || res.size != 0 {
			t.Fatalf("round %d expected decoy, got size=%d err=%v", round, res.size, res.err)
		}
		if round == 0 {
			time.Sleep(150 * time.Millisecond)
		}
	}
}
