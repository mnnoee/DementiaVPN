package dtl

import (
	"bytes"
	mrand "math/rand"
	"testing"
	"time"

	"dementia/conn"
)

func TestChaosIntervalBounds(t *testing.T) {
	cfg := testBindConfig()
	cfg.ChaosTraffic = true
	cfg.ChaosMinMS = 100
	cfg.ChaosMaxMS = 2000
	b := NewBind(testSecret(), cfg)
	rng := mrand.New(mrand.NewSource(1))
	for i := 0; i < 2000; i++ {
		d := b.chaosInterval(rng)
		if d < 100*time.Millisecond || d > 2*time.Second {
			t.Fatalf("interval %v outside [100ms, 2s]", d)
		}
	}
}

func TestSendDecoy(t *testing.T) {
	a := NewBind(testSecret(), testBindConfig())
	b := NewBind(testSecret(), testBindConfig())
	openTestBind(t, a)
	portB := openTestBind(t, b)

	ep := endpointFor(t, b, portB).(*Endpoint)
	if err := a.sendDecoy(ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	sizes := []int{0}
	eps := []conn.Endpoint{nil}
	n, err := b.receive([][]byte{buf}, sizes, eps)
	if err != nil || n != 1 || sizes[0] != 0 {
		t.Fatalf("decoy not consumed as empty: n=%d size=%d err=%v", n, sizes[0], err)
	}
}

func TestChaosTrafficSendsDecoys(t *testing.T) {
	cfg := testBindConfig()
	cfg.ChaosTraffic = true
	cfg.ChaosMinMS = 10
	cfg.ChaosMaxMS = 20
	a := NewBind(testSecret(), cfg)
	openTestBind(t, a)
	b := NewBind(testSecret(), testBindConfig())
	portB := openTestBind(t, b)

	payload := []byte("prime")
	if err := a.Send([][]byte{payload}, endpointFor(t, b, portB)); err != nil {
		t.Fatal(err)
	}
	if got, ok := receiveOne(t, b.receive); !ok || !bytes.Equal(got, payload) {
		t.Fatal("prime packet lost")
	}

	done := make(chan bool, 1)
	go func() {
		buf := make([]byte, 2048)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		_, err := b.receive([][]byte{buf}, sizes, eps)
		done <- err == nil && sizes[0] == 0
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("expected a decoy packet")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no chaos decoy arrived")
	}
}
