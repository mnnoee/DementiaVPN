package dtl

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dementia/conn"
)

func TestAdaptiveHoppingExpansionFSM(t *testing.T) {
	cfg := testBindConfig()
	cfg.Hopping = HoppingSchedule{
		Mode:              HoppingHybrid,
		Selection:         SelectEpochDeterministic,
		IntervalMin:       15 * time.Second,
		IntervalMax:       60 * time.Second,
		BytesMin:          256 << 10,
		BytesMax:          2 << 20,
		Adaptive:          true,
		QuotaBytesMin:     8192,
		QuotaBytesMax:     11264,
		QuotaTriggerMin:   12 << 10,
		QuotaTriggerMax:   32 << 10,
		QuotaRecoverAfter: 2,
	}
	b := NewBind(testSecret(), cfg)

	st := b.AdaptiveHoppingState()
	if !st.Enabled || st.Mode != "normal" || st.BudgetMin != 256<<10 || st.BudgetMax != 2<<20 {
		t.Fatalf("unexpected initial adaptive state: %+v", st)
	}
	if b.enterQuotaMode(11 << 10) {
		t.Fatal("enterQuotaMode accepted bytes below trigger window")
	}
	if b.enterQuotaMode(33 << 10) {
		t.Fatal("enterQuotaMode accepted bytes above trigger window")
	}
	if !b.enterQuotaMode(16 << 10) {
		t.Fatal("enterQuotaMode rejected 16 KiB stall")
	}
	st = b.AdaptiveHoppingState()
	if st.Mode != "quota" || st.Level != 0 || st.BudgetMin != 8192 || st.BudgetMax != 11264 || st.LastStallBytes != 16<<10 {
		t.Fatalf("unexpected quota level 0 state: %+v", st)
	}

	wantLevels := []struct{ level, lo, hi int }{
		{1, 8192 + 2048, 11264 + 2048},
		{2, 8192 + 4096, 11264 + 4096},
		{3, 256 << 10, 2 << 20},
	}
	prevLevel := 0
	for _, want := range wantLevels {
		b.noteAdaptiveSuccess()
		if got := b.AdaptiveHoppingState(); got.Level != prevLevel {
			t.Fatalf("level advanced too early: %+v", got)
		}
		b.noteAdaptiveSuccess()
		got := b.AdaptiveHoppingState()
		if got.Mode != "quota" || got.Level != want.level || got.BudgetMin != want.lo || got.BudgetMax != want.hi {
			t.Fatalf("unexpected state after expansion to level %d: %+v", want.level, got)
		}
		prevLevel = want.level
	}
	// A full normal-budget flow completes without a new stall -> normal mode.
	b.noteAdaptiveSuccess()
	b.noteAdaptiveSuccess()
	got := b.AdaptiveHoppingState()
	if got.Mode != "normal" || got.BudgetMin != 256<<10 || got.BudgetMax != 2<<20 {
		t.Fatalf("did not recover to normal mode: %+v", got)
	}
	// A 16 KiB stall in quota/probe mode always drops straight back to level 0.
	if !b.enterQuotaMode(20 << 10) {
		t.Fatal("second quota stall not recognized")
	}
	got = b.AdaptiveHoppingState()
	if got.Mode != "quota" || got.Level != 0 || got.BudgetMin != 8192 {
		t.Fatalf("stall did not reset expansion: %+v", got)
	}
	if got.Stalls != 2 {
		t.Fatalf("stalls = %d, want 2", got.Stalls)
	}
}

func (q *quotaNet) setQuota(v int) {
	q.mu.Lock()
	q.quota = v
	q.mu.Unlock()
}

// TestBindAdaptiveHoppingQuotaDownload covers the adaptive byte-budget FSM
// end to end under -race:
//
//  1. Normal stealth mode keeps a 20 KiB download flow on one 5-tuple (the old
//     8-11 KiB fixed budget would already have rotated several times).
//  2. A 16 KiB per-flow throttle is then enabled on the carrier.
//  3. The flow stalls at ~20 KiB (inside the 12-32 KiB trigger window); the
//     client watchdog switches to quota mode and rotates to a fresh source
//     port, shrinking the byte budget to 8-11 KiB.
//  4. The remaining download (210 KiB total) completes through repeated
//     quota-mode rotations without exceeding the 16 KiB per-flow quota.
func TestBindAdaptiveHoppingQuotaDownload(t *testing.T) {
	qnet := newQuotaNet(1 << 30) // quota disabled during the normal-mode phase
	defer qnet.close()

	srvCfg := testBindConfig()
	srvCfg.Carrier = &quotaCarrier{net: qnet, server: true}
	srvCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	srvCfg.Profile = &TrafficProfile{Name: "raw", SizeQuantiles: []int{1}, MaxPacketSize: MaxUDPPayload}
	srvCfg.Hopping = HoppingSchedule{Mode: HoppingOff, Selection: SelectEpochDeterministic}
	srv := NewBind(testSecret(), srvCfg)
	if _, _, err := srv.Open(qnet.srvPort); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cliCfg := testBindConfig()
	cliCfg.Carrier = &quotaCarrier{net: qnet, server: false}
	cliCfg.SourcePortHopping = true
	cliCfg.StallTimeoutMS = 100
	cliCfg.StallBytes = 1024
	cliCfg.MaxRotationsPerEpoch = 1000
	cliCfg.VolumeProfile = VolumeProfileConfig{Mode: "unlimited"}
	cliCfg.Profile = &TrafficProfile{Name: "raw", SizeQuantiles: []int{1}, MaxPacketSize: MaxUDPPayload}
	cliCfg.Hopping = HoppingSchedule{
		Mode:              HoppingHybrid,
		Selection:         SelectEpochDeterministic,
		IntervalMin:       15 * time.Second,
		IntervalMax:       60 * time.Second,
		BytesMin:          256 << 10,
		BytesMax:          2 << 20,
		Adaptive:          true,
		QuotaBytesMin:     8192,
		QuotaBytesMax:     11264,
		QuotaTriggerMin:   12 << 10,
		QuotaTriggerMax:   32 << 10,
		QuotaRecoverAfter: 1000, // keep quota mode for the duration of the test
	}
	cli := NewBind(testSecret(), cliCfg)
	if _, _, err := cli.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	serverEP := &Endpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), qnet.srvPort)}

	var peerMu sync.Mutex
	var latestClientEP *Endpoint
	var acked atomic.Int64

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
				latestClientEP = ep
				peerMu.Unlock()
			}
			p := buf[:sizes[0]]
			if bytes.HasPrefix(p, []byte("ACK ")) {
				if v, err := strconv.Atoi(strings.TrimSpace(string(p[4:]))); err == nil {
					for {
						old := acked.Load()
						if int64(v) <= old || acked.CompareAndSwap(old, int64(v)) {
							break
						}
					}
				}
			}
		}
	}()

	// Establish the server's peer endpoint.
	if err := cli.Send([][]byte{[]byte("GET /210kb")}, serverEP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		peerMu.Lock()
		defer peerMu.Unlock()
		return latestClientEP != nil
	}, "server peer endpoint")
	qnet.mu.Lock()
	rotationsBaseline := qnet.rotates
	qnet.mu.Unlock()

	const (
		chunkSize   = 1200
		totalChunks = 175 // 210 KiB > 16 KiB quota
		normalPhase = 10  // ~12.9 KiB outer: longer than old 8-11 KiB budget, inside trigger window
	)

	var sendMu sync.Mutex
	send := func(b *Bind, payload []byte) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return b.Send([][]byte{payload}, serverEP)
	}

	var recvBytes atomic.Int64
	var doneChunks atomic.Int64
	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		buf := make([]byte, 4096)
		sizes := []int{0}
		eps := []conn.Endpoint{nil}
		for doneChunks.Load() < totalChunks {
			n, err := cli.receive([][]byte{buf}, sizes, eps)
			if err != nil {
				return
			}
			if n == 0 || sizes[0] == 0 {
				continue
			}
			recvBytes.Add(int64(sizes[0]))
			idx := doneChunks.Add(1) - 1
			if err := send(cli, []byte(fmt.Sprintf("ACK %d", idx+1))); err != nil {
				return
			}
		}
	}()

	// The client continues to emit small control packets while idle, like a
	// WireGuard/application keepalive; after a quota rotation the next one
	// carries the new source port to the server.
	stopKeepalive := make(chan struct{})
	var keepaliveWG sync.WaitGroup
	keepaliveWG.Add(1)
	go func() {
		defer keepaliveWG.Done()
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopKeepalive:
				return
			case <-ticker.C:
				_ = send(cli, []byte("KA"))
			}
		}
	}()

	chunk := bytes.Repeat([]byte{0x5A}, chunkSize)
	sendWithRetry := func(idx int) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for {
			peerMu.Lock()
			ep := latestClientEP
			peerMu.Unlock()
			if int(acked.Load()) >= idx+1 {
				return
			}
			if ep != nil {
				if err := srv.Send([][]byte{chunk}, ep); err != nil {
					t.Fatalf("server send chunk %d: %v", idx, err)
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("chunk %d stalled (acked=%d, bytes=%d, state=%+v)",
					idx, acked.Load(), recvBytes.Load(), cli.AdaptiveHoppingState())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// Phase 1: normal adaptive mode sends ~19 KiB on one 5-tuple.
	for i := 0; i < normalPhase; i++ {
		sendWithRetry(i)
	}
	st := cli.AdaptiveHoppingState()
	if st.Mode != "normal" || st.Stalls != 0 {
		t.Fatalf("normal phase unexpectedly entered quota mode: %+v", st)
	}
	if got := cli.bytesOnPair.Load(); got < 11<<10 {
		t.Fatalf("normal flow bytesOnPair = %d, want > old 11 KiB micro-hop budget", got)
	}
	qnet.mu.Lock()
	rotationsNormal := qnet.rotates
	qnet.mu.Unlock()
	if rotationsNormal != rotationsBaseline {
		t.Fatalf("normal long flow rotated %d times before quota (baseline %d)", rotationsNormal, rotationsBaseline)
	}
	if _, ok := cli.getCarrier().(*quotaCarrier); !ok {
		t.Fatal("client carrier changed unexpectedly")
	}

	// Phase 2: a 16 KiB per-flow quota appears while the flow is ~20 KiB.
	qnet.setQuota(16384)
	for i := normalPhase; i < totalChunks; i++ {
		sendWithRetry(i)
	}

	select {
	case <-cliDone:
	case <-time.After(15 * time.Second):
		t.Fatalf("download stalled after quota: %d/%d bytes, state=%+v",
			recvBytes.Load(), totalChunks*chunkSize, cli.AdaptiveHoppingState())
	}
	close(stopKeepalive)
	keepaliveWG.Wait()
	qnet.close()
	<-srvRecvDone

	st = cli.AdaptiveHoppingState()
	if st.Mode != "quota" || st.Stalls == 0 || st.LastStallBytes < 12<<10 || st.LastStallBytes > 32<<10 {
		t.Fatalf("adaptive FSM did not enter quota mode on 16 KiB stall: %+v", st)
	}
	if st.BudgetMin < 8<<10 || st.BudgetMax > 11<<10 {
		t.Fatalf("quota budget = %d-%d, want within 8-11 KiB", st.BudgetMin, st.BudgetMax)
	}
	if got := recvBytes.Load(); got != totalChunks*chunkSize {
		t.Fatalf("downloaded %d bytes, want %d", got, totalChunks*chunkSize)
	}
	qnet.mu.Lock()
	rotations := qnet.rotates
	prewarms := qnet.prewarms
	maxFlow := 0
	for _, v := range qnet.flows {
		if v > maxFlow {
			maxFlow = v
		}
	}
	qnet.mu.Unlock()
	if rotations <= rotationsNormal {
		t.Fatalf("quota mode performed no rotations (total=%d)", rotations)
	}
	if prewarms == 0 {
		t.Fatal("expected Prepare() pre-warming during adaptive hopping")
	}
	if maxFlow > 16384 {
		t.Fatalf("max flow bytes = %d exceeds 16384 quota", maxFlow)
	}
}
