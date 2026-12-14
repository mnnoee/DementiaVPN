package dtl

import (
	"testing"
	"time"
)

func TestLinkMetricsNoLoss(t *testing.T) {
	var m linkMetrics
	now := time.Now()
	for seq := uint64(0); seq < 1000; seq++ {
		m.noteRecv(seq, now.Add(time.Duration(seq)*time.Millisecond))
	}
	if m.degraded() {
		t.Fatal("clean sequence marked degraded")
	}
}

func TestLinkMetricsLoss(t *testing.T) {
	var m linkMetrics
	now := time.Now()
	seq := uint64(0)
	for i := 0; i < 500; i++ {
		seq += 3 // two packets lost between every received one
		m.noteRecv(seq, now.Add(time.Duration(i)*time.Millisecond))
	}
	if !m.degraded() {
		t.Fatal("lossy sequence not marked degraded")
	}
}

func TestLinkMetricsReorderIsNotLoss(t *testing.T) {
	var m linkMetrics
	now := time.Now()
	m.noteRecv(1, now)
	m.noteRecv(2, now.Add(time.Millisecond))
	m.noteRecv(1, now.Add(2*time.Millisecond)) // duplicate or reordered
	m.noteRecv(3, now.Add(3*time.Millisecond))
	if m.degraded() {
		t.Fatal("reordering marked as loss")
	}
}

func TestLinkMetricsLatencySpike(t *testing.T) {
	var m linkMetrics
	now := time.Now()
	for i := uint64(0); i < 100; i++ {
		m.noteRecv(i, now.Add(time.Duration(i)*5*time.Millisecond))
	}
	m.noteRecv(100, now.Add(100*5*time.Millisecond+time.Second))
	if !m.degraded() {
		t.Fatal("latency spike not detected")
	}
}

func TestLinkMetricsReset(t *testing.T) {
	var m linkMetrics
	now := time.Now()
	for i := uint64(0); i < 100; i++ {
		m.noteRecv(i*10, now.Add(time.Duration(i)*time.Millisecond))
	}
	m.reset()
	if m.degraded() {
		t.Fatal("reset did not clear degradation")
	}
	m.noteRecv(1000, now)
	if m.degraded() {
		t.Fatal("first packet after reset counted as loss")
	}
}
