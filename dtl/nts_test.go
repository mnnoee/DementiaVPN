package dtl

import (
	"os"
	"testing"
	"time"
)

func TestNTSBootstrapDisabled(t *testing.T) {
	b := NewBind(testSecret(), testBindConfig())
	if err := b.BootstrapNTS(); err != nil {
		t.Fatalf("disabled NTS bootstrap returned error: %v", err)
	}
	if b.NTSOffset() != 0 {
		t.Fatalf("unexpected offset: %v", b.NTSOffset())
	}
}

func TestNTSBootstrapSkewedClockLive(t *testing.T) {
	if os.Getenv("DEMENTIA_NTS_LIVE") != "1" {
		t.Skip("set DEMENTIA_NTS_LIVE=1 to run live RFC 8915 NTS bootstrap")
	}
	cfg := testBindConfig()
	cfg.VRTC = VRTCConfig{
		Enabled:      true,
		NTSBootstrap: true,
		NTSServers:   []string{"time.cloudflare.com:4460"},
	}
	b := NewBind(testSecret(), cfg)
	// Simulate a client whose clock is +10 minutes ahead before startup.
	b.clock.AddDrift(10 * time.Minute)
	before := b.clock.Now()
	if err := b.BootstrapNTS(); err != nil {
		t.Fatalf("BootstrapNTS: %v", err)
	}
	corrected := b.clock.Now()
	skewBefore := before.Sub(time.Now())
	skewAfter := corrected.Sub(time.Now())
	if skewBefore < 9*time.Minute {
		t.Fatalf("test setup: initial skew %v not +10m", skewBefore)
	}
	if skewAfter < -2*time.Second || skewAfter > 2*time.Second {
		t.Fatalf("VirtualClock still skewed after NTS: %v (offset %v)", skewAfter, b.NTSOffset())
	}
	if b.NTSOffset() > -9*time.Minute {
		t.Fatalf("expected correction near -10m, got %v", b.NTSOffset())
	}
	if b.NTSServer() == "" {
		t.Fatal("NTS server not recorded")
	}
	// The corrected epoch must match a server started at true time.
	server := NewEpochEngine(testSecret(), b.cfg.Epoch)
	serverKey := server.Keys(server.EpochAt(time.Now())).HeaderKey
	clientKey := b.cache.currentKeys(b.clock.Now()).HeaderKey
	if clientKey != serverKey {
		t.Fatalf("epoch key mismatch after NTS bootstrap; tunnel would not handshake")
	}
	t.Logf("server=%s offset=%v skew_before=%v skew_after=%v epoch_match=true", b.NTSServer(), b.NTSOffset(), skewBefore, skewAfter)
}
