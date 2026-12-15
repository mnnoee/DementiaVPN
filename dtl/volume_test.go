package dtl

import (
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dementia/conn"
)

func TestRateMeterEWMA(t *testing.T) {
	var m rateMeter
	now := time.Unix(1000, 0)
	// 1000 bytes every 10 ms is 100 kB/s.
	for i := 0; i < 300; i++ {
		m.note(1000, now)
		now = now.Add(10 * time.Millisecond)
	}
	got := m.snapshot()
	if got < 80_000 || got > 120_000 {
		t.Fatalf("rate = %.0f B/s, want ~100000", got)
	}
}

func TestProfileForRate(t *testing.T) {
	small := &TrafficProfile{Name: "voice", SizeQuantiles: []int{64, 128}}
	mid := &TrafficProfile{Name: "video", SizeQuantiles: []int{600, 1000}}
	big := &TrafficProfile{Name: "bulk", SizeQuantiles: []int{1200, 1400}}
	ps := []*TrafficProfile{small, mid, big}

	if got := profileForRate(ps, 10_000, nil); got != small {
		t.Fatalf("low rate picked %v, want voice", got)
	}
	if got := profileForRate(ps, 1<<20, nil); got != mid {
		t.Fatalf("medium rate picked %v, want video", got)
	}
	if got := profileForRate(ps, 16<<20, nil); got != big {
		t.Fatalf("high rate picked %v, want bulk", got)
	}
	if got := profileForRate(nil, 16<<20, mid); got != mid {
		t.Fatalf("fallback = %v, want video", got)
	}
}

func TestSortProfilesBySize(t *testing.T) {
	ps := []*TrafficProfile{
		{Name: "big", SizeQuantiles: []int{1200, 1400}},
		{Name: "small", SizeQuantiles: []int{64, 128}},
		{Name: "mid", SizeQuantiles: []int{600, 1000}},
	}
	sortProfilesBySize(ps)
	want := []string{"small", "mid", "big"}
	for i, p := range ps {
		if p.Name != want[i] {
			t.Fatalf("position %d = %s, want %s", i, p.Name, want[i])
		}
	}
}

func TestApplyProfilesFillsVolumeProfiles(t *testing.T) {
	profiles := map[string]FileProfile{
		"bulk":  {SizeQuantiles: map[string]float64{"p50": 1300}},
		"voice": {SizeQuantiles: map[string]float64{"p50": 100}},
		"video": {SizeQuantiles: map[string]float64{"p50": 800}},
	}
	var cfg BindConfig
	applyProfiles(&cfg, profiles, "video", false)
	if len(cfg.VolumeProfiles) != 3 {
		t.Fatalf("volume profiles = %d, want 3", len(cfg.VolumeProfiles))
	}
	if cfg.VolumeProfiles[0].Name != "voice" || cfg.VolumeProfiles[2].Name != "bulk" {
		t.Fatalf("not ordered by size: %s..%s", cfg.VolumeProfiles[0].Name, cfg.VolumeProfiles[2].Name)
	}

	cfg = BindConfig{VolumeProfile: VolumeProfileConfig{Mode: "unlimited"}}
	applyProfiles(&cfg, profiles, "video", false)
	if len(cfg.VolumeProfiles) != 0 {
		t.Fatalf("unlimited mode kept %d volume profiles", len(cfg.VolumeProfiles))
	}
}

func TestVolumeProfileFromTOML(t *testing.T) {
	dir := t.TempDir()
	write := func(mode string) string {
		path := filepath.Join(dir, "cfg.toml")
		content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.volume_profile]
mode = "` + mode + `"
`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	_, cfg, err := BindConfigFromTOML(write("unlimited"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.VolumeProfile.Unlimited() {
		t.Fatalf("mode = %q, want unlimited", cfg.VolumeProfile.Mode)
	}

	_, cfg, err = BindConfigFromTOML(write("stealth"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VolumeProfile.Unlimited() {
		t.Fatalf("mode = %q, want stealth", cfg.VolumeProfile.Mode)
	}

	if _, _, err := BindConfigFromTOML(write("turbo")); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

type noopCarrier struct{}

func (noopCarrier) Open(port uint16) (uint16, error)                      { return port, nil }
func (noopCarrier) Close() error                                          { return nil }
func (noopCarrier) SetMark(uint32) error                                  { return nil }
func (noopCarrier) SendTo([]byte, netip.AddrPort) error                   { return nil }
func (noopCarrier) Receive([][]byte, []int, []conn.Endpoint) (int, error) { return 0, nil }
func (noopCarrier) BatchSize() int                                        { return 1 }
func (noopCarrier) Rotate() error                                         { return nil }
func (noopCarrier) Prepare() error                                        { return nil }
func (noopCarrier) Activate() error                                       { return nil }

func TestApplyProfilesPopulatesIATQuantiles(t *testing.T) {
	profiles := map[string]FileProfile{
		"voice": {
			SizeQuantiles: map[string]float64{"p50": 120},
			IATQuantiles:  map[string]float64{"p90": 40.0, "p10": 5.0, "p50": 20.0},
		},
	}
	var cfg BindConfig
	applyProfiles(&cfg, profiles, "voice", false)
	if len(cfg.Profile.IATQuantilesMS) != 3 {
		t.Fatalf("IATQuantilesMS len = %d, want 3", len(cfg.Profile.IATQuantilesMS))
	}
	if cfg.Profile.IATQuantilesMS[0] != 5.0 || cfg.Profile.IATQuantilesMS[2] != 40.0 {
		t.Fatalf("IATQuantilesMS not sorted: %v", cfg.Profile.IATQuantilesMS)
	}
	if len(cfg.VolumeProfiles) != 1 || len(cfg.VolumeProfiles[0].IATQuantilesMS) != 3 {
		t.Fatalf("VolumeProfiles IATQuantilesMS not populated: %+v", cfg.VolumeProfiles)
	}
}

func TestVolumeShaperStealthPacesWithVariance(t *testing.T) {
	prof := &TrafficProfile{
		Name:           "voice_call",
		SizeQuantiles:  []int{96, 160, 320},
		IATQuantilesMS: []float64{2.0, 5.0, 12.0, 25.0, 45.0},
		MaxPacketSize:  MaxUDPPayload,
	}
	shaper := newVolumeShaperSeeded(42)

	// Simulate a sustained burst across multiple VAD/DTX phases.
	now := time.Unix(1_700_000_000, 0)
	var delays []float64
	for i := 0; i < 200; i++ {
		d := shaper.Delay(prof, now)
		if i > 0 && d > 0 {
			delays = append(delays, float64(d)/float64(time.Millisecond))
		}
		// Advance clock by the actual delay plus a small processing tick.
		now = now.Add(d + 200*time.Microsecond)
	}
	if len(delays) < 100 {
		t.Fatalf("expected stealth burst to be paced, got only %d positive delays", len(delays))
	}

	var sum, sumSq float64
	minD, maxD := delays[0], delays[0]
	for _, d := range delays {
		sum += d
		sumSq += d * d
		if d < minD {
			minD = d
		}
		if d > maxD {
			maxD = d
		}
	}
	mean := sum / float64(len(delays))
	variance := sumSq/float64(len(delays)) - mean*mean
	if variance < 0 {
		variance = 0
	}
	stdDev := math.Sqrt(variance)
	cv := stdDev / mean
	if cv < 0.15 {
		t.Fatalf("shaper output is too flat (mean=%.2fms stddev=%.2fms cv=%.3f min=%.2f max=%.2f)",
			mean, stdDev, cv, minD, maxD)
	}

	// Sparse traffic arriving well after the IAT envelope must get zero delay.
	if d := shaper.Delay(prof, now.Add(2*time.Second)); d != 0 {
		t.Fatalf("sparse packet got delay %v, want 0", d)
	}

	// Concurrent callers must be race-free.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ts := now.Add(3 * time.Second)
			for i := 0; i < 50; i++ {
				_ = shaper.Delay(prof, ts)
				ts = ts.Add(time.Millisecond)
			}
		}()
	}
	wg.Wait()
}

func TestVolumeShaperUnlimitedZeroDelay(t *testing.T) {
	heavyProfile := &TrafficProfile{
		Name:           "slow_call",
		SizeQuantiles:  []int{128, 256},
		IATQuantilesMS: []float64{40.0, 80.0, 120.0},
		MaxPacketSize:  MaxUDPPayload,
	}
	ep := &Endpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:51820")}
	payload := make([]byte, 128)

	// Unlimited mode must have zero shaping delay even with a slow profile.
	unlim := NewBind(testSecret(), BindConfig{
		Carrier:       noopCarrier{},
		Profile:       heavyProfile,
		VolumeProfile: VolumeProfileConfig{Mode: "unlimited"},
	})
	if unlim.shaper != nil {
		t.Fatal("unlimited mode created a non-nil shaper")
	}
	start := time.Now()
	for i := 0; i < 20; i++ {
		if err := unlim.Send([][]byte{payload}, ep); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("unlimited mode took %v for 20 packets, want ~0 shaping delay", elapsed)
	}

	// Stealth mode with a fast-ish IAT profile must actually pace a burst.
	stealthProfile := &TrafficProfile{
		Name:           "stealth_test",
		SizeQuantiles:  []int{128, 256},
		IATQuantilesMS: []float64{3.0, 6.0, 10.0},
		MaxPacketSize:  MaxUDPPayload,
	}
	stealth := NewBind(testSecret(), BindConfig{
		Carrier:       noopCarrier{},
		Profile:       stealthProfile,
		VolumeProfile: VolumeProfileConfig{Mode: "stealth"},
	})
	if stealth.shaper == nil {
		t.Fatal("stealth mode has nil shaper")
	}
	start = time.Now()
	for i := 0; i < 10; i++ {
		if err := stealth.Send([][]byte{payload}, ep); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
		t.Fatalf("stealth mode burst completed in %v, expected soft pacing delay", elapsed)
	}
}

func TestVolumeShaperEmpiricalBurstPause(t *testing.T) {
	prof := &TrafficProfile{
		Name:           "empirical",
		SizeQuantiles:  []int{48, 1200},
		SizeHistogram:  [][2]int{{48, 2}, {1200, 8}},
		IATQuantilesMS: []float64{50, 50, 50},
		MaxPacketSize:  MaxUDPPayload,
	}
	shaper := newVolumeShaperSeeded(7)
	now := time.Unix(1_700_000_000, 0)
	zeros, pauses := 0, 0
	var maxPause time.Duration
	for i := 0; i < 2000; i++ {
		d := shaper.Delay(prof, now)
		if d == 0 {
			zeros++
		} else {
			pauses++
			if d > maxPause {
				maxPause = d
			}
		}
		now = now.Add(d + 100*time.Microsecond)
	}
	if zeros < 1500 || pauses < 50 {
		t.Fatalf("unexpected burst/pause mix: zeros=%d pauses=%d", zeros, pauses)
	}
	if maxPause > 15*time.Millisecond {
		t.Fatalf("pause %v exceeds 15ms RTP-safe cap", maxPause)
	}
	// Sparse packets (>15ms apart) must not incur extra pause.
	if d := shaper.Delay(prof, now.Add(25*time.Millisecond)); d != 0 {
		t.Fatalf("sparse packet delayed by %v", d)
	}
}

func TestAdaptiveScheduleHeavyTailOnlyNormal(t *testing.T) {
	cfg := testBindConfig()
	cfg.Hopping = HoppingSchedule{
		Mode: HoppingHybrid, Adaptive: true,
		IntervalMin: time.Second, IntervalMax: 90 * time.Second,
		BytesMin: 128 << 10, BytesMax: 4 << 20,
		QuotaBytesMin: 8192, QuotaBytesMax: 11264,
		QuotaTriggerMin: 12 << 10, QuotaTriggerMax: 32 << 10, QuotaRecoverAfter: 2,
	}
	b := NewBind(testSecret(), cfg)
	normal := b.adaptiveScheduleLocked(&b.adaptive)
	if !normal.HeavyTail {
		t.Fatal("normal adaptive schedule should enable heavy-tail sampling")
	}
	b.enterQuotaMode(16 << 10)
	quota := b.adaptiveScheduleLocked(&b.adaptive)
	if quota.HeavyTail {
		t.Fatal("quota schedule must stay bounded/uniform for 8-11 KiB compression")
	}
	if quota.BytesMin != 8192 || quota.BytesMax != 11264 {
		t.Fatalf("quota bounds changed: %d..%d", quota.BytesMin, quota.BytesMax)
	}
	b.adaptive.quota = false
	s := b.adaptiveScheduleLocked(&b.adaptive)
	if !s.HeavyTail {
		t.Fatal("normal schedule lost heavy-tail after quota recovery")
	}
}
