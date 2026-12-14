package dtl

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
