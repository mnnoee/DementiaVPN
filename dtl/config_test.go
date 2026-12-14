package dtl

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dementia.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBindConfigFromFile(t *testing.T) {
	path := writeConfig(t, `{
		"protocol_version": "dementia-v1",
		"master_secret_hex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"epoch_settings": {"min_duration_sec": 30, "max_duration_sec": 90, "allowed_drift_epochs": 1},
		"port_hopping": {"enabled": true, "base_port": 20000, "port_span": 2000},
		"probe_defense": true,
		"decoy_burst": 2,
		"source_port_hopping": true,
		"chaos_traffic": true,
		"active_profile": "quic",
		"profiles": {
			"quic": {
				"size_quantiles": {"p10": 64, "p50": 540, "p90": 1320},
				"iat_ms_quantiles": {"p10": 2.5, "p90": 80.0},
				"confabulation_prefixes_hex": ["c30000000108", "000100002112a442"]
			}
		}
	}`)
	secret, cfg, err := BindConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 || secret[0] != 0x00 || secret[31] != 0xff {
		t.Fatalf("unexpected secret: %x", secret)
	}
	if cfg.Epoch.MinDuration != 30*time.Second || cfg.Epoch.MaxDuration != 90*time.Second {
		t.Fatalf("unexpected epoch durations: %+v", cfg.Epoch)
	}
	if cfg.Epoch.BasePort != 20000 || cfg.Epoch.PortSpan != 2000 {
		t.Fatalf("unexpected port pool: %+v", cfg.Epoch)
	}
	if !cfg.PortHopping || !cfg.SourcePortHopping || !cfg.ProbeDefense || cfg.DecoyBurst != 2 {
		t.Fatalf("unexpected flags: %+v", cfg)
	}
	if cfg.Profile == nil || cfg.Profile.Name != "quic" {
		t.Fatalf("profile database not loaded: %+v", cfg.Profile)
	}
	if len(cfg.Profile.SizeQuantiles) != 3 || cfg.Profile.SizeQuantiles[0] != 64 || cfg.Profile.SizeQuantiles[2] != 1320 {
		t.Fatalf("unexpected quantiles: %v", cfg.Profile.SizeQuantiles)
	}
	if len(cfg.PaddingFragments) != 2 {
		t.Fatalf("unexpected padding fragments: %d", len(cfg.PaddingFragments))
	}
	if !cfg.ChaosTraffic || cfg.ChaosMinMS != 2 || cfg.ChaosMaxMS != 80 {
		t.Fatalf("chaos timing not derived from IAT quantiles: %+v", cfg)
	}
	if _, err := NewBindFromFile(path); err != nil {
		t.Fatalf("NewBindFromFile: %v", err)
	}
}

func TestBindConfigFromFileErrors(t *testing.T) {
	if _, _, err := BindConfigFromFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, _, err := BindConfigFromFile(writeConfig(t, `{`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if _, _, err := BindConfigFromFile(writeConfig(t, `{"master_secret_hex": "zz"}`)); err == nil {
		t.Fatal("invalid hex accepted")
	}
	if _, _, err := BindConfigFromFile(writeConfig(t, `{"master_secret_hex": "00112233"}`)); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestJSONTCPRemoteAddr(t *testing.T) {
	path := writeConfig(t, `{
		"protocol_version": "dementia-v1",
		"master_secret_hex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"tcp_fallback": {"enabled": true, "remote_addr": "10.20.2.11:443", "self_sni": "dementia.home.arpa"}
	}`)
	_, cfg, err := BindConfigFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.TCPFallback.RemoteAddr.String(); got != "10.20.2.11:443" {
		t.Fatalf("remote_addr = %q, want 10.20.2.11:443", got)
	}
}
