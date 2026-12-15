package dtl

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBindConfigFromTOML(t *testing.T) {
	dir := t.TempDir()
	profiles := `{"profiles": {"quic": {
		"size_quantiles": {"p50": 540, "p90": 1320},
		"iat_ms_quantiles": {"p10": 2, "p90": 80},
		"confabulation_prefixes_hex": ["c30000000108"]
	}}}`
	if err := os.WriteFile(filepath.Join(dir, "profiles.db.json"), []byte(profiles), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "client.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl]
log_level = "none"
protocol_pool = "strict"
source_port_hopping = true
grace_period_ms = 1500

[dtl.hopping]
ports = "20443,20444,10000-10010"
mode = "fixed"
selection = "round_robin"
interval = "10s"

[dtl.padding]
active_profile = "quic"
profiles_file = "profiles.db.json"

[dtl.vrtc]
enabled = true
sync_interval_min = "4m"
sync_interval_max = "12m"
rtt_window_size = 8
max_slew_step = "50ms"
nts_bootstrap = true
nts_servers = ["time.cloudflare.com:4460", "nts.netnod.se:4460"]

[ephemeral]
enabled = true
role = "client"
control_addr = "10.200.0.1:7777"
pool_cidr = "10.200.0.0/24"
idle_timeout = "30s"
max_ttl = "1h"

[dtl.tcp_fallback]
enabled = true
force = true
self_sni = "vpn.my-domain.tld"
listen_addr = "10.200.0.1:443"
remote_addr = "10.20.2.11:443"
fallback_addr = "unix:/run/nginx-decoy.sock"
send_queue_size = 32
failback_interval = "1s"
failback_timeout = "500ms"
idle_timeout = "60s"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	secret, cfg, err := LoadBindConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 16 || secret[0] != 0x00 || secret[15] != 0xff {
		t.Fatalf("unexpected secret: %x", secret)
	}
	if cfg.Ports == nil || cfg.Ports.Count() != 2+11 {
		t.Fatalf("ports not parsed: %+v", cfg.Ports)
	}
	if !cfg.PortHopping {
		t.Fatal("port hopping should default to true when ports are set")
	}
	if cfg.Hopping.Mode != HoppingFixed || cfg.Hopping.Interval != 10*time.Second {
		t.Fatalf("unexpected schedule: %+v", cfg.Hopping)
	}
	if cfg.Hopping.Selection != SelectRoundRobin {
		t.Fatalf("unexpected selection: %v", cfg.Hopping.Selection)
	}
	if cfg.GracePeriod != 1500*time.Millisecond {
		t.Fatalf("unexpected grace period: %v", cfg.GracePeriod)
	}
	if cfg.Profile == nil || cfg.Profile.Name != "quic" {
		t.Fatalf("profile not loaded: %+v", cfg.Profile)
	}
	if len(cfg.Profile.SizeQuantiles) != 2 || cfg.Profile.SizeQuantiles[0] != 540 {
		t.Fatalf("unexpected quantiles: %v", cfg.Profile.SizeQuantiles)
	}
	if len(cfg.PaddingFragments) != 1 {
		t.Fatalf("unexpected padding fragments: %d", len(cfg.PaddingFragments))
	}
	if !cfg.VRTC.Enabled || cfg.VRTC.SyncIntervalMin != 4*time.Minute || cfg.VRTC.SyncIntervalMax != 12*time.Minute {
		t.Fatalf("unexpected vrtc config: %+v", cfg.VRTC)
	}
	if cfg.VRTC.RTTWindowSize != 8 || cfg.VRTC.MaxSlewStep != 50*time.Millisecond || !cfg.VRTC.NTSBootstrap {
		t.Fatalf("unexpected vrtc config: %+v", cfg.VRTC)
	}
	if len(cfg.VRTC.NTSServers) != 2 {
		t.Fatalf("unexpected nts servers: %v", cfg.VRTC.NTSServers)
	}
	if !cfg.Ephemeral.Enabled || cfg.Ephemeral.Role != "client" {
		t.Fatalf("unexpected ephemeral config: %+v", cfg.Ephemeral)
	}
	if cfg.Ephemeral.ControlAddr.String() != "10.200.0.1:7777" || cfg.Ephemeral.Pool.String() != "10.200.0.0/24" {
		t.Fatalf("unexpected ephemeral endpoints: %+v", cfg.Ephemeral)
	}
	if cfg.Ephemeral.IdleTimeout != 30*time.Second || cfg.Ephemeral.MaxTTL != time.Hour {
		t.Fatalf("unexpected ephemeral timeouts: %+v", cfg.Ephemeral)
	}
	if !cfg.TCPFallback.Enabled || !cfg.TCPFallback.Force || cfg.TCPFallback.SelfSNI != "vpn.my-domain.tld" {
		t.Fatalf("unexpected tcp fallback: %+v", cfg.TCPFallback)
	}
	if cfg.LogLevel != "none" {
		t.Fatalf("unexpected log level: %q", cfg.LogLevel)
	}
	if cfg.TCPFallback.FallbackUnix != "/run/nginx-decoy.sock" || cfg.TCPFallback.FallbackAddr.IsValid() {
		t.Fatalf("unix fallback not parsed: %+v", cfg.TCPFallback)
	}
	if cfg.TCPFallback.FailbackInterval != time.Second || cfg.TCPFallback.FailbackTimeout != 500*time.Millisecond ||
		cfg.TCPFallback.IdleTimeout != time.Minute {
		t.Fatalf("unexpected tcp timeouts: %+v", cfg.TCPFallback)
	}
	if cfg.TCPFallback.ListenAddr.String() != "10.200.0.1:443" {
		t.Fatalf("unexpected tcp listen address: %+v", cfg.TCPFallback)
	}
	if cfg.TCPFallback.RemoteAddr.String() != "10.20.2.11:443" {
		t.Fatalf("unexpected tcp remote address: %+v", cfg.TCPFallback)
	}
	if cfg.TCPFallback.SendQueueSize != 32 {
		t.Fatalf("unexpected send queue size: %d", cfg.TCPFallback.SendQueueSize)
	}
	if _, err := NewBindFromFile(cfgPath); err != nil {
		t.Fatalf("NewBindFromFile: %v", err)
	}
}

func TestBindConfigFromTOMLErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if _, _, err := LoadBindConfig(write("broken.toml", `[master`)); err == nil {
		t.Fatal("invalid TOML accepted")
	}
	if _, _, err := LoadBindConfig(write("short.toml", `[master]
secret_hex = "00112233"`)); err == nil {
		t.Fatal("short secret accepted")
	}
	if _, _, err := LoadBindConfig(write("badports.toml", `[master]
secret_hex = "00112233445566778899aabbccddeeff"
[dtl.hopping]
ports = "0-100"`)); err == nil {
		t.Fatal("invalid port spec accepted")
	}
	if _, _, err := LoadBindConfig(write("missing.toml", `[master]
secret_hex = "00112233445566778899aabbccddeeff"
[dtl.padding]
profiles_file = "nope.json"`)); err == nil {
		t.Fatal("missing profiles file accepted")
	}
}

func TestBindConfigFromTOMLNginxFirst(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server-nginx.toml")
	content := `
[master]
secret_hex = "00112233445566778899aabbccddeeff"

[dtl.tcp_fallback]
enabled = true
mode = "nginx"
self_sni = "dementia.home.arpa"
listen_socket = "unix:/run/dementia-http.sock"
utls_profiles = ["chrome_120", "firefox_120", "safari_16", "edge_106"]
utls_spec_file = "spec.json"
alpn = ["h2", "http/1.1"]
http_profiles = ["splithttp", "grpc", "poll", "websocket"]
cookie_session = "_id"
cookie_auth = "_tk"
path_stream = "/v1/s"
path_events = "/v1/e"
path_upload = "/v1/u"
path_ws = "/v1/w"
session_lifetime_min = "15ms"
session_lifetime_max = "1500ms"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, _ := os.ReadFile("testdata/utls-chrome102.json")
	if err := os.WriteFile(filepath.Join(dir, "spec.json"), spec, 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := LoadBindConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	tf := cfg.TCPFallback
	if !tf.Enabled || tf.Mode != "nginx" || tf.ListenUnix != "/run/dementia-http.sock" {
		t.Fatalf("unexpected nginx config: %+v", tf)
	}
	if len(tf.UTLSProfiles) != 4 || len(tf.HTTPProfiles) != 4 || len(tf.ALPN) != 2 {
		t.Fatalf("profile config lost: %+v", tf)
	}
	if tf.UTLSSpecFile != filepath.Join(dir, "spec.json") {
		t.Fatalf("spec file not resolved: %q", tf.UTLSSpecFile)
	}
	if tf.CookieSession != "_id" || tf.CookieAuth != "_tk" ||
		tf.PathStream != "/v1/s" || tf.PathEvents != "/v1/e" ||
		tf.PathUpload != "/v1/u" || tf.PathWS != "/v1/w" {
		t.Fatalf("cookie/path config lost: %+v", tf)
	}
	if tf.SessionLifetimeMin != 15*time.Millisecond || tf.SessionLifetimeMax != 1500*time.Millisecond {
		t.Fatalf("session lifetime config lost: %+v", tf)
	}
	if !streamListenConfigured(tf) {
		t.Fatal("nginx unix listener not recognized")
	}
	b := NewBind([]byte("00112233445566778899aabbccddeeff"), cfg)
	if _, ok := b.getCarrier().(*dualCarrier); !ok {
		t.Fatalf("server carrier = %T, want dualCarrier", b.getCarrier())
	}
}
