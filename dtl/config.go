package dtl

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// FileProfile is one entry of the generated profile database.
type FileProfile struct {
	SampleCount           int                `json:"sample_count"`
	SizeQuantiles         map[string]float64 `json:"size_quantiles"`
	SizeHistogram         [][2]int           `json:"size_histogram"`
	IATQuantiles          map[string]float64 `json:"iat_ms_quantiles"`
	RecommendedWGMTU      int                `json:"recommended_wg_mtu"`
	ConfabulationPrefixes []string           `json:"confabulation_prefixes_hex"`
}

// FileConfig mirrors the JSON configuration produced by the profile
// generator. Unknown fields are ignored.
type FileConfig struct {
	ProtocolVersion string `json:"protocol_version"`
	MasterSecretHex string `json:"master_secret_hex"`
	LogLevel        string `json:"log_level"`
	EpochSettings   struct {
		MinDurationSec     int `json:"min_duration_sec"`
		MaxDurationSec     int `json:"max_duration_sec"`
		AllowedDriftEpochs int `json:"allowed_drift_epochs"`
	} `json:"epoch_settings"`
	PortHopping struct {
		Enabled  bool   `json:"enabled"`
		BasePort uint16 `json:"base_port"`
		PortSpan uint16 `json:"port_span"`
	} `json:"port_hopping"`
	ProbeDefense            bool                   `json:"probe_defense"`
	DecoyBurst              int                    `json:"decoy_burst"`
	SourcePortHopping       bool                   `json:"source_port_hopping"`
	ProtocolPool            string                 `json:"protocol_pool"`
	ByteBudget              int                    `json:"byte_budget"`
	ByteBudgetMinIntervalMS int                    `json:"byte_budget_min_interval_ms"`
	StallTimeoutMS          int                    `json:"stall_timeout_ms"`
	StallBytes              int                    `json:"stall_bytes"`
	ReverseCoverMS          int                    `json:"reverse_cover_ms"`
	ChaosTraffic            bool                   `json:"chaos_traffic"`
	FragmentMaxPacketSize   int                    `json:"fragment_max_packet_size"`
	FlowLanes               int                    `json:"flow_lanes"`
	ActiveProfile           string                 `json:"active_profile"`
	Profiles                map[string]FileProfile `json:"profiles"`
	Ephemeral               struct {
		Enabled        bool   `json:"enabled"`
		Role           string `json:"role"`
		ControlAddr    string `json:"control_addr"`
		PoolCIDR       string `json:"pool_cidr"`
		IdleTimeoutSec int    `json:"idle_timeout_sec"`
		MaxTTLSec      int    `json:"max_ttl_sec"`
	} `json:"ephemeral"`
	TCPFallback struct {
		Enabled              bool     `json:"enabled"`
		Force                bool     `json:"force"`
		Mode                 string   `json:"mode"`
		SelfSNI              string   `json:"self_sni"`
		ListenAddr           string   `json:"listen_addr"`
		ListenSocket         string   `json:"listen_socket"`
		RemoteAddr           string   `json:"remote_addr"`
		FallbackAddr         string   `json:"fallback_addr"`
		SendQueueSize        int      `json:"send_queue_size"`
		UTLSProfiles         []string `json:"utls_profiles"`
		UTLSSpecFile         string   `json:"utls_spec_file"`
		ALPN                 []string `json:"alpn"`
		HTTPProfiles         []string `json:"http_profiles"`
		CookieSession        string   `json:"cookie_session"`
		CookieAuth           string   `json:"cookie_auth"`
		PathStream           string   `json:"path_stream"`
		PathEvents           string   `json:"path_events"`
		PathUpload           string   `json:"path_upload"`
		PathWS               string   `json:"path_ws"`
		SessionLifetimeMinMS int      `json:"session_lifetime_min_ms"`
		SessionLifetimeMaxMS int      `json:"session_lifetime_max_ms"`
		FailbackIntervalMS   int      `json:"failback_interval_ms"`
		FailbackTimeoutMS    int      `json:"failback_timeout_ms"`
		IdleTimeoutMS        int      `json:"idle_timeout_ms"`
	} `json:"tcp_fallback"`
	MultiIP struct {
		Enabled bool     `json:"enabled"`
		Role    string   `json:"role"`
		Pool    []string `json:"pool"`
		UDPIn   []string `json:"udp_in"`
		UDPOut  []string `json:"udp_out"`
		TCPIn   []string `json:"tcp_in"`
		TCPOut  []string `json:"tcp_out"`
	} `json:"multi_ip"`
}

// BindConfigFromFile parses a Dementia JSON config file and returns the
// MasterSecret together with the bind configuration.
func BindConfigFromFile(path string) ([]byte, BindConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, BindConfig{}, err
	}
	var fc FileConfig
	if err := json.Unmarshal(data, &fc); err != nil {
		return nil, BindConfig{}, fmt.Errorf("dtl: parse config %s: %w", path, err)
	}
	secret, err := hex.DecodeString(fc.MasterSecretHex)
	if err != nil {
		return nil, BindConfig{}, fmt.Errorf("dtl: master_secret_hex: %w", err)
	}
	if len(secret) < 16 {
		return nil, BindConfig{}, fmt.Errorf("dtl: master secret is %d bytes, need at least 16", len(secret))
	}
	cfg := BindConfig{
		LogLevel: fc.LogLevel,
		Epoch: EpochConfig{
			MinDuration: time.Duration(fc.EpochSettings.MinDurationSec) * time.Second,
			MaxDuration: time.Duration(fc.EpochSettings.MaxDurationSec) * time.Second,
			BasePort:    fc.PortHopping.BasePort,
			PortSpan:    fc.PortHopping.PortSpan,
		},
		PortHopping:             fc.PortHopping.Enabled,
		SourcePortHopping:       fc.SourcePortHopping,
		ProbeDefense:            fc.ProbeDefense,
		DecoyBurst:              fc.DecoyBurst,
		ProtocolPool:            fc.ProtocolPool,
		ByteBudget:              fc.ByteBudget,
		ByteBudgetMinIntervalMS: fc.ByteBudgetMinIntervalMS,
		StallTimeoutMS:          fc.StallTimeoutMS,
		StallBytes:              fc.StallBytes,
		ReverseCoverDelay:       time.Duration(fc.ReverseCoverMS) * time.Millisecond,
		ChaosTraffic:            fc.ChaosTraffic,
		FragmentMaxPacketSize:   fc.FragmentMaxPacketSize,
		FlowLanes:               fc.FlowLanes,
	}
	if len(fc.Profiles) > 0 {
		applyProfiles(&cfg, fc.Profiles, fc.ActiveProfile, fc.ChaosTraffic)
	}
	cfg.Ephemeral = EphemeralSettings{
		Enabled:     fc.Ephemeral.Enabled,
		Role:        fc.Ephemeral.Role,
		IdleTimeout: time.Duration(fc.Ephemeral.IdleTimeoutSec) * time.Second,
		MaxTTL:      time.Duration(fc.Ephemeral.MaxTTLSec) * time.Second,
	}
	if cfg.Ephemeral.Role == "" {
		cfg.Ephemeral.Role = "server"
	}
	if fc.Ephemeral.ControlAddr != "" {
		if ap, err := netip.ParseAddrPort(fc.Ephemeral.ControlAddr); err == nil {
			cfg.Ephemeral.ControlAddr = ap
		}
	}
	if fc.Ephemeral.PoolCIDR != "" {
		if p, err := netip.ParsePrefix(fc.Ephemeral.PoolCIDR); err == nil {
			cfg.Ephemeral.Pool = p
		}
	}
	tf := fc.TCPFallback
	mode := strings.ToLower(strings.TrimSpace(tf.Mode))
	if mode == "http" {
		mode = "nginx"
	}
	if mode == "" {
		mode = "standalone"
	}
	listenUnix := strings.TrimPrefix(strings.TrimSpace(tf.ListenSocket), "unix:")
	specFile := strings.TrimSpace(tf.UTLSSpecFile)
	if len(tf.UTLSProfiles) > 0 || specFile != "" {
		if _, err := ParseUTLSProfiles(tf.UTLSProfiles, specFile); err != nil {
			return nil, BindConfig{}, err
		}
	}
	alpn := append([]string(nil), tf.ALPN...)
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	cfg.TCPFallback = TCPFallbackConfig{
		Enabled:            tf.Enabled,
		Force:              tf.Force,
		Mode:               mode,
		SelfSNI:            tf.SelfSNI,
		ListenUnix:         listenUnix,
		SendQueueSize:      tf.SendQueueSize,
		UTLSProfiles:       append([]string(nil), tf.UTLSProfiles...),
		UTLSSpecFile:       specFile,
		ALPN:               alpn,
		HTTPProfiles:       append([]string(nil), tf.HTTPProfiles...),
		CookieSession:      strings.TrimSpace(tf.CookieSession),
		CookieAuth:         strings.TrimSpace(tf.CookieAuth),
		PathStream:         strings.TrimSpace(tf.PathStream),
		PathEvents:         strings.TrimSpace(tf.PathEvents),
		PathUpload:         strings.TrimSpace(tf.PathUpload),
		PathWS:             strings.TrimSpace(tf.PathWS),
		SessionLifetimeMin: time.Duration(tf.SessionLifetimeMinMS) * time.Millisecond,
		SessionLifetimeMax: time.Duration(tf.SessionLifetimeMaxMS) * time.Millisecond,
		FailbackInterval:   time.Duration(tf.FailbackIntervalMS) * time.Millisecond,
		FailbackTimeout:    time.Duration(tf.FailbackTimeoutMS) * time.Millisecond,
		IdleTimeout:        time.Duration(tf.IdleTimeoutMS) * time.Millisecond,
	}
	if tf.ListenAddr != "" {
		if ap, err := netip.ParseAddrPort(tf.ListenAddr); err == nil {
			cfg.TCPFallback.ListenAddr = ap
		}
	}
	if tf.RemoteAddr != "" {
		if ap, err := netip.ParseAddrPort(tf.RemoteAddr); err == nil {
			cfg.TCPFallback.RemoteAddr = ap
		}
	}
	if tf.FallbackAddr != "" {
		if path, ok := strings.CutPrefix(tf.FallbackAddr, "unix:"); ok {
			cfg.TCPFallback.FallbackUnix = path
		} else if ap, err := netip.ParseAddrPort(tf.FallbackAddr); err == nil {
			cfg.TCPFallback.FallbackAddr = ap
		}
	}
	if fc.MultiIP.Enabled || len(fc.MultiIP.UDPIn)+len(fc.MultiIP.Pool)+len(fc.MultiIP.TCPIn) > 0 {
		m := MultiIPConfig{Enabled: fc.MultiIP.Enabled, Role: fc.MultiIP.Role}
		var err error
		if m.Pool, err = parseMultiIPList("pool", fc.MultiIP.Pool); err != nil {
			return nil, BindConfig{}, err
		}
		if m.UDPIn, err = parseMultiIPList("udp_in", fc.MultiIP.UDPIn); err != nil {
			return nil, BindConfig{}, err
		}
		if m.UDPOut, err = parseMultiIPList("udp_out", fc.MultiIP.UDPOut); err != nil {
			return nil, BindConfig{}, err
		}
		if m.TCPIn, err = parseMultiIPList("tcp_in", fc.MultiIP.TCPIn); err != nil {
			return nil, BindConfig{}, err
		}
		if m.TCPOut, err = parseMultiIPList("tcp_out", fc.MultiIP.TCPOut); err != nil {
			return nil, BindConfig{}, err
		}
		if err := m.validate(); err != nil {
			return nil, BindConfig{}, err
		}
		m.normalize(streamListenConfigured(cfg.TCPFallback))
		cfg.MultiIP = m
	}
	return secret, cfg, nil
}

// applyProfiles merges a profile database entry into the bind config.
func applyProfiles(cfg *BindConfig, profiles map[string]FileProfile, active string, chaos bool) {
	if len(profiles) == 0 {
		return
	}
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	name := active
	entry, ok := profiles[name]
	if !ok {
		name = names[0]
		entry = profiles[name]
	}
	cfg.Profile = trafficProfileFrom(name, entry.SizeQuantiles, entry.IATQuantiles, entry.SizeHistogram)
	// In stealth mode keep every profile so the size and pacing envelope can follow volume.
	cfg.VolumeProfiles = nil
	if !cfg.VolumeProfile.Unlimited() {
		for _, n := range names {
			cfg.VolumeProfiles = append(cfg.VolumeProfiles, trafficProfileFrom(n, profiles[n].SizeQuantiles, profiles[n].IATQuantiles, profiles[n].SizeHistogram))
		}
		sortProfilesBySize(cfg.VolumeProfiles)
	}
	for _, hx := range entry.ConfabulationPrefixes {
		raw, err := hex.DecodeString(hx)
		if err == nil && len(raw) > 0 {
			cfg.PaddingFragments = append(cfg.PaddingFragments, raw)
		}
	}
	if chaos {
		if v := entry.IATQuantiles["p10"]; v > 0 {
			cfg.ChaosMinMS = int(v)
		}
		if v := entry.IATQuantiles["p90"]; v > 0 {
			cfg.ChaosMaxMS = int(v)
		}
	}
}

// trafficProfileFrom converts quantile maps from the profile database into
// the padding and pacing profile used by the bind.
func trafficProfileFrom(name string, sizeQuantiles, iatQuantiles map[string]float64, sizeHistogram [][2]int) *TrafficProfile {
	values := make([]int, 0, len(sizeQuantiles))
	for _, v := range sizeQuantiles {
		if v <= 0 {
			continue
		}
		if v > MaxUDPPayload {
			v = MaxUDPPayload
		}
		values = append(values, int(v))
	}
	sort.Ints(values)
	uniq := values[:0]
	for i, v := range values {
		if i == 0 || v != values[i-1] {
			uniq = append(uniq, v)
		}
	}
	iats := make([]float64, 0, len(iatQuantiles))
	for _, v := range iatQuantiles {
		if v > 0 {
			iats = append(iats, v)
		}
	}
	sort.Float64s(iats)
	hist := make([][2]int, 0, len(sizeHistogram))
	for _, bin := range sizeHistogram {
		if bin[0] <= 0 || bin[1] <= 0 {
			continue
		}
		size := bin[0]
		if size > MaxUDPPayload {
			size = MaxUDPPayload
		}
		hist = append(hist, [2]int{size, bin[1]})
	}
	return &TrafficProfile{
		Name:           name,
		SizeQuantiles:  uniq,
		IATQuantilesMS: iats,
		MaxPacketSize:  MaxUDPPayload,
		SizeHistogram:  hist,
	}
}

// NewBindFromFile builds a Bind from a TOML (or legacy JSON) config file.
func NewBindFromFile(path string) (*Bind, error) {
	secret, cfg, err := LoadBindConfig(path)
	if err != nil {
		return nil, err
	}
	return NewBind(secret, cfg), nil
}
