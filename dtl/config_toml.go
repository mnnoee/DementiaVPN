package dtl

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// TomlConfig is the primary user-facing configuration format. JSON configs
// from older deployments are still accepted by BindConfigFromFile.
type TomlConfig struct {
	Master struct {
		SecretHex string `toml:"secret_hex"`
	} `toml:"master"`
	DTL struct {
		LogLevel              string `toml:"log_level"`
		ProtocolPool          string `toml:"protocol_pool"`
		ProbeDefense          bool   `toml:"probe_defense"`
		DecoyBurst            int    `toml:"decoy_burst"`
		ChaosTraffic          bool   `toml:"chaos_traffic"`
		StallTimeoutMS        int    `toml:"stall_timeout_ms"`
		StallBytes            int    `toml:"stall_bytes"`
		ReverseCoverMS        int    `toml:"reverse_cover_ms"`
		FragmentMaxPacketSize int    `toml:"fragment_max_packet_size"`
		FlowLanes             int    `toml:"flow_lanes"`
		SourcePortHopping     bool   `toml:"source_port_hopping"`
		PortHopping           *bool  `toml:"port_hopping"`
		GracePeriodMS         int    `toml:"grace_period_ms"`
		Epoch                 struct {
			MinDurationSec int `toml:"min_duration_sec"`
			MaxDurationSec int `toml:"max_duration_sec"`
			DriftOffsetSec int `toml:"drift_offset_sec"`
		} `toml:"epoch"`
		Hopping struct {
			Enabled           *bool  `toml:"enabled"`
			Ports             string `toml:"ports"`
			BasePort          uint16 `toml:"base_port"`
			PortSpan          uint16 `toml:"port_span"`
			Mode              string `toml:"mode"`
			Selection         string `toml:"selection"`
			Interval          string `toml:"interval"`
			IntervalMin       string `toml:"interval_min"`
			IntervalMax       string `toml:"interval_max"`
			BytesMin          int    `toml:"bytes_min"`
			BytesMax          int    `toml:"bytes_max"`
			Adaptive          *bool  `toml:"adaptive"`
			QuotaBytesMin     int    `toml:"quota_bytes_min"`
			QuotaBytesMax     int    `toml:"quota_bytes_max"`
			QuotaTriggerMin   int    `toml:"quota_trigger_min"`
			QuotaTriggerMax   int    `toml:"quota_trigger_max"`
			QuotaRecoverAfter int    `toml:"quota_recover_after"`
		} `toml:"hopping"`
		Padding struct {
			ActiveProfile string `toml:"active_profile"`
			MaxPacketSize int    `toml:"max_packet_size"`
			ProfilesFile  string `toml:"profiles_file"`
		} `toml:"padding"`
		VolumeProfile struct {
			Mode string `toml:"mode"`
		} `toml:"volume_profile"`
		Paranoid struct {
			Enabled         bool    `toml:"enabled"`
			IntervalMS      int     `toml:"interval_ms"`
			JitterMS        float64 `toml:"jitter_ms"`
			PacketSize      int     `toml:"packet_size"`
			SizeSamples     []int   `toml:"size_samples"`
			VADEnabled      bool    `toml:"vad_enabled"`
			TalkMeanMS      int     `toml:"talk_mean_ms"`
			SilenceMeanMS   int     `toml:"silence_mean_ms"`
			DTXIntervalMS   int     `toml:"dtx_interval_ms"`
			DTXPacketSize   int     `toml:"dtx_packet_size"`
			MaxQueuePackets int     `toml:"max_queue_packets"`
			MaxQueueBytes   int     `toml:"max_queue_bytes"`
		} `toml:"paranoid"`
		VRTC struct {
			Enabled         bool     `toml:"enabled"`
			SyncIntervalMin string   `toml:"sync_interval_min"`
			SyncIntervalMax string   `toml:"sync_interval_max"`
			RTTWindowSize   int      `toml:"rtt_window_size"`
			MaxSlewStep     string   `toml:"max_slew_step"`
			NTSBootstrap    bool     `toml:"nts_bootstrap"`
			NTSServers      []string `toml:"nts_servers"`
		} `toml:"vrtc"`
		TCPFallback struct {
			Enabled            bool     `toml:"enabled"`
			Force              bool     `toml:"force"`
			Mode               string   `toml:"mode"`
			SelfSNI            string   `toml:"self_sni"`
			ListenAddr         string   `toml:"listen_addr"`
			ListenSocket       string   `toml:"listen_socket"`
			RemoteAddr         string   `toml:"remote_addr"`
			FallbackAddr       string   `toml:"fallback_addr"`
			SendQueueSize      int      `toml:"send_queue_size"`
			UTLSProfiles       []string `toml:"utls_profiles"`
			UTLSSpecFile       string   `toml:"utls_spec_file"`
			ALPN               []string `toml:"alpn"`
			HTTPProfiles       []string `toml:"http_profiles"`
			CookieSession      string   `toml:"cookie_session"`
			CookieAuth         string   `toml:"cookie_auth"`
			PathStream         string   `toml:"path_stream"`
			PathEvents         string   `toml:"path_events"`
			PathUpload         string   `toml:"path_upload"`
			PathWS             string   `toml:"path_ws"`
			SessionLifetimeMin string   `toml:"session_lifetime_min"`
			SessionLifetimeMax string   `toml:"session_lifetime_max"`
			FailbackInterval   string   `toml:"failback_interval"`
			FailbackTimeout    string   `toml:"failback_timeout"`
			IdleTimeout        string   `toml:"idle_timeout"`
		} `toml:"tcp_fallback"`
		MultiIP struct {
			Enabled bool     `toml:"enabled"`
			Role    string   `toml:"role"`
			Pool    []string `toml:"pool"`
			UDPIn   []string `toml:"udp_in"`
			UDPOut  []string `toml:"udp_out"`
			TCPIn   []string `toml:"tcp_in"`
			TCPOut  []string `toml:"tcp_out"`
		} `toml:"multi_ip"`
	} `toml:"dtl"`
	Ephemeral struct {
		Enabled     bool   `toml:"enabled"`
		Role        string `toml:"role"`
		ControlAddr string `toml:"control_addr"`
		PoolCIDR    string `toml:"pool_cidr"`
		IdleTimeout string `toml:"idle_timeout"`
		MaxTTL      string `toml:"max_ttl"`
	} `toml:"ephemeral"`
}

// EphemeralSettings is the parsed [ephemeral] section.
type EphemeralSettings struct {
	Enabled     bool
	Role        string // "server" or "client"
	ControlAddr netip.AddrPort
	Pool        netip.Prefix
	IdleTimeout time.Duration
	MaxTTL      time.Duration
}

// LoadBindConfig reads a TOML config (primary format) or a legacy JSON one.
func LoadBindConfig(path string) ([]byte, BindConfig, error) {
	if strings.EqualFold(filepath.Ext(path), ".toml") {
		return BindConfigFromTOML(path)
	}
	return BindConfigFromFile(path)
}

// BindConfigFromTOML parses a TOML config file.
func BindConfigFromTOML(path string) ([]byte, BindConfig, error) {
	var tc TomlConfig
	if _, err := toml.DecodeFile(path, &tc); err != nil {
		return nil, BindConfig{}, fmt.Errorf("dtl: parse config %s: %w", path, err)
	}
	secret, err := hex.DecodeString(tc.Master.SecretHex)
	if err != nil {
		return nil, BindConfig{}, fmt.Errorf("dtl: master.secret_hex: %w", err)
	}
	if len(secret) < 16 {
		return nil, BindConfig{}, fmt.Errorf("dtl: master secret is %d bytes, need at least 16", len(secret))
	}

	cfg := BindConfig{
		LogLevel: tc.DTL.LogLevel,
		Epoch: EpochConfig{
			MinDuration: time.Duration(tc.DTL.Epoch.MinDurationSec) * time.Second,
			MaxDuration: time.Duration(tc.DTL.Epoch.MaxDurationSec) * time.Second,
			DriftOffset: time.Duration(tc.DTL.Epoch.DriftOffsetSec) * time.Second,
		},
		ProtocolPool:          tc.DTL.ProtocolPool,
		ProbeDefense:          tc.DTL.ProbeDefense,
		DecoyBurst:            tc.DTL.DecoyBurst,
		ChaosTraffic:          tc.DTL.ChaosTraffic,
		StallTimeoutMS:        tc.DTL.StallTimeoutMS,
		StallBytes:            tc.DTL.StallBytes,
		ReverseCoverDelay:     time.Duration(tc.DTL.ReverseCoverMS) * time.Millisecond,
		FragmentMaxPacketSize: tc.DTL.FragmentMaxPacketSize,
		FlowLanes:             tc.DTL.FlowLanes,
		SourcePortHopping:     tc.DTL.SourcePortHopping,
		GracePeriod:           time.Duration(tc.DTL.GracePeriodMS) * time.Millisecond,
		MaxPacketSize:         tc.DTL.Padding.MaxPacketSize,
	}

	h := tc.DTL.Hopping
	if h.Ports != "" {
		spec, err := ParsePortSpec(h.Ports)
		if err != nil {
			return nil, BindConfig{}, err
		}
		cfg.Ports = spec
		cfg.PortHopping = true
	} else if h.BasePort != 0 {
		cfg.Epoch.BasePort = h.BasePort
		cfg.Epoch.PortSpan = h.PortSpan
		cfg.PortHopping = true
	}
	if h.Enabled != nil {
		cfg.PortHopping = *h.Enabled
	}
	cfg.Hopping, err = ParseHoppingSchedule(h.Mode, h.Selection, h.Interval, h.IntervalMin, h.IntervalMax, h.BytesMin, h.BytesMax)
	if err != nil {
		return nil, BindConfig{}, err
	}
	// Adaptive long-flow hopping is the default stealth policy. Explicit
	// bytes/interval fields still win, preserving old fixed-budget configs.
	adaptive := true
	if h.Adaptive != nil {
		adaptive = *h.Adaptive
	}
	if adaptive {
		if h.BytesMin == 0 && h.BytesMax == 0 {
			cfg.Hopping.BytesMin = 256 << 10
			cfg.Hopping.BytesMax = 2 << 20
		}
		if h.Interval == "" && h.IntervalMin == "" && h.IntervalMax == "" {
			cfg.Hopping.IntervalMin = 15 * time.Second
			cfg.Hopping.IntervalMax = 60 * time.Second
		}
	}
	cfg.Hopping.Adaptive = adaptive
	cfg.Hopping.QuotaBytesMin = h.QuotaBytesMin
	cfg.Hopping.QuotaBytesMax = h.QuotaBytesMax
	cfg.Hopping.QuotaTriggerMin = h.QuotaTriggerMin
	cfg.Hopping.QuotaTriggerMax = h.QuotaTriggerMax
	cfg.Hopping.QuotaRecoverAfter = h.QuotaRecoverAfter
	if adaptive {
		adaptiveHoppingDefaults(&cfg.Hopping)
	}

	vrtc := tc.DTL.VRTC
	cfg.VRTC = VRTCConfig{
		Enabled:       vrtc.Enabled,
		RTTWindowSize: vrtc.RTTWindowSize,
		NTSBootstrap:  vrtc.NTSBootstrap,
		NTSServers:    vrtc.NTSServers,
	}
	if cfg.VRTC.SyncIntervalMin, err = parseDurationField("sync_interval_min", vrtc.SyncIntervalMin); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.VRTC.SyncIntervalMax, err = parseDurationField("sync_interval_max", vrtc.SyncIntervalMax); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.VRTC.MaxSlewStep, err = parseDurationField("max_slew_step", vrtc.MaxSlewStep); err != nil {
		return nil, BindConfig{}, err
	}

	eph := tc.Ephemeral
	cfg.Ephemeral = EphemeralSettings{
		Enabled: eph.Enabled,
		Role:    eph.Role,
	}
	if cfg.Ephemeral.Role == "" {
		cfg.Ephemeral.Role = "server"
	}
	if cfg.Ephemeral.Role != "server" && cfg.Ephemeral.Role != "client" {
		return nil, BindConfig{}, fmt.Errorf("dtl: ephemeral role must be server or client")
	}
	if eph.ControlAddr != "" {
		ap, err := netip.ParseAddrPort(eph.ControlAddr)
		if err != nil {
			return nil, BindConfig{}, fmt.Errorf("dtl: control_addr: %w", err)
		}
		cfg.Ephemeral.ControlAddr = ap
	}
	if eph.PoolCIDR != "" {
		p, err := netip.ParsePrefix(eph.PoolCIDR)
		if err != nil {
			return nil, BindConfig{}, fmt.Errorf("dtl: pool_cidr: %w", err)
		}
		cfg.Ephemeral.Pool = p
	}
	if cfg.Ephemeral.IdleTimeout, err = parseDurationField("idle_timeout", eph.IdleTimeout); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.Ephemeral.MaxTTL, err = parseDurationField("max_ttl", eph.MaxTTL); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.Ephemeral.MaxTTL <= 0 {
		cfg.Ephemeral.MaxTTL = time.Hour
	}
	if cfg.Ephemeral.IdleTimeout <= 0 {
		cfg.Ephemeral.IdleTimeout = 30 * time.Second
	}

	tf := tc.DTL.TCPFallback
	mode := strings.ToLower(strings.TrimSpace(tf.Mode))
	switch mode {
	case "", "standalone":
		mode = "standalone"
	case "nginx", "http":
		mode = "nginx"
	default:
		return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback.mode must be standalone or nginx")
	}
	listenUnix := strings.TrimSpace(tf.ListenSocket)
	listenUnix = strings.TrimPrefix(listenUnix, "unix:")
	specFile := strings.TrimSpace(tf.UTLSSpecFile)
	if specFile != "" && !filepath.IsAbs(specFile) {
		specFile = filepath.Join(filepath.Dir(path), specFile)
	}
	if len(tf.UTLSProfiles) > 0 || specFile != "" {
		if _, err := ParseUTLSProfiles(tf.UTLSProfiles, specFile); err != nil {
			return nil, BindConfig{}, err
		}
	}
	alpn := append([]string(nil), tf.ALPN...)
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	if len(tf.HTTPProfiles) > 0 {
		validProfiles := map[string]bool{"splithttp": true, "grpc": true, "poll": true, "websocket": true}
		for _, p := range tf.HTTPProfiles {
			p = strings.ToLower(strings.TrimSpace(p))
			if !validProfiles[p] {
				return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback.http_profiles: unknown profile %q", p)
			}
		}
	}
	cfg.TCPFallback = TCPFallbackConfig{
		Enabled:       tf.Enabled,
		Force:         tf.Force,
		Mode:          mode,
		SelfSNI:       tf.SelfSNI,
		ListenUnix:    listenUnix,
		SendQueueSize: tf.SendQueueSize,
		UTLSProfiles:  append([]string(nil), tf.UTLSProfiles...),
		UTLSSpecFile:  specFile,
		ALPN:          alpn,
		HTTPProfiles:  append([]string(nil), tf.HTTPProfiles...),
		CookieSession: strings.TrimSpace(tf.CookieSession),
		CookieAuth:    strings.TrimSpace(tf.CookieAuth),
		PathStream:    strings.TrimSpace(tf.PathStream),
		PathEvents:    strings.TrimSpace(tf.PathEvents),
		PathUpload:    strings.TrimSpace(tf.PathUpload),
		PathWS:        strings.TrimSpace(tf.PathWS),
	}
	if cfg.TCPFallback.SessionLifetimeMin, err = parseDurationField("session_lifetime_min", tf.SessionLifetimeMin); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.TCPFallback.SessionLifetimeMax, err = parseDurationField("session_lifetime_max", tf.SessionLifetimeMax); err != nil {
		return nil, BindConfig{}, err
	}
	if mode == "nginx" && tf.Enabled && tf.SelfSNI == "" {
		return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback.self_sni required in nginx mode")
	}
	if mode == "nginx" && tf.Enabled && listenUnix == "" && tf.RemoteAddr == "" && len(tc.DTL.MultiIP.TCPIn) == 0 && len(tc.DTL.MultiIP.Pool) == 0 {
		return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback nginx mode needs listen_socket (server) or remote_addr/tcp_in (client)")
	}
	if cfg.TCPFallback.FailbackInterval, err = parseDurationField("failback_interval", tf.FailbackInterval); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.TCPFallback.FailbackTimeout, err = parseDurationField("failback_timeout", tf.FailbackTimeout); err != nil {
		return nil, BindConfig{}, err
	}
	if cfg.TCPFallback.IdleTimeout, err = parseDurationField("idle_timeout", tf.IdleTimeout); err != nil {
		return nil, BindConfig{}, err
	}
	if tf.ListenAddr != "" {
		ap, err := netip.ParseAddrPort(tf.ListenAddr)
		if err != nil {
			return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback.listen_addr: %w", err)
		}
		cfg.TCPFallback.ListenAddr = ap
	}
	if tf.RemoteAddr != "" {
		ap, err := netip.ParseAddrPort(tf.RemoteAddr)
		if err != nil {
			return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback.remote_addr: %w", err)
		}
		cfg.TCPFallback.RemoteAddr = ap
	}
	if tf.FallbackAddr != "" {
		if path, ok := strings.CutPrefix(tf.FallbackAddr, "unix:"); ok {
			cfg.TCPFallback.FallbackUnix = path
		} else {
			ap, err := netip.ParseAddrPort(tf.FallbackAddr)
			if err != nil {
				return nil, BindConfig{}, fmt.Errorf("dtl: tcp_fallback.fallback_addr: %w", err)
			}
			cfg.TCPFallback.FallbackAddr = ap
		}
	}

	mi := tc.DTL.MultiIP
	if mi.Enabled || len(mi.UDPIn)+len(mi.Pool)+len(mi.TCPIn) > 0 {
		m := MultiIPConfig{Enabled: mi.Enabled, Role: strings.ToLower(strings.TrimSpace(mi.Role))}
		var err error
		if m.Pool, err = parseMultiIPList("pool", mi.Pool); err != nil {
			return nil, BindConfig{}, err
		}
		if m.UDPIn, err = parseMultiIPList("udp_in", mi.UDPIn); err != nil {
			return nil, BindConfig{}, err
		}
		if m.UDPOut, err = parseMultiIPList("udp_out", mi.UDPOut); err != nil {
			return nil, BindConfig{}, err
		}
		if m.TCPIn, err = parseMultiIPList("tcp_in", mi.TCPIn); err != nil {
			return nil, BindConfig{}, err
		}
		if m.TCPOut, err = parseMultiIPList("tcp_out", mi.TCPOut); err != nil {
			return nil, BindConfig{}, err
		}
		if err := m.validate(); err != nil {
			return nil, BindConfig{}, err
		}
		m.normalize(streamListenConfigured(cfg.TCPFallback))
		cfg.MultiIP = m
	}

	switch mode := strings.ToLower(strings.TrimSpace(tc.DTL.VolumeProfile.Mode)); mode {
	case "", "stealth":
		cfg.VolumeProfile.Mode = "stealth"
	case "unlimited":
		cfg.VolumeProfile.Mode = "unlimited"
		fmt.Fprintln(os.Stderr, "dtl: warning: [dtl.volume_profile] mode = \"unlimited\" disables volume-aware profiles")
	default:
		return nil, BindConfig{}, fmt.Errorf("dtl: volume_profile.mode: unknown mode %q", mode)
	}

	par := tc.DTL.Paranoid
	if par.Enabled && par.PacketSize != 0 && (par.PacketSize < 64 || par.PacketSize > MaxUDPPayload) {
		return nil, BindConfig{}, fmt.Errorf("dtl: paranoid.packet_size must be between 64 and %d", MaxUDPPayload)
	}
	if par.Enabled && par.IntervalMS < 0 {
		return nil, BindConfig{}, fmt.Errorf("dtl: paranoid.interval_ms must be positive")
	}
	if par.Enabled && par.JitterMS < 0 {
		return nil, BindConfig{}, fmt.Errorf("dtl: paranoid.jitter_ms must be non-negative")
	}
	if par.Enabled {
		for _, s := range par.SizeSamples {
			if s < 64 || s > MaxUDPPayload {
				return nil, BindConfig{}, fmt.Errorf("dtl: paranoid.size_samples entries must be between 64 and %d", MaxUDPPayload)
			}
		}
		if par.DTXPacketSize != 0 && (par.DTXPacketSize < 64 || par.DTXPacketSize > MaxUDPPayload) {
			return nil, BindConfig{}, fmt.Errorf("dtl: paranoid.dtx_packet_size must be between 64 and %d", MaxUDPPayload)
		}
		if par.TalkMeanMS < 0 || par.SilenceMeanMS < 0 || par.DTXIntervalMS < 0 {
			return nil, BindConfig{}, fmt.Errorf("dtl: paranoid VAD durations must be non-negative")
		}
	}
	cfg.Paranoid = ParanoidConfig{
		Enabled:       par.Enabled,
		Interval:      time.Duration(par.IntervalMS) * time.Millisecond,
		Jitter:        time.Duration(par.JitterMS * float64(time.Millisecond)),
		PacketSize:    par.PacketSize,
		SizeSamples:   append([]int(nil), par.SizeSamples...),
		VADEnabled:    par.VADEnabled,
		TalkMean:      time.Duration(par.TalkMeanMS) * time.Millisecond,
		SilenceMean:   time.Duration(par.SilenceMeanMS) * time.Millisecond,
		DTXInterval:   time.Duration(par.DTXIntervalMS) * time.Millisecond,
		DTXPacketSize: par.DTXPacketSize,
		MaxQueue:      par.MaxQueuePackets,
		MaxQueueB:     par.MaxQueueBytes,
	}

	if pf := tc.DTL.Padding.ProfilesFile; pf != "" {
		dbPath := pf
		if !filepath.IsAbs(dbPath) {
			dbPath = filepath.Join(filepath.Dir(path), dbPath)
		}
		data, err := os.ReadFile(dbPath)
		if err != nil {
			return nil, BindConfig{}, fmt.Errorf("dtl: profiles_file: %w", err)
		}
		var db FileConfig
		if err := json.Unmarshal(data, &db); err != nil {
			return nil, BindConfig{}, fmt.Errorf("dtl: profiles_file %s: %w", dbPath, err)
		}
		applyProfiles(&cfg, db.Profiles, tc.DTL.Padding.ActiveProfile, cfg.ChaosTraffic)
	}
	return secret, cfg, nil
}
