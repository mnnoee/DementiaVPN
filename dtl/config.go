package dtl

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// FileConfig mirrors the JSON configuration produced by the profile
// generator. Unknown fields (mimic databases, statistical profiles) are
// ignored by the bind for now.
type FileConfig struct {
	ProtocolVersion string `json:"protocol_version"`
	MasterSecretHex string `json:"master_secret_hex"`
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
	ProbeDefense            bool   `json:"probe_defense"`
	DecoyBurst              int    `json:"decoy_burst"`
	SourcePortHopping       bool   `json:"source_port_hopping"`
	ProtocolPool            string `json:"protocol_pool"`
	ByteBudget              int    `json:"byte_budget"`
	ByteBudgetMinIntervalMS int    `json:"byte_budget_min_interval_ms"`
	StallTimeoutMS          int    `json:"stall_timeout_ms"`
	StallBytes              int    `json:"stall_bytes"`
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
	}
	return secret, cfg, nil
}

// NewBindFromFile builds a Bind from a Dementia JSON config file.
func NewBindFromFile(path string) (*Bind, error) {
	secret, cfg, err := BindConfigFromFile(path)
	if err != nil {
		return nil, err
	}
	return NewBind(secret, cfg), nil
}
