// Package session moves a live Dementia client onto an ephemeral WireGuard
// key and address obtained over the in-tunnel control channel.
package session

import (
	"context"
	"net/netip"
	"time"

	"dementia/control"
	"dementia/ephemeral"
)

// AddrSetter assigns the ephemeral address to the tunnel interface and
// returns a restore function.
type AddrSetter interface {
	Set(netip.Addr) (restore func() error, err error)
}

// Config configures one ephemeral client session.
type Config struct {
	// ControlAddr is the server control endpoint reachable through the tunnel.
	ControlAddr netip.AddrPort
	// UAPIPath is the local device UAPI socket.
	UAPIPath string
	// AddrSetter assigns the granted address.
	AddrSetter AddrSetter
	// Logf receives non-fatal errors (may be nil).
	Logf func(format string, args ...any)
}

func (c Config) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Run requests an ephemeral session, applies it, and keeps it until ctx is
// cancelled. On return the original key and address are restored and the
// server-side session is released.
func Run(ctx context.Context, cfg Config) error {
	cli, err := control.NewClient(cfg.ControlAddr)
	if err != nil {
		return err
	}
	defer cli.Close()

	var grant control.Grant
	for {
		grant, err = cli.RequestEphemeral(3 * time.Second)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}

	restoreKey, err := ephemeral.SwitchPrivateKey(cfg.UAPIPath, grant.PrivateKey)
	if err != nil {
		return err
	}
	restoreAddr, err := cfg.AddrSetter.Set(grant.Address)
	if err != nil {
		if rerr := restoreKey(); rerr != nil {
			cfg.logf("ephemeral: restore key: %v", rerr)
		}
		return err
	}

	<-ctx.Done()

	if err := restoreAddr(); err != nil {
		cfg.logf("ephemeral: restore address: %v", err)
	}
	if err := restoreKey(); err != nil {
		cfg.logf("ephemeral: restore key: %v", err)
	}
	if err := cli.Release(grant.PublicKey, 2*time.Second); err != nil {
		cfg.logf("ephemeral: release: %v", err)
	}
	return nil
}
