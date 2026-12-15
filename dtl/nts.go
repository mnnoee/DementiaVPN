package dtl

import (
	"errors"
	"fmt"
	"time"

	"github.com/beevik/ntp"
	"github.com/beevik/nts"
)

const defaultNTSServer = "time.cloudflare.com:4460"

// queryNTS performs an RFC 8915 NTS-KE (TLS 1.3) key exchange followed by an
// authenticated NTS NTPv4 query. It returns the server address and the offset
// (server time - local wall clock) measured with the NTP four-timestamp
// algorithm.
func queryNTS(servers []string, timeout time.Duration) (string, time.Duration, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if len(servers) == 0 {
		servers = []string{defaultNTSServer}
	}
	var lastErr error
	for _, srv := range servers {
		if srv == "" {
			continue
		}
		session, err := nts.NewSessionWithOptions(srv, &nts.SessionOptions{Timeout: timeout})
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := session.QueryWithOptions(&ntp.QueryOptions{Timeout: timeout})
		if err != nil {
			lastErr = err
			continue
		}
		return srv, resp.ClockOffset, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no NTS servers configured")
	}
	return "", 0, fmt.Errorf("dtl: NTS bootstrap failed: %w", lastErr)
}

// BootstrapNTS synchronises the VirtualClock with an NTS server using
// RFC 8915 NTS-KE (TLS 1.3) + AEAD NTPv4. It does not require root and never
// changes the system clock. The result is cached; Open calls it automatically
// when [dtl.vrtc] enabled=true and nts_bootstrap=true.
func (b *Bind) BootstrapNTS() error {
	if b == nil || !b.cfg.VRTC.Enabled || !b.cfg.VRTC.NTSBootstrap {
		return nil
	}
	b.ntsMu.Lock()
	defer b.ntsMu.Unlock()
	if b.ntsDone {
		return b.ntsErr
	}
	b.ntsDone = true

	server, offset, err := queryNTS(b.cfg.VRTC.NTSServers, 5*time.Second)
	if err != nil {
		b.ntsErr = err
		return err
	}
	// resp.ClockOffset is relative to the local system clock. Compute the
	// target against the current VirtualClock (which may already be skewed)
	// and step the virtual clock without touching system time.
	target := time.Now().Add(offset)
	delta := target.Sub(b.clock.Now())
	b.clock.AddDrift(delta)
	b.ntsOffset.Store(int64(delta))
	b.ntsServer = server
	return nil
}

// NTSOffset reports the VirtualClock correction applied by BootstrapNTS.
func (b *Bind) NTSOffset() time.Duration {
	if b == nil {
		return 0
	}
	return time.Duration(b.ntsOffset.Load())
}

// AddClockDrift shifts the VirtualClock by d without touching system time.
// It is used by live lab tests to simulate a client with a skewed clock.
func (b *Bind) AddClockDrift(d time.Duration) {
	if b != nil && b.clock != nil {
		b.clock.AddDrift(d)
	}
}

// NTSServer reports the NTS-KE server used by BootstrapNTS.
func (b *Bind) NTSServer() string {
	if b == nil {
		return ""
	}
	b.ntsMu.Lock()
	defer b.ntsMu.Unlock()
	return b.ntsServer
}
