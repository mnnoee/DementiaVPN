//go:build linux

package session

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// IPAddrSetter replaces the global IPv4 address of an interface using ip(8),
// keeping the original prefix and restoring every saved address on rollback.
type IPAddrSetter struct {
	Interface string
}

func runIP(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s IPAddrSetter) Set(addr netip.Addr) (func() error, error) {
	out, err := exec.Command("ip", "-o", "-4", "addr", "show", "dev", s.Interface).Output()
	if err != nil {
		return nil, fmt.Errorf("session: read addresses: %w", err)
	}
	var saved []string
	prefix := 24
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[2] == "inet" {
			saved = append(saved, fields[3])
			if i := strings.IndexByte(fields[3], '/'); i >= 0 {
				if p, err := netip.ParsePrefix(fields[3]); err == nil {
					prefix = p.Bits()
				}
			}
		}
	}
	if err := runIP("addr", "flush", "dev", s.Interface, "scope", "global"); err != nil {
		return nil, err
	}
	if err := runIP("addr", "add", fmt.Sprintf("%s/%d", addr, prefix), "dev", s.Interface); err != nil {
		return nil, err
	}
	return func() error {
		if err := runIP("addr", "flush", "dev", s.Interface, "scope", "global"); err != nil {
			return err
		}
		for _, a := range saved {
			if err := runIP("addr", "add", a, "dev", s.Interface); err != nil {
				return err
			}
		}
		return nil
	}, nil
}
