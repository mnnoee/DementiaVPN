package dtl

import (
	"fmt"
	"net/netip"
	"strings"
)

// MultiIPConfig configures a pool of server IP addresses for multi-homing.
//
// On the client, UDPIn is the list of remote server IPs that UDP traffic is
// rotated across (per port/budget slot); TCPIn is the equivalent list for the
// TLS fallback dial target.
//
// On the server (Role = "server"), UDPIn is the list of local addresses to
// bind for incoming UDP. If UDPOut is set, server replies to a flow that
// arrived on UDPIn[i] are sent from UDPOut[i] (asymmetric ingress/egress).
// UDPOut must have the same length as UDPIn.
//
// TCP is connection-oriented: a TCP reply must use the address the client
// connected to, so TCPOut is reserved for future split-connection designs and
// is not used for asymmetric replies today. TCPIn on the client works as a
// destination pool and the server's wildcard listener accepts every local IP.
type MultiIPConfig struct {
	Enabled bool
	Role    string // "client" or "server"; inferred when empty
	Pool    []netip.Addr
	UDPIn   []netip.Addr
	UDPOut  []netip.Addr
	TCPIn   []netip.Addr
	TCPOut  []netip.Addr
}

// normalizeMultiIP fills defaults and infers the role from the rest of the
// bind config when it was not specified explicitly.
func (m *MultiIPConfig) normalize(inferredServer bool) {
	if !m.Enabled {
		return
	}
	if len(m.UDPIn) == 0 && len(m.Pool) > 0 {
		m.UDPIn = append([]netip.Addr(nil), m.Pool...)
	}
	if len(m.TCPIn) == 0 && len(m.Pool) > 0 {
		m.TCPIn = append([]netip.Addr(nil), m.Pool...)
	}
	if len(m.UDPIn) > 0 && len(m.UDPOut) == 0 {
		m.UDPOut = append([]netip.Addr(nil), m.UDPIn...)
	}
	if len(m.TCPIn) > 0 && len(m.TCPOut) == 0 {
		m.TCPOut = append([]netip.Addr(nil), m.TCPIn...)
	}
	if m.Role == "" {
		if inferredServer {
			m.Role = "server"
		} else {
			m.Role = "client"
		}
	}
}

func (m *MultiIPConfig) isServer() bool {
	return m.Enabled && m.Role == "server"
}

func (m *MultiIPConfig) isClient() bool {
	return m.Enabled && m.Role != "server"
}

// validate checks the parsed configuration before it reaches NewBind.
func (m *MultiIPConfig) validate() error {
	if !m.Enabled {
		return nil
	}
	if m.Role != "" && m.Role != "client" && m.Role != "server" {
		return fmt.Errorf("dtl: multi_ip.role must be client or server")
	}
	if len(m.UDPIn) == 0 && len(m.Pool) > 0 {
		m.UDPIn = append([]netip.Addr(nil), m.Pool...)
	}
	if len(m.TCPIn) == 0 && len(m.Pool) > 0 {
		m.TCPIn = append([]netip.Addr(nil), m.Pool...)
	}
	if m.Role == "server" && len(m.UDPIn) == 0 {
		return fmt.Errorf("dtl: multi_ip server needs at least one udp_in address")
	}
	if len(m.UDPOut) > 0 && len(m.UDPIn) > 0 && len(m.UDPOut) != len(m.UDPIn) {
		return fmt.Errorf("dtl: multi_ip udp_out length %d != udp_in length %d", len(m.UDPOut), len(m.UDPIn))
	}
	for _, ip := range append(append(append(append([]netip.Addr(nil), m.Pool...), m.UDPIn...), m.UDPOut...), append(m.TCPIn, m.TCPOut...)...) {
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("dtl: multi_ip: invalid address %v", ip)
		}
	}
	return nil
}

// parseMultiIPList converts a list of textual IPs (without ports).
func parseMultiIPList(field string, vals []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(vals))
	for _, raw := range vals {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("dtl: multi_ip.%s: %w", field, err)
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// tcpDialAddrs builds the client-side TLS destination pool. The port comes
// from tcp_fallback.remote_addr (default 443).
func (cfg *BindConfig) tcpDialAddrs() []netip.AddrPort {
	if !cfg.MultiIP.Enabled || len(cfg.MultiIP.TCPIn) == 0 {
		return nil
	}
	port := uint16(443)
	if cfg.TCPFallback.RemoteAddr.IsValid() {
		port = cfg.TCPFallback.RemoteAddr.Port()
	}
	out := make([]netip.AddrPort, 0, len(cfg.MultiIP.TCPIn))
	for _, ip := range cfg.MultiIP.TCPIn {
		if ip.IsValid() {
			out = append(out, netip.AddrPortFrom(ip, port))
		}
	}
	return out
}
