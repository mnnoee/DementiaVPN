package dtl

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// UTLSProfile describes one configurable uTLS ClientHello profile.
type UTLSProfile struct {
	Name     string
	ID       utls.ClientHelloID
	SpecJSON []byte
}

// ParseUTLSProfiles resolves the TOML utls_profiles list and optional custom
// ClientHelloSpec JSON file. Supported names: chrome_120, firefox_120,
// safari_16, edge_106, pq_hybrid, custom (requires specFile).
func ParseUTLSProfiles(names []string, specFile string) ([]UTLSProfile, error) {
	clean := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			clean = append(clean, n)
		}
	}
	if len(clean) == 0 {
		if specFile != "" {
			clean = []string{"custom"}
		} else {
			clean = []string{"chrome_120"}
		}
	}
	var specData []byte
	if specFile != "" {
		data, err := os.ReadFile(specFile)
		if err != nil {
			return nil, fmt.Errorf("dtl: utls_spec_file: %w", err)
		}
		var probe utls.ClientHelloSpec
		if err := json.Unmarshal(data, &probe); err != nil {
			return nil, fmt.Errorf("dtl: utls_spec_file %s: %w", specFile, err)
		}
		specData = data
	}
	out := make([]UTLSProfile, 0, len(clean))
	for _, n := range clean {
		switch n {
		case "chrome_120":
			out = append(out, UTLSProfile{Name: n, ID: utls.HelloChrome_120})
		case "firefox_120":
			out = append(out, UTLSProfile{Name: n, ID: utls.HelloFirefox_120})
		case "safari_16", "safari_16_0":
			out = append(out, UTLSProfile{Name: "safari_16", ID: utls.HelloSafari_16_0})
		case "edge_106":
			out = append(out, UTLSProfile{Name: n, ID: utls.HelloEdge_106})
		case "pq_hybrid":
			out = append(out, UTLSProfile{Name: n})
		case "custom":
			if len(specData) == 0 {
				return nil, fmt.Errorf("dtl: utls profile custom requires utls_spec_file")
			}
			out = append(out, UTLSProfile{Name: "custom", SpecJSON: append([]byte(nil), specData...)})
		default:
			return nil, fmt.Errorf("dtl: unknown utls profile %q", n)
		}
	}
	return out, nil
}

// NewUTLSConn creates and applies a fresh ClientHelloSpec for one connection.
// A fresh spec per dial avoids shared extension state between connections.
func NewUTLSConn(raw net.Conn, cfg *utls.Config, prof UTLSProfile, alpn []string) (*utls.UConn, error) {
	var spec utls.ClientHelloSpec
	var err error
	if prof.Name == "pq_hybrid" {
		spec = pqHybridSpec()
	} else if prof.Name == "custom" {
		if err := json.Unmarshal(prof.SpecJSON, &spec); err != nil {
			return nil, err
		}
	} else {
		spec, err = utls.UTLSIdToSpec(prof.ID)
		if err != nil {
			return nil, err
		}
	}
	if len(alpn) > 0 {
		set := false
		for _, ext := range spec.Extensions {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = append([]string(nil), alpn...)
				set = true
			}
		}
		if !set {
			spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: append([]string(nil), alpn...)})
		}
	}
	uconn := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uconn, nil
}

// utlsConnAdapter exposes the crypto/tls ConnectionState shape expected by
// net/http and x/net/http2 while wrapping a uTLS connection.
type utlsConnAdapter struct {
	*utls.UConn
}

func (c *utlsConnAdapter) ConnectionState() tls.ConnectionState {
	s := c.UConn.ConnectionState()
	return tls.ConnectionState{
		Version:                     s.Version,
		HandshakeComplete:           s.HandshakeComplete,
		DidResume:                   s.DidResume,
		CipherSuite:                 s.CipherSuite,
		NegotiatedProtocol:          s.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  s.NegotiatedProtocolIsMutual,
		ServerName:                  s.ServerName,
		PeerCertificates:            s.PeerCertificates,
		VerifiedChains:              s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps,
		OCSPResponse:                s.OCSPResponse,
		TLSUnique:                   s.TLSUnique,
	}
}

// pqHybridSpec builds a compact TLS 1.3 ClientHello with an X25519MLKEM768
// key share from the Chrome 131 parrot, trimming non-essential extensions so
// the TLS record (1455 bytes) still fits a single 1460-byte TCP segment. This
// avoids nDPI's split-ClientHello heuristic while negotiating a post-quantum
// hybrid group with modern Nginx/OpenSSL.
func pqHybridSpec() utls.ClientHelloSpec {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_131)
	if err != nil {
		return utls.ClientHelloSpec{}
	}
	keep := make([]utls.TLSExtension, 0, 12)
	for _, ext := range spec.Extensions {
		switch ext.(type) {
		case *utls.SNIExtension, *utls.SupportedCurvesExtension, *utls.SupportedVersionsExtension,
			*utls.SignatureAlgorithmsExtension, *utls.KeyShareExtension, *utls.ALPNExtension,
			*utls.PSKKeyExchangeModesExtension, *utls.SupportedPointsExtension, *utls.UtlsPaddingExtension:
			keep = append(keep, ext)
		}
	}
	spec.Extensions = keep
	spec.CipherSuites = []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}
	return spec
}
