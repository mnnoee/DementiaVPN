package dtl

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestNamedUTLSProfilesHandshake(t *testing.T) {
	cert, err := selfSignedCert("vpn.test.lab")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 16)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	names := []string{"chrome_120", "firefox_120", "safari_16", "edge_106"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			profiles, err := ParseUTLSProfiles([]string{name}, "")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			cfg := &utls.Config{
				ServerName:         "vpn.test.lab",
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2", "http/1.1"},
			}
			u, err := NewUTLSConn(raw, cfg, profiles[0], []string{"h2", "http/1.1"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := u.HandshakeContext(ctx); err != nil {
				t.Fatalf("handshake %s: %v", name, err)
			}
			if p := u.ConnectionState().NegotiatedProtocol; p != "h2" {
				t.Fatalf("%s negotiated ALPN %q, want h2", name, p)
			}
			_ = u.Close()
		})
	}
	_ = ln.Close()
	<-done
}
