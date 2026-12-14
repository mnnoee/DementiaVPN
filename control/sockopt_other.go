//go:build !linux

package control

import "net"

// bindToDevice is a no-op where SO_BINDTODEVICE does not exist.
func bindToDevice(c *net.UDPConn, iface string) error { return nil }
