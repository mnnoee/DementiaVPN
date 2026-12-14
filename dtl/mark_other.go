//go:build !linux

package dtl

import "net"

func applyMark(c *net.UDPConn, mark uint32) error { return nil }
