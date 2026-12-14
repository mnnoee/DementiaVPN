//go:build linux

package control

import (
	"net"

	"golang.org/x/sys/unix"
)

// bindToDevice pins the control socket to the tunnel device, so datagrams
// arriving on any other interface are never delivered to it.
func bindToDevice(c *net.UDPConn, iface string) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
	}); err != nil {
		return err
	}
	return serr
}
