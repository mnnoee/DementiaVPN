//go:build linux

package dtl

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// tcpControl sets SO_MARK and TCP_USER_TIMEOUT on new TCP sockets.
func tcpControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			if mark != 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
			if serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 6000)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}
