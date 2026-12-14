//go:build !linux

package dtl

import "syscall"

func tcpControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
