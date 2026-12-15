//go:build linux

package runtime

import (
	"net"
	"syscall"
)

func tuneConn(c net.Conn) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 25, 16384)
		_ = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, 13, "bbr")
	})
}
