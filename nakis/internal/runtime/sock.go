//go:build linux

package runtime

import (
	"syscall"

	. "github.com/n-yarvex/nakis/internal/protocol"
)

func init() {
	SetCongestion(func(fd uintptr, name string) error {
		return syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
	})
}
