package nudp

import (
	"errors"
)

const (
	magic = "NAKISNUD"

	// Version is the NUDP wire version.
	Version = 1

	sessionSize = 16
	nonceSize   = 32
	proofSize   = 32
	tagSize     = 16

	helloSize   = len(magic) + 1 + 1 + 1 + sessionSize + nonceSize + proofSize
	serverSize  = 1 + 1 + nonceSize + proofSize
	confirmSize = proofSize

	minFrameLen = 8 + tagSize + 1
	maxPlain    = 32 << 10
	maxFrameLen = 8 + maxPlain + tagSize
)

const (
	labelAuth     = "nakis/nudp/v1 auth"
	labelKeys     = "nakis/nudp/v1 keys"
	labelHello    = "nakis/nudp/v1 hello"
	labelReply    = "nakis/nudp/v1 reply"
	labelConfirm  = "nakis/nudp/v1 confirm"
	labelC2SKey   = "nakis/nudp/v1 c2s key"
	labelS2CKey   = "nakis/nudp/v1 s2c key"
	labelC2SNonce = "nakis/nudp/v1 c2s nonce"
	labelS2CNonce = "nakis/nudp/v1 s2c nonce"
)

// Role selects the shape of a NUDP connection. Full carries both directions
// on one TCP connection; Up and Down are paired as two simplex connections.
type Role uint8

const (
	RoleFull Role = iota
	RoleUp
	RoleDown
)

func (r Role) valid() bool { return r <= RoleDown }

func (r Role) String() string {
	switch r {
	case RoleFull:
		return "full"
	case RoleUp:
		return "up"
	case RoleDown:
		return "down"
	default:
		return "?"
	}
}

var (
	ErrAuth     = errors.New("nudp: authentication failed")
	ErrSequence = errors.New("nudp: sequence violation")
	ErrProtocol = errors.New("nudp: protocol error")
	ErrTooLarge = errors.New("nudp: packet too large")
)
