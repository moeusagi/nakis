package nudp

import (
	"errors"
)

const (
	magicSize   = 8
	epochSize   = 8
	seqSize     = 8
	sessionSize = 16
	nonceSize   = 32
	proofSize   = 32
	tagSize     = 16

	EpochSeconds = 120

	epochWindow = 1

	helloHeadSize = magicSize + epochSize + 1
	helloBodySize = sessionSize + nonceSize + proofSize
	replyHeadSize = 1 + nonceSize + proofSize
	confirmSize   = proofSize

	maxHandshakePad = 255
	maxDataPad      = 63

	frameHeaderSize = epochSize + seqSize
	aadSize         = 1 + epochSize + seqSize
	aadTag          = 0x01

	minFrameLen = frameHeaderSize + 1 + 1 + tagSize
	maxPlain    = 32 << 10
	maxFrameLen = frameHeaderSize + 1 + maxPlain + maxDataPad + tagSize
)

const (
	labelAuth     = "nakis/nudp auth"
	labelEpoch    = "nakis/nudp epoch"
	labelKeys     = "nakis/nudp keys"
	labelHello    = "nakis/nudp hello"
	labelReply    = "nakis/nudp reply"
	labelConfirm  = "nakis/nudp confirm"
	labelC2SKey   = "nakis/nudp c2s key"
	labelC2SNonce = "nakis/nudp c2s nonce"
	labelS2CKey   = "nakis/nudp s2c key"
	labelS2CNonce = "nakis/nudp s2c nonce"
	labelHdrEpoch = "nakis/nudp hdr epoch"
	labelHdrSeq   = "nakis/nudp hdr seq"
)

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
	ErrClock    = errors.New("nudp: epoch outside time window")
	ErrReplay   = errors.New("nudp: replayed session")
)
