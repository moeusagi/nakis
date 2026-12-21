package nudp

import (
	"errors"
)

const (
	// Version is the NUDP wire version.
	Version = 2

	magicSize   = 8
	epochSize   = 8
	seqSize     = 8
	sessionSize = 16
	nonceSize   = 32
	proofSize   = 32
	tagSize     = 16

	// EpochSeconds is how long one key epoch lasts. Data keys are derived from
	// the handshake secret and the epoch number, so a long-lived connection
	// rotates both directions every two minutes without extra messages.
	EpochSeconds = 120

	// epochWindow is how many epochs a peer's clock may differ from ours before
	// a handshake or data frame is rejected. Epochs are two minutes long, so
	// the tolerance covers a few minutes of NTP drift in either direction.
	epochWindow = 1

	// Handshake field sizes. Every handshake message ends with a random-length
	// padding block, so no fixed-size plaintext pattern is exposed on the wire.
	helloHeadSize = magicSize + 1 + epochSize + 1 // magic, version, epoch, role
	helloBodySize = sessionSize + nonceSize + proofSize
	replyHeadSize = 1 + 1 + nonceSize + proofSize // version, status, snonce, proof
	confirmSize   = proofSize

	maxHandshakePad = 255
	maxDataPad      = 63

	frameHeaderSize = epochSize + seqSize // epoch, sequence
	aadSize         = 1 + epochSize + seqSize

	minFrameLen = frameHeaderSize + 1 + 1 + tagSize // header, pad length, >=1 payload byte
	maxPlain    = 32 << 10
	maxFrameLen = frameHeaderSize + 1 + maxPlain + maxDataPad + tagSize
)

const (
	labelAuth     = "nakis/nudp/v2 auth"
	labelEpoch    = "nakis/nudp/v2 epoch"
	labelKeys     = "nakis/nudp/v2 keys"
	labelHello    = "nakis/nudp/v2 hello"
	labelReply    = "nakis/nudp/v2 reply"
	labelConfirm  = "nakis/nudp/v2 confirm"
	labelC2SKey   = "nakis/nudp/v2 c2s key"
	labelC2SNonce = "nakis/nudp/v2 c2s nonce"
	labelS2CKey   = "nakis/nudp/v2 s2c key"
	labelS2CNonce = "nakis/nudp/v2 s2c nonce"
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
	// ErrClock means the peer's epoch is outside the accepted time window.
	ErrClock = errors.New("nudp: epoch outside time window")
	// ErrReplay means the session ID was already accepted recently.
	ErrReplay = errors.New("nudp: replayed session")
)
