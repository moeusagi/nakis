package nudp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	KeySize  = 32
	UUIDSize = 16
)

type Key [KeySize]byte

func ParseKey(s string) (Key, error) {
	var k Key
	if s == "" {
		return k, errors.New("nudp_key is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return k, fmt.Errorf("nudp_key: invalid base64: %w", err)
	}
	if len(raw) != KeySize {
		return k, fmt.Errorf("nudp_key: want %d bytes, got %d", KeySize, len(raw))
	}
	copy(k[:], raw)
	if k == (Key{}) {
		return k, errors.New("nudp_key must not be all zero")
	}
	return k, nil
}

// epochOf maps a wall-clock time to its key epoch. Epoch boundaries are shared
// by both peers, so no epoch number ever needs to be sent in a data packet.
func epochOf(t time.Time) uint64 {
	sec := t.Unix()
	if sec <= 0 {
		return 0
	}
	return uint64(sec) / EpochSeconds
}

// epochWithin reports whether epoch is within epochWindow buckets of now.
func epochWithin(epoch, now uint64) bool {
	if epoch > now {
		return epoch-now <= epochWindow
	}
	return now-epoch <= epochWindow
}

func epochBytes(epoch uint64) [epochSize]byte {
	var b [epochSize]byte
	binary.BigEndian.PutUint64(b[:], epoch)
	return b
}

func hmacSum(key []byte, parts ...[]byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	for _, p := range parts {
		mac.Write(p)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func deriveAuthKey(key Key, uuid []byte) ([32]byte, error) {
	var zero [32]byte
	if key == (Key{}) {
		return zero, errors.New("nudp: key must not be all zero")
	}
	if len(uuid) != UUIDSize {
		return zero, errors.New("nudp: uuid must be 16 bytes")
	}
	return hmacSum(key[:], []byte(labelAuth), uuid), nil
}

// epochKey derives the long-term key for one epoch from the PSK-bound auth key.
// It looks random without the PSK and changes every EpochSeconds.
func epochKey(authKey [32]byte, epoch uint64) [32]byte {
	eb := epochBytes(epoch)
	return hmacSum(authKey[:], []byte(labelEpoch), eb[:])
}

// deriveHandshakeKey binds the session secret to the handshake transcript.
func deriveHandshakeKey(ek [32]byte, transcript []byte) [32]byte {
	return hmacSum(ek[:], []byte(labelKeys), transcript)
}

// deriveDataMaterial returns the AEAD key and nonce base for one direction and
// one epoch. Later epochs yield unrelated material, so keys rotate with wall
// time even when the connection stays idle.
func deriveDataMaterial(k0 [32]byte, clientToServer bool, epoch uint64) ([32]byte, [12]byte) {
	keyLabel, nonceLabel := labelS2CKey, labelS2CNonce
	if clientToServer {
		keyLabel, nonceLabel = labelC2SKey, labelC2SNonce
	}
	eb := epochBytes(epoch)
	key := hmacSum(k0[:], []byte(keyLabel), eb[:])
	nonceSum := hmacSum(k0[:], []byte(nonceLabel), eb[:])
	var base [12]byte
	copy(base[:], nonceSum[:12])
	return key, base
}

func hmacProof(authKey [32]byte, label string, transcript []byte) [32]byte {
	return hmacSum(authKey[:], []byte(label), transcript)
}
