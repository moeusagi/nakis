package nudp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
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

func deriveAuthKey(key Key, uuid []byte) ([]byte, error) {
	if key == (Key{}) {
		return nil, errors.New("nudp: key must not be all zero")
	}
	if len(uuid) != UUIDSize {
		return nil, errors.New("nudp: uuid must be 16 bytes")
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(labelAuth))
	mac.Write(uuid)
	return mac.Sum(nil), nil
}

type sessionKeys struct {
	c2sKey   [32]byte
	s2cKey   [32]byte
	c2sNonce [12]byte
	s2cNonce [12]byte
}

func deriveSessionKeys(authKey, transcript []byte) sessionKeys {
	seedMAC := hmac.New(sha256.New, authKey)
	seedMAC.Write([]byte(labelKeys))
	seedMAC.Write(transcript)
	seed := seedMAC.Sum(nil)
	expand := func(label string) [32]byte {
		mac := hmac.New(sha256.New, seed)
		mac.Write([]byte(label))
		var out [32]byte
		copy(out[:], mac.Sum(nil))
		return out
	}
	var k sessionKeys
	k.c2sKey = expand(labelC2SKey)
	n := expand(labelC2SNonce)
	copy(k.c2sNonce[:], n[:12])
	k.s2cKey = expand(labelS2CKey)
	n = expand(labelS2CNonce)
	copy(k.s2cNonce[:], n[:12])
	return k
}

func hmacProof(authKey []byte, label string, transcript []byte) [32]byte {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte(label))
	mac.Write(transcript)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}
