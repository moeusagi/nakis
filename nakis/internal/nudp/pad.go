package nudp

import (
	"fmt"
	"math/rand/v2"
	"net"
)

func randomPadLen(max int) int {
	if max <= 0 {
		return 0
	}
	return rand.IntN(max + 1)
}

func fillRandom(dst []byte) {
	for len(dst) >= 8 {
		v := rand.Uint64()
		for i := 0; i < 8; i++ {
			dst[i] = byte(v >> (8 * i))
		}
		dst = dst[8:]
	}
	if len(dst) > 0 {
		v := rand.Uint64()
		for i := range dst {
			dst[i] = byte(v >> (8 * i))
		}
	}
}

func appendPad(dst []byte, maxPad int) []byte {
	n := randomPadLen(maxPad)
	dst = append(dst, byte(n))
	if n == 0 {
		return dst
	}
	start := len(dst)
	dst = append(dst, make([]byte, n)...)
	fillRandom(dst[start:])
	return dst
}

func readPad(raw net.Conn, maxPad int) error {
	var b [1]byte
	if err := readExact(raw, b[:]); err != nil {
		return err
	}
	n := int(b[0])
	if n > maxPad {
		return fmt.Errorf("%w: padding %d", ErrProtocol, n)
	}
	if n == 0 {
		return nil
	}
	buf := make([]byte, n)
	return readExact(raw, buf)
}
