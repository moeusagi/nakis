package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const (
	Cozy byte = 0
	Oops byte = 2

	AuthSize = 32
)

var authLabel = []byte("nakis/auth/v2")

func Tag(id, binding []byte) []byte {
	h := hmac.New(sha256.New, id)
	h.Write(authLabel)
	h.Write(binding)
	return h.Sum(nil)
}

func Check(id, binding, got []byte) bool {
	return hmac.Equal(Tag(id, binding), got)
}

func ParseUUID(s string) ([]byte, error) {
	raw := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(raw) != 32 {
		return nil, errors.New("uuid wants 32 hex chars")
	}
	out := make([]byte, 16)
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(raw[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	allZero := true
	for _, b := range out {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, errors.New("uuid is all zero")
	}
	return out, nil
}

type MewError struct {
	Code byte
	Msg  string
}

func (e *MewError) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("nakis peer code %d", e.Code)
	}
	return e.Msg
}

func OopsBytes(code byte, msg string) []byte {
	if len(msg) > 250 {
		msg = msg[:250]
	}
	b := make([]byte, 0, 3+len(msg))
	b = append(b, Oops, code, byte(len(msg)))
	return append(b, msg...)
}

func ReadReply(r io.Reader) error {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	if b[0] == Cozy {
		return nil
	}
	if b[0] != Oops {
		return fmt.Errorf("nakis: odd reply head 0x%x", b[0])
	}
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	msg := make([]byte, int(h[1]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return err
	}
	return &MewError{Code: h[0], Msg: string(msg)}
}

const (
	atyp4  = 1
	atyp6  = 4
	atypNm = 3
)

// ValidHostname reports whether h is a valid ASCII DNS hostname: 1..253
// bytes, dot-separated labels of 1..63 characters using letters, digits,
// hyphens or underscores. A single trailing dot is allowed.
func ValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func EncodeAddr(host string, port uint16) ([]byte, error) {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, errors.New("nakis: zoned address not allowed")
		}
		ip = ip.Unmap()
		if ip.Is4() {
			a := ip.As4()
			b := make([]byte, 0, 7)
			b = append(b, atyp4)
			b = append(b, a[:]...)
			return binary.BigEndian.AppendUint16(b, port), nil
		}
		a := ip.As16()
		b := make([]byte, 0, 19)
		b = append(b, atyp6)
		b = append(b, a[:]...)
		return binary.BigEndian.AppendUint16(b, port), nil
	}
	if !ValidHostname(host) {
		return nil, errors.New("nakis: bad host")
	}
	b := make([]byte, 0, 4+len(host))
	b = append(b, atypNm, byte(len(host)))
	b = append(b, host...)
	return binary.BigEndian.AppendUint16(b, port), nil
}

func DecodeAddr(b []byte) (string, uint16, int, error) {
	if len(b) < 1 {
		return "", 0, 0, errors.New("nakis: short addr")
	}
	var host string
	var off int
	switch b[0] {
	case atyp4:
		if len(b) < 7 {
			return "", 0, 0, errors.New("nakis: short v4")
		}
		var a [4]byte
		copy(a[:], b[1:5])
		host = netip.AddrFrom4(a).String()
		off = 5
	case atyp6:
		if len(b) < 19 {
			return "", 0, 0, errors.New("nakis: short v6")
		}
		var a [16]byte
		copy(a[:], b[1:17])
		host = netip.AddrFrom16(a).String()
		off = 17
	case atypNm:
		if len(b) < 4 {
			return "", 0, 0, errors.New("nakis: short name")
		}
		n := int(b[1])
		if n == 0 || n > 253 || len(b) < 2+n+2 {
			return "", 0, 0, errors.New("nakis: bad name")
		}
		if !ValidHostname(string(b[2 : 2+n])) {
			return "", 0, 0, errors.New("nakis: bad host char")
		}
		host = string(b[2 : 2+n])
		off = 2 + n
	default:
		return "", 0, 0, fmt.Errorf("nakis: bad atyp %d", b[0])
	}
	if len(b) < off+2 {
		return "", 0, 0, errors.New("nakis: short port")
	}
	return host, binary.BigEndian.Uint16(b[off : off+2]), off + 2, nil
}

func EncodeDatagram(host string, port uint16, data []byte) ([]byte, error) {
	a, err := EncodeAddr(host, port)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, len(a)+len(data))
	b = append(b, a...)
	return append(b, data...), nil
}

func DecodeDatagram(p []byte) (string, uint16, []byte, error) {
	host, port, n, err := DecodeAddr(p)
	if err != nil {
		return "", 0, nil, err
	}
	return host, port, p[n:], nil
}

func HostPort(host string, port uint16) string {
	return netJoin(host, port)
}

func netJoin(host string, port uint16) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(int(port))
	}
	return host + ":" + strconv.Itoa(int(port))
}

const UoTHost = "udp.nakis.arpa"
const MaxUDPRecord = 65535 + 259
const AuthVersion byte = 2

func AuthHello(id, binding []byte) []byte {
	b := Tag(id, binding)
	return append(b, AuthVersion)
}

func CheckAuth(id, binding, hello []byte) bool {
	if len(hello) != AuthSize+1 || hello[AuthSize] != AuthVersion {
		return false
	}
	return Check(id, binding, hello[:AuthSize])
}

func EncodeUDPRecord(host string, port uint16, data []byte) ([]byte, error) {
	addr, err := EncodeAddr(host, port)
	if err != nil {
		return nil, err
	}
	n := len(addr) + len(data)
	if n <= 0 || n > MaxUDPRecord {
		return nil, errors.New("nakis: udp record too large")
	}
	b := make([]byte, 0, 4+n)
	b = binary.BigEndian.AppendUint32(b, uint32(n))
	b = append(b, addr...)
	return append(b, data...), nil
}

func ReadUDPRecord(r io.Reader, buf []byte) (string, uint16, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return "", 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(h[:]))
	if n <= 0 || n > MaxUDPRecord {
		return "", 0, nil, errors.New("nakis: bad udp record length")
	}
	if cap(buf) < n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", 0, nil, err
	}
	host, port, ln, err := DecodeAddr(buf)
	if err != nil {
		return "", 0, nil, err
	}
	return host, port, buf[ln:], nil
}

// UDPRecordReader reads length-prefixed UoT records while preserving any
// partially consumed header or body across read timeouts. ReadUDPRecord loses
// that state when io.ReadFull returns an error after consuming bytes, so a
// caller that retries after a timeout would desynchronize the stream.
type UDPRecordReader struct {
	r    io.Reader
	hdr  [4]byte
	hlen int
	body []byte
	blen int
}

func NewUDPRecordReader(r io.Reader) *UDPRecordReader {
	return &UDPRecordReader{r: r}
}

// Read returns the next record. The returned payload aliases buf (when it is
// large enough) and is only valid until the next Read call.
func (u *UDPRecordReader) Read(buf []byte) (string, uint16, []byte, error) {
	for u.hlen < len(u.hdr) {
		n, err := u.r.Read(u.hdr[u.hlen:])
		if n > 0 {
			u.hlen += n
		}
		if u.hlen == len(u.hdr) {
			break
		}
		if err != nil {
			return "", 0, nil, err
		}
		if n == 0 {
			return "", 0, nil, io.ErrNoProgress
		}
	}
	if u.body == nil {
		size := int(binary.BigEndian.Uint32(u.hdr[:]))
		if size <= 0 || size > MaxUDPRecord {
			u.hlen = 0
			return "", 0, nil, errors.New("nakis: bad udp record length")
		}
		if cap(buf) >= size {
			u.body = buf[:size]
		} else {
			u.body = make([]byte, size)
		}
		u.blen = 0
	}
	for u.blen < len(u.body) {
		n, err := u.r.Read(u.body[u.blen:])
		if n > 0 {
			u.blen += n
		}
		if u.blen == len(u.body) {
			break
		}
		if err != nil {
			return "", 0, nil, err
		}
		if n == 0 {
			return "", 0, nil, io.ErrNoProgress
		}
	}
	host, port, ln, err := DecodeAddr(u.body)
	var payload []byte
	if err == nil {
		payload = u.body[ln:]
	}
	u.hlen = 0
	u.body = nil
	u.blen = 0
	if err != nil {
		return "", 0, nil, err
	}
	return host, port, payload, nil
}
