package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

func encodeName(host string) ([]byte, error) {
	if len(host) == 0 || len(host) > 253 {
		return nil, errors.New("dns: bad name")
	}
	var out []byte
	start := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			if i > start {
				if i-start > 63 {
					return nil, errors.New("dns: label too long")
				}
				out = append(out, byte(i-start))
				out = append(out, host[start:i]...)
			}
			start = i + 1
		}
	}
	out = append(out, 0)
	return out, nil
}

func buildQuery(host string, qtype uint16) ([]byte, uint16, error) {
	name, err := encodeName(host)
	if err != nil {
		return nil, 0, err
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg := make([]byte, 12, 12+len(name)+4)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100)
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg = append(msg, name...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	return msg, id, nil
}

func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("dns: short name")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, errors.New("dns: short pointer")
			}
			return off + 2, nil
		}
		if l > 63 || off+1+l > len(msg) {
			return 0, errors.New("dns: bad label")
		}
		off += 1 + l
	}
}

func parseResponse(msg []byte, id uint16, qtype uint16) ([]string, time.Duration, int, error) {
	if len(msg) < 12 {
		return nil, 0, 0, errors.New("dns: short packet")
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return nil, 0, 0, errors.New("dns: wrong id")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return nil, 0, 0, errors.New("dns: not a response")
	}
	rcode := int(flags & 0xF)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil {
			return nil, 0, rcode, err
		}
		if off+4 > len(msg) {
			return nil, 0, rcode, errors.New("dns: truncated question")
		}
		off += 4
	}
	var ips []string
	var ttl time.Duration
	for i := 0; i < an; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil {
			return nil, 0, rcode, err
		}
		if off+10 > len(msg) {
			return nil, 0, rcode, errors.New("dns: truncated rr")
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		class := binary.BigEndian.Uint16(msg[off+2:])
		rrttl := binary.BigEndian.Uint32(msg[off+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, 0, rcode, errors.New("dns: truncated rdata")
		}
		if class == 1 && typ == qtype {
			if typ == 1 && rdlen == 4 {
				ips = append(ips, net.IP(msg[off:off+4]).String())
			}
			if typ == 28 && rdlen == 16 {
				ips = append(ips, net.IP(msg[off:off+16]).String())
			}
			d := time.Duration(rrttl) * time.Second
			if ttl == 0 || d < ttl {
				ttl = d
			}
		}
		off += rdlen
	}
	return ips, ttl, rcode, nil
}

func queryWire(ctx context.Context, server, host string, qtype uint16) ([]string, time.Duration, int, error) {
	msg, id, err := buildQuery(host, qtype)
	if err != nil {
		return nil, 0, 0, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, 0, 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, 0, 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, 0, err
	}
	if n < 12 {
		return nil, 0, 0, errors.New("dns: short udp reply")
	}
	flags := binary.BigEndian.Uint16(buf[2:])
	if flags&0x8000 == 0 {
		return nil, 0, 0, errors.New("dns: not a response")
	}
	if binary.BigEndian.Uint16(buf[:2]) != id {
		return nil, 0, 0, errors.New("dns: wrong id")
	}
	if flags&0x0200 != 0 {
		conn.Close()
		return queryWireTCP(ctx, server, msg, id, qtype)
	}
	return parseResponse(buf[:n], id, qtype)
}

func queryWireTCP(ctx context.Context, server string, msg []byte, id uint16, qtype uint16) ([]string, time.Duration, int, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, 0, 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	hdr := make([]byte, 2)
	binary.BigEndian.PutUint16(hdr, uint16(len(msg)))
	if _, err := conn.Write(append(hdr, msg...)); err != nil {
		return nil, 0, 0, err
	}
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, 0, 0, err
	}
	l := int(binary.BigEndian.Uint16(hdr))
	if l > 65535 || l < 12 {
		return nil, 0, 0, fmt.Errorf("dns: bad tcp length %d", l)
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, 0, 0, err
	}
	return parseResponse(buf, id, qtype)
}
