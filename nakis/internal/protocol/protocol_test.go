package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

const testUUID = "00000000-0000-0000-0000-000000000001"

func TestParseUUID(t *testing.T) {
	id, err := ParseUUID(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 16 || id[15] != 1 {
		t.Fatalf("id = %x", id)
	}
	bad := []string{
		"", "not-a-uuid",
		"00000000-0000-0000-0000-00000000000",
		"00000000-0000-0000-0000-000000000000",
		"00000000-0000-0000-0000-00000000000g",
		strings.Repeat("0", 32),
	}
	for _, s := range bad {
		if _, err := ParseUUID(s); err == nil {
			t.Fatalf("ParseUUID(%q) accepted", s)
		}
	}
}

func TestValidHostname(t *testing.T) {
	good := []string{"example.com", "a", "a-b_c.example", "Example.COM", "example.com."}
	for _, h := range good {
		if !ValidHostname(h) {
			t.Fatalf("ValidHostname(%q) = false", h)
		}
	}
	bad := []string{
		"", ".", "..", "a..b", ".example.com", "example..com",
		"a b.com", "a/b.com", "a:b", "[::1]", "ü.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62),
	}
	for _, h := range bad {
		if ValidHostname(h) {
			t.Fatalf("ValidHostname(%q) = true", h)
		}
	}
}

func TestEncodeDecodeAddr(t *testing.T) {
	cases := []struct {
		host string
		want string
		port uint16
	}{
		{"1.2.3.4", "1.2.3.4", 80},
		{"::ffff:1.2.3.4", "1.2.3.4", 53},
		{"2001:db8::1", "2001:db8::1", 443},
		{"[2001:db8::1]", "2001:db8::1", 443},
		{"example.com", "example.com", 8080},
		{"example.com.", "example.com.", 1},
	}
	for _, tc := range cases {
		b, err := EncodeAddr(tc.host, tc.port)
		if err != nil {
			t.Fatalf("EncodeAddr(%q): %v", tc.host, err)
		}
		host, port, n, err := DecodeAddr(append(b, 0xaa))
		if err != nil {
			t.Fatalf("DecodeAddr(%q): %v", tc.host, err)
		}
		if host != tc.want || port != tc.port || n != len(b) {
			t.Fatalf("roundtrip %q: got host=%q port=%d n=%d (want %q %d %d)", tc.host, host, port, n, tc.want, tc.port, len(b))
		}
	}
	badHosts := []string{"fe80::1%eth0", "", "a..b", "a/b", strings.Repeat("a", 254)}
	for _, h := range badHosts {
		if _, err := EncodeAddr(h, 80); err == nil {
			t.Fatalf("EncodeAddr(%q) accepted", h)
		}
	}

	if _, _, _, err := DecodeAddr(nil); err == nil {
		t.Fatal("empty addr accepted")
	}
	if _, _, _, err := DecodeAddr([]byte{9, 1, 2}); err == nil {
		t.Fatal("bad atyp accepted")
	}
	trunc := [][]byte{
		{atyp4, 1, 2, 3},
		{atyp6, 1, 2, 3},
		{atypNm},
		{atypNm, 3, 'a', 'b'},
		{atypNm, 3, 'a', 'b', 'c', 0},
		{atypNm, 3, 'a', '/', 'c', 0, 1},
		{atyp4, 1, 2, 3, 4, 0},
	}
	for i, b := range trunc {
		if _, _, _, err := DecodeAddr(b); err == nil {
			t.Fatalf("truncated addr %d accepted: %x", i, b)
		}
	}

	data, err := EncodeDatagram("example.com", 5353, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	host, port, payload, err := DecodeDatagram(data)
	if err != nil || host != "example.com" || port != 5353 || string(payload) != "payload" {
		t.Fatalf("datagram = %q %d %q %v", host, port, payload, err)
	}
}

func TestUDPRecordRoundtripAndLimits(t *testing.T) {
	for _, host := range []string{"1.2.3.4", "2001:db8::1", "example.com"} {
		rec, err := EncodeUDPRecord(host, 53, []byte("hello"))
		if err != nil {
			t.Fatalf("encode %q: %v", host, err)
		}
		length := binary.BigEndian.Uint32(rec[:4])
		if int(length) != len(rec)-4 {
			t.Fatalf("record length = %d, want %d", length, len(rec)-4)
		}
		buf := make([]byte, 0, len(rec))
		gotHost, gotPort, data, err := ReadUDPRecord(bytes.NewReader(rec), buf)
		if err != nil || gotHost != host || gotPort != 53 || string(data) != "hello" {
			t.Fatalf("decode %q: host=%q port=%d data=%q err=%v", host, gotHost, gotPort, data, err)
		}
	}

	// Empty payload is legal.
	rec, err := EncodeUDPRecord("1.2.3.4", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, data, err := ReadUDPRecord(bytes.NewReader(rec), nil); err != nil || len(data) != 0 {
		t.Fatalf("empty payload: data=%q err=%v", data, err)
	}

	// Maximum UDP payload fits; one byte more is rejected.
	addr, _ := EncodeAddr("1.2.3.4", 53)
	maxData := make([]byte, MaxUDPRecord-len(addr))
	if _, err := EncodeUDPRecord("1.2.3.4", 53, maxData); err != nil {
		t.Fatalf("max payload rejected: %v", err)
	}
	if _, err := EncodeUDPRecord("1.2.3.4", 53, append(maxData, 0)); err == nil {
		t.Fatal("oversized payload accepted")
	}

	// Reuse of a large caller buffer must yield the exact record slice.
	big := make([]byte, MaxUDPRecord+10)
	host, port, data, err := ReadUDPRecord(bytes.NewReader(rec), big)
	if err != nil || host != "1.2.3.4" || port != 0 || len(data) != 0 {
		t.Fatalf("reused buffer: %q %d %d %v", host, port, len(data), err)
	}

	badHeaders := [][]byte{
		{0, 0, 0, 0},
		{0, 0, 0, 1, 1},
		{0, 0, 0, 4, 1, 2},
		{0, 0, 0x12, 0, 1, 2, 3, 4},
	}
	for i, b := range badHeaders {
		if _, _, _, err := ReadUDPRecord(bytes.NewReader(b), nil); err == nil {
			t.Fatalf("bad record %d accepted", i)
		}
	}
	// Non-address payload under a valid length header.
	badAddr := make([]byte, 4+3)
	binary.BigEndian.PutUint32(badAddr, 3)
	if _, _, _, err := ReadUDPRecord(bytes.NewReader(badAddr), nil); err == nil {
		t.Fatal("bad address record accepted")
	}
	if _, _, _, err := ReadUDPRecord(bytes.NewReader([]byte{0, 0, 0, 5, 1}), nil); !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		t.Fatalf("truncated record err = %v", err)
	}
}

func TestAuthAndReply(t *testing.T) {
	id, _ := ParseUUID(testUUID)
	binding := []byte("binding-123")
	hello := AuthHello(id, binding)
	if !CheckAuth(id, binding, hello) {
		t.Fatal("valid AuthHello rejected")
	}
	if CheckAuth(id, []byte("other"), hello) {
		t.Fatal("wrong binding accepted")
	}
	badVer := append([]byte(nil), hello...)
	badVer[len(badVer)-1] = AuthVersion + 1
	if CheckAuth(id, binding, badVer) {
		t.Fatal("wrong auth version accepted")
	}
	if CheckAuth(id, binding, hello[:len(hello)-1]) {
		t.Fatal("short auth accepted")
	}

	if err := ReadReply(bytes.NewReader([]byte{Cozy})); err != nil {
		t.Fatalf("Cozy: %v", err)
	}
	mew := OopsBytes(7, "nope")
	err := ReadReply(bytes.NewReader(mew))
	var got *MewError
	if !errors.As(err, &got) || got.Code != 7 || got.Msg != "nope" {
		t.Fatalf("Oops = %v", err)
	}
	long := OopsBytes(1, strings.Repeat("x", 300))
	if len(long) != 3+250 {
		t.Fatalf("Oops long msg truncation len=%d", len(long))
	}
	if err := ReadReply(bytes.NewReader([]byte{'X'})); err == nil {
		t.Fatal("bad reply head accepted")
	}
	if err := ReadReply(bytes.NewReader([]byte{Oops, 1, 5, 'a'})); err == nil {
		t.Fatal("truncated Oops accepted")
	}
}
