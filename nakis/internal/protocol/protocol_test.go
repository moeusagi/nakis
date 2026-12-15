package protocol

import (
	"testing"
)

func TestTag(t *testing.T) {
	id, _ := ParseUUID("00112233-4455-6677-8899-aabbccddeeff")
	a := Tag(id, []byte("bind"))
	b := Tag(id, []byte("other"))
	if len(a) != AuthSize || string(a) == string(b) {
		t.Fatal("tag mismatch")
	}
	if !Check(id, []byte("bind"), a) || Check(id, []byte("bind"), b) {
		t.Fatal("check")
	}
}

func TestAddrRound(t *testing.T) {
	for _, host := range []string{"1.2.3.4", "2001:db8::1", "example.com"} {
		b, err := EncodeAddr(host, 443)
		if err != nil {
			t.Fatal(err)
		}
		h, p, n, err := DecodeAddr(b)
		if err != nil || h != host || p != 443 || n != len(b) {
			t.Fatalf("%s -> %s %d %d %v", host, h, p, n, err)
		}
	}
}
