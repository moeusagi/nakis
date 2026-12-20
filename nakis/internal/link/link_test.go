package link

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/secure"
)

const linkUUID = "00000000-0000-0000-0000-000000000001"

func writeLinkFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFormatParseRoundtrip(t *testing.T) {
	c := config.DefaultClient()
	c.UUID = linkUUID
	c.Server = "1.2.3.4:443,5.6.7.8:8443"
	c.SNI = "example.com"
	c.TLSPins = []string{strings.Repeat("ab", 32)}
	rawECH := []byte{1, 2, 3, 4}
	c.ECHConfig = base64.StdEncoding.EncodeToString(rawECH)

	s, err := FormatLink(c, "node one")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "nakis://"+linkUUID+"@") {
		t.Fatalf("formatted link = %q", s)
	}
	n, err := ParseLink(s)
	if err != nil {
		t.Fatalf("ParseLink(%q): %v", s, err)
	}
	if n.Name != "node one" {
		t.Fatalf("name = %q", n.Name)
	}
	got := n.Config
	if got.Server != "1.2.3.4:443,5.6.7.8:8443" || got.SNI != "example.com" {
		t.Fatalf("server/sni = %q / %q", got.Server, got.SNI)
	}
	if len(got.TLSPins) != 1 || got.TLSPins[0] != strings.Repeat("ab", 32) {
		t.Fatalf("pins = %v", got.TLSPins)
	}
	decoded, err := base64.StdEncoding.DecodeString(got.ECHConfig)
	if err != nil || string(decoded) != string(rawECH) {
		t.Fatalf("ech = %q decode err=%v", got.ECHConfig, err)
	}
}

func TestParseLinkValidation(t *testing.T) {
	base := "nakis://" + linkUUID + "@1.2.3.4:443?v=3&sni=example.com"
	if n, err := ParseLink(base); err != nil || n.Config.Server != "1.2.3.4:443" {
		t.Fatalf("baseline link rejected: %+v %v", n, err)
	}
	cases := []struct {
		name string
		link string
	}{
		{"not-nakis", "http://" + linkUUID + "@1.2.3.4:443?v=3&sni=example.com"},
		{"path", base + "/extra"},
		{"password", "nakis://" + linkUUID + ":pw@1.2.3.4:443?v=3&sni=example.com"},
		{"no-user", "nakis://1.2.3.4:443?v=3&sni=example.com"},
		{"bad-uuid", "nakis://notauuid@1.2.3.4:443?v=3&sni=example.com"},
		{"no-port", "nakis://" + linkUUID + "@1.2.3.4?v=3&sni=example.com"},
		{"port-zero", "nakis://" + linkUUID + "@1.2.3.4:0?v=3&sni=example.com"},
		{"unknown-param", base + "&foo=bar"},
		{"duplicate-v", base + "&v=3"},
		{"duplicate-sni", base + "&sni=example.org"},
		{"missing-v", "nakis://" + linkUUID + "@1.2.3.4:443?sni=example.com"},
		{"version-2", "nakis://" + linkUUID + "@1.2.3.4:443?v=2&sni=example.com"},
		{"bad-sni", "nakis://" + linkUUID + "@1.2.3.4:443?v=3&sni=bad%20host"},
		{"bad-pin", base + "&pin=zz"},
		{"bad-ech-b64", base + "&ech=!!"},
		{"short-ech", base + "&ech=AQ"},
		{"empty-alt-item", base + "&alt=1.2.3.4:443,,5.6.7.8:443"},
		{"bad-alt", base + "&alt=bad"},
		{"no-sni-or-pin", "nakis://" + linkUUID + "@1.2.3.4:443?v=3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseLink(tc.link); err == nil {
				t.Fatalf("ParseLink accepted %q", tc.link)
			}
		})
	}
}

func TestParseSubscription(t *testing.T) {
	good1 := "nakis://" + linkUUID + "@1.2.3.4:443?v=3&sni=example.com#one"
	good2 := "nakis://" + linkUUID + "@5.6.7.8:443?v=3&sni=example.org&pin=" + strings.Repeat("cd", 32) + "#two"
	bad := "nakis://bad"
	body := "\xef\xbb\xbf# comment\n" + good1 + "\n\nnot-a-link\n" + bad + "\n" + good2 + "\n"
	nodes, errs := ParseSubscription([]byte(body))
	if len(nodes) != 2 {
		t.Fatalf("nodes = %d, want 2 (errs=%v)", len(nodes), errs)
	}
	if len(errs) != 1 {
		t.Fatalf("errs = %d, want 1: %v", len(errs), errs)
	}
	if nodes[0].Name != "one" || nodes[1].Name != "two" {
		t.Fatalf("names = %q, %q", nodes[0].Name, nodes[1].Name)
	}

	encoded := EncodeSubscription([]string{good1, bad, good2})
	nodes, errs = ParseSubscription([]byte(encoded))
	if len(nodes) != 2 || len(errs) != 1 {
		t.Fatalf("base64 subscription: nodes=%d errs=%d", len(nodes), len(errs))
	}
}

func TestLinkFromServer(t *testing.T) {
	certPEM, _, _, err := secure.NewCert("vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeLinkFile(t, "cert.pem", certPEM)
	s := config.DefaultServer()
	s.UUID = linkUUID
	s.Listen = "0.0.0.0:9443"
	s.TLSCert = certPath
	rawECH := []byte{5, 6, 7, 8}
	s.ECHKeys = []config.ECHKey{{Config: base64.StdEncoding.EncodeToString(rawECH), Key: "BAU="}}

	c, err := LinkFromServer(s, "vpn.example.com", "vpn.example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "vpn.example.com:9443" || c.SNI != "vpn.example.com" || len(c.TLSPins) != 1 {
		t.Fatalf("client config = %+v", c)
	}
	list, err := base64.StdEncoding.DecodeString(c.ECHConfig)
	if err != nil || len(list) != 2+len(rawECH) {
		t.Fatalf("ech list = %x err=%v", list, err)
	}

	// Empty ECH config must not silently turn into an empty ECHConfigList.
	s.ECHKeys = []config.ECHKey{{Config: base64.StdEncoding.EncodeToString(nil), Key: "BAU="}}
	if _, err := LinkFromServer(s, "vpn.example.com", "vpn.example.com", 443); err == nil {
		t.Fatal("empty ECH config accepted")
	}
}

func TestLinkFromServerRejectsBadCert(t *testing.T) {
	p := writeLinkFile(t, "bad.pem", []byte("not a pem"))
	s := config.DefaultServer()
	s.UUID = linkUUID
	s.TLSCert = p
	if _, err := LinkFromServer(s, "vpn.example.com", "vpn.example.com", 443); err == nil {
		t.Fatal("bad PEM accepted")
	}
}

func linkNudpKey() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestFormatParseNudpRoundtrip(t *testing.T) {
	c := config.DefaultClient()
	c.UUID = linkUUID
	c.Server = "1.2.3.4:443,5.6.7.8:8443"
	c.Transport = "nudp"
	c.NUDPKey = linkNudpKey()
	c.NUDPSplit = true

	s, err := FormatLink(c, "nudp node")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "sni=") || strings.Contains(s, "pin=") || strings.Contains(s, "ech=") {
		t.Fatalf("NUDP link leaked TLS fields: %q", s)
	}
	if !strings.Contains(s, "transport=nudp") || !strings.Contains(s, "nudp_split=1") {
		t.Fatalf("NUDP link missing parameters: %q", s)
	}
	n, err := ParseLink(s)
	if err != nil {
		t.Fatalf("ParseLink(%q): %v", s, err)
	}
	got := n.Config
	if n.Name != "nudp node" || got.Transport != "nudp" || !got.NUDPSplit || got.NUDPKey != c.NUDPKey {
		t.Fatalf("parsed NUDP config = %+v", got)
	}
	if got.Server != c.Server || got.SNI != "" || len(got.TLSPins) != 0 || got.ECHConfig != "" {
		t.Fatalf("NUDP link transport fields = %+v", got)
	}
}

func TestParseNudpValidation(t *testing.T) {
	base := "nakis://" + linkUUID + "@1.2.3.4:443?v=3"
	key := "&nudp_key=" + linkNudpKey()
	cases := []struct {
		name string
		link string
	}{
		{"nudp-without-key", base + "&transport=nudp"},
		{"nudp-empty-key", base + "&transport=nudp&nudp_key="},
		{"nudp-bad-key", base + "&transport=nudp&nudp_key=!!!"},
		{"nudp-bad-split", base + "&transport=nudp" + key + "&nudp_split=maybe"},
		{"nudp-with-sni", base + "&transport=nudp" + key + "&sni=example.com"},
		{"nudp-with-pin", base + "&transport=nudp" + key + "&pin=" + strings.Repeat("ab", 32)},
		{"nudp-with-ech", base + "&transport=nudp" + key + "&ech=AQIDBA"},
		{"tcp-with-nudp-key", base + "&sni=example.com" + key},
		{"tcp-with-nudp-split", base + "&sni=example.com&nudp_split=1"},
		{"bad-transport", base + "&sni=example.com&transport=quic"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseLink(tc.link); err == nil {
				t.Fatalf("ParseLink accepted %q", tc.link)
			}
		})
	}
}

func TestLinkFromServerNudp(t *testing.T) {
	s := config.DefaultServer()
	s.UUID = linkUUID
	s.Listen = "0.0.0.0:9443"
	s.Transport = "nudp"
	s.NUDPKey = linkNudpKey()
	c, err := LinkFromServer(s, "vpn.example.com", "ignored.example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "vpn.example.com:9443" || c.Transport != "nudp" || c.NUDPKey != s.NUDPKey {
		t.Fatalf("client config = %+v", c)
	}
	if c.SNI != "" || len(c.TLSPins) != 0 || c.ECHConfig != "" {
		t.Fatalf("NUDP LinkFromServer kept TLS fields: %+v", c)
	}
}
