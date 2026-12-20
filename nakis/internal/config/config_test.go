package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cfgUUID = "00000000-0000-0000-0000-000000000001"

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func validClient() ClientConfig {
	c := DefaultClient()
	c.Server = "1.2.3.4:443"
	c.UUID = cfgUUID
	c.SNI = "example.com"
	return c
}

func TestLoadClientStrictJSON(t *testing.T) {
	valid := `{"server":"1.2.3.4:443","uuid":"` + cfgUUID + `","sni":"example.com"}`
	p := writeTemp(t, "client.json", valid)
	c, err := LoadClient(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "1.2.3.4:443" || c.SNI != "example.com" || c.MaxCarriers != 32 {
		t.Fatalf("loaded config = %+v", c)
	}
	if p2 := writeTemp(t, "unknown.json", `{"server":"1.2.3.4:443","uuid":"`+cfgUUID+`","sni":"example.com","unknown_field":1}`); func() bool {
		_, err := LoadClient(p2)
		return err == nil
	}() {
		t.Fatal("unknown JSON field accepted")
	}
	if p3 := writeTemp(t, "trailing.json", valid+` {}`); func() bool {
		_, err := LoadClient(p3)
		return err == nil
	}() {
		t.Fatal("trailing JSON data accepted")
	}
}

func TestClientTidyValidation(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*ClientConfig)
	}{
		{"missing-server", func(c *ClientConfig) { c.Server = "" }},
		{"bad-uuid", func(c *ClientConfig) { c.UUID = "bad" }},
		{"zero-uuid", func(c *ClientConfig) { c.UUID = "00000000-0000-0000-0000-000000000000" }},
		{"no-sni-or-pin", func(c *ClientConfig) { c.SNI = "" }},
		{"bad-sni", func(c *ClientConfig) { c.SNI = "bad host" }},
		{"bad-pin", func(c *ClientConfig) { c.TLSPins = []string{"nothex"} }},
		{"short-pin", func(c *ClientConfig) { c.TLSPins = []string{"abcd"} }},
		{"bad-ech-base64", func(c *ClientConfig) { c.ECHConfig = "!!!" }},
		{"ech-without-sni", func(c *ClientConfig) {
			c.SNI = ""
			c.TLSPins = []string{strings.Repeat("ab", 32)}
			c.ECHConfig = base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
		}},
		{"max-carriers-low", func(c *ClientConfig) { c.MaxCarriers = 0 }},
		{"max-carriers-high", func(c *ClientConfig) { c.MaxCarriers = 257 }},
		{"max-streams-low", func(c *ClientConfig) { c.MaxStreams = 0 }},
		{"window-low", func(c *ClientConfig) { c.Window = 1024 }},
		{"max-window-below-window", func(c *ClientConfig) { c.MaxWindow = c.Window - 1 }},
		{"send-pack-low", func(c *ClientConfig) { c.SendPack = 100 }},
		{"send-tail-equal-pack", func(c *ClientConfig) { c.SendTail = c.SendPack }},
		{"shape-zero-start", func(c *ClientConfig) { c.ShapeUp = [][2]int{{0, 10}} }},
		{"shape-end-before-start", func(c *ClientConfig) { c.ShapeUp = [][2]int{{10, 5}} }},
		{"shape-too-large", func(c *ClientConfig) { c.ShapeUp = [][2]int{{1, 16383}} }},
		{"shape-too-many", func(c *ClientConfig) {
			c.ShapeUp = make([][2]int, 9)
			for i := range c.ShapeUp {
				c.ShapeUp[i] = [2]int{1, 2}
			}
		}},
		{"doh-http", func(c *ClientConfig) { c.DoH = []string{"http://example.com/dns-query"} }},
		{"doh-userinfo", func(c *ClientConfig) { c.DoH = []string{"https://user@example.com/dns-query"} }},
		{"doh-fragment", func(c *ClientConfig) { c.DoH = []string{"https://example.com/dns-query#frag"} }},
		{"doh-port-zero", func(c *ClientConfig) { c.DoH = []string{"https://example.com:0/dns-query"} }},
		{"doh-bad-query", func(c *ClientConfig) { c.DoH = []string{"https://example.com/dns-query?x=%zz"} }},
		{"doh-whitespace", func(c *ClientConfig) { c.DoH = []string{" https://example.com/dns-query"} }},
		{"bad-log-level", func(c *ClientConfig) { c.LogLevel = "nope" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validClient()
			tc.mod(&c)
			if err := c.Tidy(); err == nil {
				t.Fatalf("Tidy accepted invalid config: %+v", c)
			}
		})
	}

	c := validClient()
	if err := c.Tidy(); err != nil {
		t.Fatalf("valid client rejected: %v", err)
	}
	c = validClient()
	c.SNI = ""
	c.TLSPins = []string{strings.Repeat("ab", 32)}
	if err := c.Tidy(); err != nil {
		t.Fatalf("pin-only client rejected: %v", err)
	}
	c = validClient()
	c.ECHConfig = base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4})
	if err := c.Tidy(); err != nil {
		t.Fatalf("valid ech rejected: %v", err)
	}
	pin := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	c = validClient()
	var colon strings.Builder
	for i := 0; i < len(pin); i += 2 {
		if i > 0 {
			colon.WriteByte(':')
		}
		colon.WriteString(strings.ToUpper(pin[i : i+2]))
	}
	c.TLSPins = []string{colon.String()}
	if err := c.Tidy(); err != nil {
		t.Fatalf("colon/uppercase pin rejected: %v", err)
	}
	if c.TLSPins[0] != pin {
		t.Fatalf("pin normalized to %q, want %q", c.TLSPins[0], pin)
	}
}

func validServer() ServerConfig {
	s := DefaultServer()
	s.UUID = cfgUUID
	s.Listen = "0.0.0.0:8443"
	s.TLSCert = "cert.pem"
	s.TLSKey = "key.pem"
	return s
}

func TestServerTidyValidation(t *testing.T) {
	base := validServer()
	if err := base.Tidy(); err != nil {
		t.Fatalf("valid server rejected: %v", err)
	}
	cases := []struct {
		name string
		mod  func(*ServerConfig)
	}{
		{"missing-uuid", func(s *ServerConfig) { s.UUID = "" }},
		{"listen-port-zero", func(s *ServerConfig) { s.Listen = "0.0.0.0:0" }},
		{"listen-port-high", func(s *ServerConfig) { s.Listen = "0.0.0.0:70000" }},
		{"missing-cert", func(s *ServerConfig) { s.TLSCert = "" }},
		{"missing-key", func(s *ServerConfig) { s.TLSKey = "" }},
		{"missing-both-tls", func(s *ServerConfig) { s.TLSCert = ""; s.TLSKey = "" }},
		{"doh-http", func(s *ServerConfig) { s.DoH = []string{"http://example.com/dns-query"} }},
		{"ech-config-empty", func(s *ServerConfig) { s.ECHKeys = []ECHKey{{Config: "", Key: "AQID"}} }},
		{"ech-config-bad", func(s *ServerConfig) { s.ECHKeys = []ECHKey{{Config: "!!!", Key: "AQID"}} }},
		{"ech-key-empty", func(s *ServerConfig) { s.ECHKeys = []ECHKey{{Config: "AQID", Key: ""}} }},
		{"ech-key-bad", func(s *ServerConfig) { s.ECHKeys = []ECHKey{{Config: "AQID", Key: "!!!"}} }},
		{"window-too-small", func(s *ServerConfig) { s.Window = 100 }},
		{"max-streams-high", func(s *ServerConfig) { s.MaxStreams = 8193 }},
		{"bad-shape", func(s *ServerConfig) { s.ShapeUp = [][2]int{{5, 4}} }},
		{"bad-level", func(s *ServerConfig) { s.LogLevel = "verbose" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validServer()
			tc.mod(&s)
			if err := s.Tidy(); err == nil {
				t.Fatalf("Tidy accepted invalid server: %+v", s)
			}
		})
	}
	s := validServer()
	s.ECHKeys = []ECHKey{{Config: "AQID", Key: "BAU=", Retry: true}}
	if err := s.Tidy(); err != nil {
		t.Fatalf("valid ECH keys rejected: %v", err)
	}
}

func TestLoadServerStrictJSON(t *testing.T) {
	valid := `{"uuid":"` + cfgUUID + `","listen":"0.0.0.0:8443","tls_cert":"cert.pem","tls_key":"key.pem"}`
	p := writeTemp(t, "server.json", valid)
	s, err := LoadServer(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "0.0.0.0:8443" || s.MaxStreams != 1024 {
		t.Fatalf("loaded server = %+v", s)
	}
	p2 := writeTemp(t, "server-unknown.json", `{"uuid":"`+cfgUUID+`","listen":"0.0.0.0:8443","tls_cert":"cert.pem","tls_key":"key.pem","bogus":true}`)
	if _, err := LoadServer(p2); err == nil {
		t.Fatal("unknown server JSON field accepted")
	}
	p3 := writeTemp(t, "server-port0.json", `{"uuid":"`+cfgUUID+`","listen":"0.0.0.0:0","tls_cert":"cert.pem","tls_key":"key.pem"}`)
	if _, err := LoadServer(p3); err == nil {
		t.Fatal("server listen port 0 accepted")
	}
}
