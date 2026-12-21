package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/n-yarvex/nakis/internal/nudp"
	"github.com/n-yarvex/nakis/internal/protocol"
)

type ECHKey struct {
	Config string `json:"config"`
	Key    string `json:"key"`
	Retry  bool   `json:"retry"`
}

type ClientConfig struct {
	Listen      string   `json:"listen"`
	Server      string   `json:"server"`
	UUID        string   `json:"uuid"`
	Transport   string   `json:"transport"`
	NUDPKey     string   `json:"nudp_key"`
	NUDPSplit   bool     `json:"nudp_split"`
	LogLevel    string   `json:"log_level"`
	SNI         string   `json:"sni"`
	TLSPins     []string `json:"tls_pins"`
	ECHConfig   string   `json:"ech_config"`
	DoH         []string `json:"doh"`
	MaxCarriers int      `json:"max_carriers"`
	MaxStreams  int      `json:"max_streams"`
	Window      int      `json:"window"`
	MaxWindow   int      `json:"max_window"`
	SendPack    int      `json:"send_pack"`
	SendTail    int      `json:"send_tail"`
	ShapeUp     [][2]int `json:"shape_up"`
}

type ServerConfig struct {
	Listen     string   `json:"listen"`
	UUID       string   `json:"uuid"`
	Transport  string   `json:"transport"`
	NUDPKey    string   `json:"nudp_key"`
	DoH        []string `json:"doh"`
	LogLevel   string   `json:"log_level"`
	TLSCert    string   `json:"tls_cert"`
	TLSKey     string   `json:"tls_key"`
	ECHKeys    []ECHKey `json:"ech_keys"`
	MaxStreams int      `json:"max_streams"`
	Window     int      `json:"window"`
	MaxWindow  int      `json:"max_window"`
	SendPack   int      `json:"send_pack"`
	SendTail   int      `json:"send_tail"`
	ShapeUp    [][2]int `json:"shape_up"`
}

func DefaultClient() ClientConfig {
	return ClientConfig{
		Transport:   "tcp",
		MaxCarriers: 32,
		MaxStreams:  128,
		Window:      256 << 10,
		MaxWindow:   8 << 20,
		SendPack:    20 << 10,
		SendTail:    512,
		Listen:      "127.0.0.1:1080",
		LogLevel:    "info",
	}
}

func DefaultServer() ServerConfig {
	return ServerConfig{
		Transport:  "tcp",
		MaxStreams: 1024,
		Window:     256 << 10,
		MaxWindow:  8 << 20,
		SendPack:   32 << 10,
		SendTail:   512,
		Listen:     "0.0.0.0:8443",
		LogLevel:   "info",
	}
}

func decode(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("parse json: %w", err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing data after json")
	}
	return nil
}

func LoadClient(path string) (ClientConfig, error) {
	cfg := DefaultClient()
	if err := decode(path, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Tidy()
}

func LoadServer(path string) (ServerConfig, error) {
	cfg := DefaultServer()
	if err := decode(path, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Tidy()
}

func FixListen(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	i := strings.LastIndex(addr, ":")
	if i <= 0 {
		return addr
	}
	host, port := addr[:i], addr[i+1:]
	if port == "" || net.ParseIP(host) == nil {
		return addr
	}
	return net.JoinHostPort(host, port)
}

func normHost(h string) (string, error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", errors.New("host is empty")
	}
	if strings.ContainsRune(h, '%') {
		return "", fmt.Errorf("host %q must not carry a zone", h)
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.String(), nil
	}
	h = strings.TrimSuffix(h, ".")
	if !protocol.ValidHostname(h) {
		return "", fmt.Errorf("host %q is not a valid name", h)
	}
	return strings.ToLower(h), nil
}

func normListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("listen port %q must be 0-65535", port)
	}
	if host != "" {
		if _, err := normHost(host); err != nil {
			return err
		}
	}
	return nil
}

func normServer(s string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("server %q: %w", s, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n < 1 {
		return "", fmt.Errorf("server %q: port must be 1-65535", s)
	}
	if host, err = normHost(host); err != nil {
		return "", fmt.Errorf("server %q: %w", s, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(n))), nil
}

func normServers(list string) (string, error) {
	if strings.TrimSpace(list) == "" {
		return "", errors.New("server is required")
	}
	var out []string
	seen := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		if strings.TrimSpace(item) == "" {
			return "", errors.New("server: empty entry")
		}
		s, err := normServer(item)
		if err != nil {
			return "", err
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, ","), nil
}

func (c *ClientConfig) Tidy() error {
	if c.Server == "" {
		return errors.New("server is required")
	}
	if _, err := protocol.ParseUUID(c.UUID); err != nil {
		return fmt.Errorf("uuid: %w", err)
	}
	servers, err := normServers(c.Server)
	if err != nil {
		return err
	}
	c.Server = servers
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport == "" {
		c.Transport = "tcp"
	}
	if c.Transport != "tcp" && c.Transport != "nudp" {
		return fmt.Errorf("transport must be \"tcp\" or \"nudp\", got %q", c.Transport)
	}
	c.Listen = FixListen(c.Listen)
	if err := normListen(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if err := checkRange("max_carriers", c.MaxCarriers, 1, 256); err != nil {
		return err
	}
	if err := checkRange("max_streams", c.MaxStreams, 1, 8192); err != nil {
		return err
	}
	if err := checkRange("window", c.Window, 16<<10, 256<<20); err != nil {
		return err
	}
	if err := checkRange("max_window", c.MaxWindow, c.Window, 256<<20); err != nil {
		return err
	}
	switch c.Transport {
	case "tcp":
		if c.NUDPKey != "" || c.NUDPSplit {
			return errors.New("nudp fields need transport \"nudp\"")
		}
		if c.SNI != "" {
			if c.SNI, err = normHost(c.SNI); err != nil {
				return fmt.Errorf("sni: %w", err)
			}
		}
		if c.SNI == "" && len(c.TLSPins) == 0 {
			return errors.New("tls needs \"sni\" or \"tls_pins\"")
		}
		for i, p := range c.TLSPins {
			n, err := normalizePin(p)
			if err != nil {
				return fmt.Errorf("tls_pins[%d]: %w", i, err)
			}
			c.TLSPins[i] = n
		}
		if c.ECHConfig != "" {
			raw, err := base64.StdEncoding.DecodeString(c.ECHConfig)
			if err != nil || len(raw) == 0 {
				return fmt.Errorf("ech_config: invalid base64 ECHConfigList")
			}
		}
		if c.ECHConfig != "" && c.SNI == "" {
			return errors.New("ech needs \"sni\"")
		}
		if err := checkRange("send_pack", c.SendPack, 1024, 65535); err != nil {
			return err
		}
		if err := checkRange("send_tail", c.SendTail, 0, c.SendPack-1); err != nil {
			return err
		}
		if err := checkShape(c.ShapeUp); err != nil {
			return err
		}
	case "nudp":
		if c.SNI != "" || len(c.TLSPins) != 0 || c.ECHConfig != "" {
			return errors.New("tls fields are not supported with transport \"nudp\"")
		}
		if c.SendPack != 20<<10 || c.SendTail != 512 || len(c.ShapeUp) != 0 {
			return errors.New("send_pack, send_tail and shape_up are not supported with transport \"nudp\"")
		}
		if _, err := nudp.ParseKey(c.NUDPKey); err != nil {
			return err
		}
		// NUDP already provides ordering on its own framing; split mode is a
		// pair of connections for one logical carrier, not multiple carriers.
		c.MaxCarriers = 1
	}
	if err := checkDoH(c.DoH); err != nil {
		return err
	}
	_, err = ParseLevel(c.LogLevel)
	return err
}

func (s *ServerConfig) Tidy() error {
	if _, err := protocol.ParseUUID(s.UUID); err != nil {
		return fmt.Errorf("uuid: %w", err)
	}
	s.Transport = strings.ToLower(strings.TrimSpace(s.Transport))
	if s.Transport == "" {
		s.Transport = "tcp"
	}
	if s.Transport != "tcp" && s.Transport != "nudp" {
		return fmt.Errorf("transport must be \"tcp\" or \"nudp\", got %q", s.Transport)
	}
	s.Listen = FixListen(s.Listen)
	if err := normListen(s.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, port, err := net.SplitHostPort(s.Listen); err == nil {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("listen: port must be 1-65535")
		}
	}
	if _, err := ParseLevel(s.LogLevel); err != nil {
		return err
	}
	if err := checkRange("max_streams", s.MaxStreams, 1, 8192); err != nil {
		return err
	}
	if err := checkRange("window", s.Window, 16<<10, 256<<20); err != nil {
		return err
	}
	if err := checkRange("max_window", s.MaxWindow, s.Window, 256<<20); err != nil {
		return err
	}
	switch s.Transport {
	case "tcp":
		if s.NUDPKey != "" {
			return errors.New("nudp_key needs transport \"nudp\"")
		}
		if err := checkRange("send_pack", s.SendPack, 1024, 65535); err != nil {
			return err
		}
		if err := checkRange("send_tail", s.SendTail, 0, s.SendPack-1); err != nil {
			return err
		}
		if err := checkShape(s.ShapeUp); err != nil {
			return err
		}
		for i, k := range s.ECHKeys {
			conf, err := base64.StdEncoding.DecodeString(k.Config)
			if err != nil || len(conf) == 0 {
				return fmt.Errorf("ech_keys[%d].config: invalid base64", i)
			}
			key, err := base64.StdEncoding.DecodeString(k.Key)
			if err != nil || len(key) == 0 {
				return fmt.Errorf("ech_keys[%d].key: invalid base64", i)
			}
		}
		if s.TLSCert == "" || s.TLSKey == "" {
			return errors.New("tls needs tls_cert and tls_key (make them with: nakis cert)")
		}
	case "nudp":
		if s.TLSCert != "" || s.TLSKey != "" || len(s.ECHKeys) != 0 {
			return errors.New("tls fields are not supported with transport \"nudp\"")
		}
		if s.SendPack != 32<<10 || s.SendTail != 512 || len(s.ShapeUp) != 0 {
			return errors.New("send_pack, send_tail and shape_up are not supported with transport \"nudp\"")
		}
		if _, err := nudp.ParseKey(s.NUDPKey); err != nil {
			return err
		}
	}
	if err := checkDoH(s.DoH); err != nil {
		return err
	}
	return nil
}

func ParseLevel(name string) (slog.Level, error) {
	var l slog.Level
	if name == "" {
		return slog.LevelInfo, nil
	}
	if err := l.UnmarshalText([]byte(name)); err != nil {
		return l, fmt.Errorf("log_level %q: want debug, info, warn or error", name)
	}
	return l, nil
}

func NormServers(list string) (string, error) { return normServers(list) }
func NormHost(h string) (string, error)       { return normHost(h) }
func NormServer(s string) (string, error)     { return normServer(s) }

func normalizePin(p string) (string, error) {
	p = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), ":", ""))
	raw, err := hex.DecodeString(p)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("pin %q is not a sha256 hex digest", p)
	}
	return p, nil
}

func checkRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be %d..%d, got %d", name, lo, hi, v)
	}
	return nil
}

func checkShape(plan [][2]int) error {
	if len(plan) > 8 {
		return errors.New("shape_up supports at most 8 ranges")
	}
	for _, r := range plan {
		if r[0] < 1 || r[1] < r[0] || r[1] > 16382 {
			return errors.New("shape_up range invalid")
		}
	}
	return nil
}

func checkDoH(list []string) error {
	for _, s := range list {
		u, err := url.Parse(s)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.TrimSpace(s) != s {
			return fmt.Errorf("doh %q: must be an https:// URL", s)
		}
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			return fmt.Errorf("doh %q: invalid query: %w", s, err)
		}
		if _, err := normHost(u.Hostname()); err != nil {
			return fmt.Errorf("doh %q: %w", s, err)
		}
		if port := u.Port(); port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("doh %q: port must be 1-65535", s)
			}
		}
	}
	return nil
}
