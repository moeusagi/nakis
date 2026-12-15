package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/n-yarvex/nakis/internal/protocol"
)

type ECHKey struct {
	Config string `json:"config"`
	Key    string `json:"key"`
	Retry  bool   `json:"retry"`
}

type ClientConfig struct {
	Listen    string   `json:"listen"`
	Server    string   `json:"server"`
	UUID      string   `json:"uuid"`
	LogLevel  string   `json:"log_level"`
	SNI       string   `json:"sni"`
	TLSPins   []string `json:"tls_pins"`
	ECHConfig string   `json:"ech_config"`
}

type ServerConfig struct {
	Listen       string   `json:"listen"`
	UUID         string   `json:"uuid"`
	DNS          []string `json:"dns"`
	UDP          bool     `json:"udp"`
	AllowPrivate bool     `json:"allow_private"`
	LogLevel     string   `json:"log_level"`
	TLSCert      string   `json:"tls_cert"`
	TLSKey       string   `json:"tls_key"`
	ECHKeys      []ECHKey `json:"ech_keys"`
}

func DefaultClient() ClientConfig {
	return ClientConfig{
		Listen:   "127.0.0.1:1080",
		LogLevel: "info",
	}
}

func DefaultServer() ServerConfig {
	return ServerConfig{
		Listen:   "0.0.0.0:8443",
		UDP:      true,
		LogLevel: "info",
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
	if h == "" || len(h) > 253 || h[0] == '.' || strings.Contains(h, "..") {
		return "", fmt.Errorf("host %q is not a valid name", h)
	}
	for _, r := range h {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune(`/\?#@,[]:"'<>`, r) {
			return "", fmt.Errorf("host %q is not a valid name", h)
		}
	}
	return strings.ToLower(h), nil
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
	var out []string
	seen := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		if strings.TrimSpace(item) == "" {
			continue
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
	if len(out) == 0 {
		return "", errors.New("server is required")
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
	if c.SNI != "" {
		if c.SNI, err = normHost(c.SNI); err != nil {
			return fmt.Errorf("sni: %w", err)
		}
	}
	c.Listen = FixListen(c.Listen)
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.SNI == "" && len(c.TLSPins) == 0 {
		return errors.New("tls needs \"sni\" or \"tls_pins\"")
	}
	if c.ECHConfig != "" && c.SNI == "" {
		return errors.New("ech needs \"sni\"")
	}
	_, err = ParseLevel(c.LogLevel)
	return err
}

func (s *ServerConfig) Tidy() error {
	if _, err := protocol.ParseUUID(s.UUID); err != nil {
		return fmt.Errorf("uuid: %w", err)
	}
	s.Listen = FixListen(s.Listen)
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, err := ParseLevel(s.LogLevel); err != nil {
		return err
	}
	if s.TLSCert == "" || s.TLSKey == "" {
		return errors.New("tls needs tls_cert and tls_key (make them with: nakis cert)")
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
