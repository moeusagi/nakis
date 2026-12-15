package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/n-yarvex/nakis/internal/protocol"
)

type ECHKey struct {
	Config string `json:"config"`
	Key    string `json:"key"`
	Retry  bool   `json:"retry"`
}

type Span time.Duration

func (s Span) D() time.Duration { return time.Duration(s) }

func (s *Span) UnmarshalJSON(b []byte) error {
	var raw string
	if err := json.Unmarshal(b, &raw); err != nil {
		return errors.New("duration must be a string such as \"5s\"")
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return err
	}
	*s = Span(v)
	return nil
}

func (s Span) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(s).String())
}

type ClientConfig struct {
	Listen           string   `json:"listen"`
	Server           string   `json:"server"`
	UUID             string   `json:"uuid"`
	RaceCount        int      `json:"race_count"`
	DialTimeout      Span     `json:"dial_timeout"`
	HandshakeTimeout Span     `json:"handshake_timeout"`
	PoolLo           int      `json:"pool_lo"`
	PoolHi           int      `json:"pool_hi"`
	PoolMaxAge       Span     `json:"pool_max_age"`
	MaxStreams       int      `json:"max_streams"`
	Keepalive        Span     `json:"keepalive"`
	LogLevel         string   `json:"log_level"`
	Congestion       string   `json:"congestion"`
	SendPack         int      `json:"send_pack"`
	SendTail         int      `json:"send_tail"`
	SendQuiet        int      `json:"send_quiet"`
	MergePack        int      `json:"merge_pack"`
	MaxQueue         int      `json:"max_queue"`
	ShapeUp          [][2]int `json:"shape_up"`
	ShapeWait        Span     `json:"shape_wait"`
	HalfCloseTimeout Span     `json:"half_close_timeout"`
	TLS              bool     `json:"tls"`
	AllowInsecure    bool     `json:"allow_insecure"`
	SNI              string   `json:"sni"`
	TLSPins          []string `json:"tls_pins"`
	ECHConfig        string   `json:"ech_config"`

	NoWarm bool `json:"-"`
}

type ServerConfig struct {
	Listen           string   `json:"listen"`
	UUID             string   `json:"uuid"`
	DNS              []string `json:"dns"`
	DialTimeout      Span     `json:"dial_timeout"`
	HandshakeTimeout Span     `json:"handshake_timeout"`
	IdleTimeout      Span     `json:"idle_timeout"`
	ShutdownTimeout  Span     `json:"shutdown_timeout"`
	HalfCloseTimeout Span     `json:"half_close_timeout"`
	UDP              bool     `json:"udp"`
	UDPIdleTimeout   Span     `json:"udp_idle_timeout"`
	Congestion       string   `json:"congestion"`
	SendPack         int      `json:"send_pack"`
	SendTail         int      `json:"send_tail"`
	SendQuiet        int      `json:"send_quiet"`
	MergePack        int      `json:"merge_pack"`
	MaxQueue         int      `json:"max_queue"`
	ShapeUp          [][2]int `json:"shape_up"`
	ShapeWait        Span     `json:"shape_wait"`
	MaxConns         int      `json:"max_conns"`
	MaxStreams       int      `json:"max_streams"`
	AllowPrivate     bool     `json:"allow_private"`
	Fallback         string   `json:"fallback"`
	Keepalive        Span     `json:"keepalive"`
	LogLevel         string   `json:"log_level"`
	TLS              bool     `json:"tls"`
	TLSCert          string   `json:"tls_cert"`
	TLSKey           string   `json:"tls_key"`
	ECHKeys          []ECHKey `json:"ech_keys"`
}

func DefaultClient() ClientConfig {
	return ClientConfig{
		Listen:           "127.0.0.1:1080",
		RaceCount:        3,
		DialTimeout:      Span(8 * time.Second),
		HandshakeTimeout: Span(10 * time.Second),
		PoolLo:           2,
		PoolHi:           32,
		PoolMaxAge:       Span(45 * time.Second),
		MaxStreams:       128,
		Keepalive:        Span(15 * time.Second),
		SendPack:         20 << 10,
		SendTail:         512,
		SendQuiet:        4,
		MergePack:        20 << 10,
		MaxQueue:         4 << 20,
		ShapeWait:        Span(20 * time.Millisecond),
		LogLevel:         "info",
		HalfCloseTimeout: Span(120 * time.Second),
		TLS:              true,
	}
}

func DefaultServer() ServerConfig {
	return ServerConfig{
		Listen:           "0.0.0.0:8443",
		DialTimeout:      Span(5 * time.Second),
		HandshakeTimeout: Span(10 * time.Second),
		IdleTimeout:      Span(120 * time.Second),
		ShutdownTimeout:  Span(20 * time.Second),
		HalfCloseTimeout: Span(120 * time.Second),
		UDP:              true,
		UDPIdleTimeout:   Span(300 * time.Second),
		Keepalive:        Span(15 * time.Second),
		SendPack:         32 << 10,
		SendTail:         512,
		SendQuiet:        4,
		MergePack:        20 << 10,
		MaxQueue:         4 << 20,
		ShapeWait:        Span(20 * time.Millisecond),
		LogLevel:         "info",
		MaxConns:         4096,
		MaxStreams:       1024,
		TLS:              true,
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

func clamp(v, lo, hi int) int { return min(max(v, lo), hi) }

func positive(v *Span, fallback time.Duration) {
	if *v <= 0 {
		*v = Span(fallback)
	}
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
	if strings.ContainsRune(host, '%') {
		a, perr := netip.ParseAddr(host)
		if perr != nil || a.Zone() == "" {
			return "", fmt.Errorf("server %q: bad address", s)
		}
		host = a.String()
	} else if host, err = normHost(host); err != nil {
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
	if !c.TLS {
		return errors.New("plaintext mode is gone; tls must stay enabled")
	}
	if c.SNI == "" && len(c.TLSPins) == 0 && !c.AllowInsecure {
		return errors.New("tls needs \"sni\", \"tls_pins\" or allow_insecure")
	}
	if c.ECHConfig != "" && c.SNI == "" {
		return errors.New("ech needs \"sni\", the real server name hidden inside the encrypted hello")
	}
	if _, err := ParseLevel(c.LogLevel); err != nil {
		return err
	}
	if err := checkShape(c.ShapeUp); err != nil {
		return err
	}
	c.RaceCount = clamp(c.RaceCount, 2, 12)
	c.PoolLo = clamp(c.PoolLo, 1, 1024)
	c.PoolHi = clamp(c.PoolHi, c.PoolLo+1, 4096)
	c.MaxStreams = clamp(c.MaxStreams, 1, 4096)
	c.SendPack = clamp(c.SendPack, 1024, 65535)
	c.SendTail = clamp(c.SendTail, 0, c.SendPack-1)
	c.SendQuiet = clamp(c.SendQuiet, 0, 64)
	c.MergePack = clamp(c.MergePack, 1024, 65535)
	c.MaxQueue = clamp(c.MaxQueue, 64<<10, 256<<20)
	positive(&c.ShapeWait, 20*time.Millisecond)
	positive(&c.DialTimeout, 8*time.Second)
	positive(&c.HandshakeTimeout, 10*time.Second)
	positive(&c.PoolMaxAge, 15*time.Second)
	positive(&c.Keepalive, 15*time.Second)
	positive(&c.HalfCloseTimeout, 120*time.Second)
	return nil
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
	if err := checkShape(s.ShapeUp); err != nil {
		return err
	}
	if s.TLS && (s.TLSCert == "" || s.TLSKey == "") {
		return errors.New("tls needs tls_cert and tls_key (make them with: nakis cert)")
	}
	if !s.TLS {
		return errors.New("plaintext mode is gone; tls must stay enabled")
	}
	s.MaxStreams = clamp(s.MaxStreams, 1, 8192)
	s.SendPack = clamp(s.SendPack, 1024, 65535)
	s.SendTail = clamp(s.SendTail, 0, s.SendPack-1)
	s.SendQuiet = clamp(s.SendQuiet, 0, 64)
	s.MergePack = clamp(s.MergePack, 1024, 65535)
	s.MaxQueue = clamp(s.MaxQueue, 64<<10, 256<<20)
	positive(&s.ShapeWait, 20*time.Millisecond)
	s.MaxConns = clamp(s.MaxConns, 1, 1<<20)
	positive(&s.DialTimeout, 5*time.Second)
	positive(&s.HandshakeTimeout, 10*time.Second)
	positive(&s.IdleTimeout, 120*time.Second)
	positive(&s.ShutdownTimeout, 20*time.Second)
	positive(&s.HalfCloseTimeout, 120*time.Second)
	positive(&s.UDPIdleTimeout, 300*time.Second)
	positive(&s.Keepalive, 15*time.Second)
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

func checkShape(plan [][2]int) error {
	if len(plan) > 8 {
		return errors.New("shape_up has too many ranges")
	}
	for i, r := range plan {
		if r[0] < 1 || r[1] < r[0] || r[1] > 16382 {
			return fmt.Errorf("shape_up[%d]: bad range", i)
		}
	}
	return nil
}
