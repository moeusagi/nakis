package link

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/protocol"
	"github.com/n-yarvex/nakis/internal/secure"
)

const (
	linkScheme  = "nakis://"
	linkVersion = 3
)

type Node struct {
	Name   string
	Config config.ClientConfig
}

var linkKeys = []string{"v", "transport", "nudp_key", "nudp_split", "sni", "pin", "ech", "alt"}

func escapeValue(s string) string {
	s = url.QueryEscape(s)
	for _, p := range [][2]string{{"%2C", ","}, {"%3A", ":"}, {"%5B", "["}, {"%5D", "]"}} {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.ReplaceAll(s, " ", "+")
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	return base64.RawStdEncoding.DecodeString(s)
}

func FormatLink(c config.ClientConfig, name string) (string, error) {
	if err := c.Tidy(); err != nil {
		return "", err
	}
	list, err := config.NormServers(c.Server)
	if err != nil {
		return "", err
	}
	servers := strings.Split(list, ",")
	nudpTransport := c.Transport == "nudp"
	sni := ""
	if !nudpTransport && c.SNI != "" {
		if sni, err = config.NormHost(c.SNI); err != nil {
			return "", fmt.Errorf("sni: %w", err)
		}
	}
	id, err := protocol.ParseUUID(c.UUID)
	if err != nil {
		return "", fmt.Errorf("uuid: %w", err)
	}
	q := map[string]string{}
	if nudpTransport {
		q["transport"] = "nudp"
		q["nudp_key"] = c.NUDPKey
		if c.NUDPSplit {
			q["nudp_split"] = "1"
		}
	}
	if sni != "" {
		q["sni"] = sni
	}
	if !nudpTransport && len(c.TLSPins) > 0 {
		pins := make([]string, len(c.TLSPins))
		for i, p := range c.TLSPins {
			if pins[i], err = secure.NormalizePin(p); err != nil {
				return "", err
			}
		}
		q["pin"] = strings.Join(pins, ",")
	}
	if !nudpTransport && c.ECHConfig != "" {
		raw, err := base64.StdEncoding.DecodeString(c.ECHConfig)
		if err != nil {
			return "", fmt.Errorf("ech_config: %w", err)
		}
		q["ech"] = base64.RawURLEncoding.EncodeToString(raw)
	}
	if len(servers) > 1 {
		q["alt"] = strings.Join(servers[1:], ",")
	}
	var b strings.Builder
	b.WriteString(linkScheme)
	b.WriteString(fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]))
	b.WriteByte('@')
	b.WriteString(servers[0])
	b.WriteString("?v=")
	b.WriteString(strconv.Itoa(linkVersion))
	for _, k := range linkKeys[1:] {
		if v, ok := q[k]; ok {
			b.WriteByte('&')
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(escapeValue(v))
		}
	}
	if name != "" {
		b.WriteByte('#')
		b.WriteString(url.PathEscape(name))
	}
	return b.String(), nil
}

func ParseLink(s string) (Node, error) {
	var n Node
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(strings.ToLower(s), linkScheme) {
		return n, errors.New("not a nakis:// link")
	}
	u, err := url.Parse(s)
	if err != nil {
		return n, fmt.Errorf("bad link: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "nakis") {
		return n, errors.New("not a nakis:// link")
	}
	if u.User == nil || u.User.Username() == "" {
		return n, errors.New("link has no uuid before the @")
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return n, errors.New("link must not carry a path")
	}
	if _, has := u.User.Password(); has {
		return n, errors.New("link must not carry a password")
	}
	if _, err := protocol.ParseUUID(u.User.Username()); err != nil {
		return n, fmt.Errorf("uuid: %w", err)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return n, errors.New("link needs host:port")
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return n, fmt.Errorf("bad port %q", u.Port())
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return n, fmt.Errorf("bad query: %w", err)
	}
	allowed := map[string]bool{"v": true, "transport": true, "nudp_key": true, "nudp_split": true, "sni": true, "pin": true, "ech": true, "alt": true}
	for k, vals := range q {
		if !allowed[k] {
			return n, fmt.Errorf("unknown link parameter %q", k)
		}
		if len(vals) != 1 {
			return n, fmt.Errorf("duplicate link parameter %q", k)
		}
		if vals[0] == "" {
			return n, fmt.Errorf("link parameter %q must not be empty", k)
		}
	}
	vs, ok := q["v"]
	if !ok {
		return n, errors.New("link version is required")
	}
	ver, err := strconv.Atoi(vs[0])
	if err != nil || ver != linkVersion {
		return n, fmt.Errorf("unsupported link version %q", vs[0])
	}
	c := config.DefaultClient()
	c.UUID = u.User.Username()
	c.Server = net.JoinHostPort(u.Hostname(), u.Port())
	if alt, ok := q["alt"]; ok {
		var alts []string
		for _, item := range strings.Split(alt[0], ",") {
			if strings.TrimSpace(item) == "" {
				return n, errors.New("alt contains an empty server")
			}
			srv, err := config.NormServer(item)
			if err != nil {
				return n, fmt.Errorf("alt: %w", err)
			}
			alts = append(alts, srv)
		}
		c.Server += "," + strings.Join(alts, ",")
	}
	if c.Server, err = config.NormServers(c.Server); err != nil {
		return n, err
	}
	if v := q.Get("transport"); v != "" {
		switch v {
		case "tcp":
			c.Transport = "tcp"
		case "nudp":
			c.Transport = "nudp"
		default:
			return n, fmt.Errorf("transport: want tcp or nudp, got %q", v)
		}
	}
	if v := q.Get("nudp_key"); v != "" {
		c.NUDPKey = v
	}
	if v := q.Get("nudp_split"); v != "" {
		switch v {
		case "1", "true":
			c.NUDPSplit = true
		case "0", "false":
			c.NUDPSplit = false
		default:
			return n, errors.New("nudp_split must be 1 or 0")
		}
	}
	if v := q.Get("sni"); v != "" {
		if c.SNI, err = config.NormHost(v); err != nil {
			return n, fmt.Errorf("sni: %w", err)
		}
	}
	if v := q.Get("pin"); v != "" {
		for _, item := range strings.Split(v, ",") {
			norm, err := secure.NormalizePin(item)
			if err != nil {
				return n, err
			}
			c.TLSPins = append(c.TLSPins, norm)
		}
	}
	if v := q.Get("ech"); v != "" {
		raw, err := decodeB64(v)
		if err != nil || len(raw) < 4 {
			return n, errors.New("ech is not valid base64")
		}
		c.ECHConfig = base64.StdEncoding.EncodeToString(raw)
	}
	if err := c.Tidy(); err != nil {
		return n, err
	}
	n.Config = c
	n.Name = u.Fragment
	return n, nil
}

func ParseSubscription(body []byte) ([]Node, []error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\xef\xbb\xbf"))
	if !strings.Contains(strings.ToLower(text), linkScheme) {
		compact := strings.Join(strings.Fields(text), "")
		if raw, err := decodeB64(compact); err == nil {
			text = string(raw)
		}
	}
	var nodes []Node
	var errs []error
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(line), linkScheme) {
			continue
		}
		node, err := ParseLink(line)
		if err != nil {
			errs = append(errs, fmt.Errorf("line %d: %w", i+1, err))
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, errs
}

func EncodeSubscription(links []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n") + "\n"))
}

func LinkFromServer(s config.ServerConfig, host, sni string, port int) (config.ClientConfig, error) {
	c := config.DefaultClient()
	c.UUID = s.UUID
	if port == 0 {
		_, p, err := net.SplitHostPort(s.Listen)
		if err != nil {
			return c, err
		}
		if port, err = strconv.Atoi(p); err != nil {
			return c, err
		}
	}
	c.Server = net.JoinHostPort(host, strconv.Itoa(port))
	if s.Transport == "nudp" {
		c.Transport = "nudp"
		c.NUDPKey = s.NUDPKey
		return c, c.Tidy()
	}
	c.SNI = sni
	if s.TLSCert != "" {
		data, err := os.ReadFile(s.TLSCert)
		if err != nil {
			return c, err
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return c, errors.New("tls_cert has no PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return c, err
		}
		c.TLSPins = []string{secure.PinOf(cert)}
	}
	if len(s.ECHKeys) > 0 {
		conf, err := base64.StdEncoding.DecodeString(s.ECHKeys[0].Config)
		if err != nil {
			return c, fmt.Errorf("ech_keys[0].config: %w", err)
		}
		if len(conf) == 0 || len(conf) > 0xffff {
			return c, errors.New("ech_keys[0].config: empty or too large ECHConfig")
		}
		list := binary.BigEndian.AppendUint16(nil, uint16(len(conf)))
		c.ECHConfig = base64.StdEncoding.EncodeToString(append(list, conf...))
	}
	return c, c.Tidy()
}
