package secure

import (
	"crypto/tls"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
)

func writeCertFiles(t *testing.T) (certFile, keyFile, pin string) {
	t.Helper()
	certPEM, keyPEM, pin, err := NewCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, pin
}

func TestNormalizePin(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	colon := strings.Builder{}
	for i := 0; i < len(pin); i += 2 {
		if i > 0 {
			colon.WriteByte(':')
		}
		colon.WriteString(strings.ToUpper(pin[i : i+2]))
	}
	got, err := NormalizePin(colon.String())
	if err != nil || got != pin {
		t.Fatalf("NormalizePin = %q, %v", got, err)
	}
	for _, bad := range []string{"", "zz", strings.Repeat("ab", 31), strings.Repeat("ab", 33)} {
		if _, err := NormalizePin(bad); err == nil {
			t.Fatalf("NormalizePin(%q) accepted", bad)
		}
	}
}

func TestTLSClientConfigValidation(t *testing.T) {
	if _, err := TLSClientConfig(ClientOptions{}); err == nil {
		t.Fatal("empty client options accepted")
	}
	if _, err := TLSClientConfig(ClientOptions{ECHConfig: base64.StdEncoding.EncodeToString([]byte{1, 2, 3})}); err == nil {
		t.Fatal("ECH without SNI accepted")
	}
	if _, err := TLSClientConfig(ClientOptions{ServerName: "example.com", ECHConfig: "!!!"}); err == nil {
		t.Fatal("invalid ECH base64 accepted")
	}
	cfg, err := TLSClientConfig(ClientOptions{ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.ServerName != "example.com" {
		t.Fatalf("client cfg = %+v", cfg)
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("NextProtos = %v", cfg.NextProtos)
	}
	kit, err := NewECH("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = TLSClientConfig(ClientOptions{ServerName: "example.com", ECHConfig: kit.ConfigList})
	if err != nil || len(cfg.EncryptedClientHelloConfigList) == 0 {
		t.Fatalf("ECH client cfg err=%v list=%d", err, len(cfg.EncryptedClientHelloConfigList))
	}
}

func TestPinHandshake(t *testing.T) {
	certFile, keyFile, pin := writeCertFiles(t)
	srvCfg, err := TLSServerConfig(ServerOptions{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	okCfg, err := TLSClientConfig(ClientOptions{ServerName: "example.com", Pins: []string{pin}})
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []*tls.Config{okCfg} {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), cfg)
		if err != nil {
			t.Fatalf("pinned handshake failed: %v", err)
		}
		if conn.ConnectionState().Version != tls.VersionTLS13 {
			t.Fatalf("negotiated TLS version = %x", conn.ConnectionState().Version)
		}
		_ = conn.Close()
	}

	badCfg, err := TLSClientConfig(ClientOptions{ServerName: "example.com", Pins: []string{strings.Repeat("00", 32)}})
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), badCfg); err == nil {
		_ = conn.Close()
		t.Fatal("wrong pin accepted")
	}
}

func TestTLSServerConfigWithECHKey(t *testing.T) {
	certFile, keyFile, _ := writeCertFiles(t)
	kit, err := NewECH("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := TLSServerConfig(ServerOptions{
		CertFile: certFile, KeyFile: keyFile,
		ECHKeys: []config.ECHKey{{Config: kit.Config, Key: kit.PrivateKey, Retry: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.EncryptedClientHelloKeys) != 1 {
		t.Fatalf("ECH keys = %d", len(cfg.EncryptedClientHelloKeys))
	}
	key := cfg.EncryptedClientHelloKeys[0]
	if len(key.Config) == 0 || len(key.PrivateKey) == 0 || !key.SendAsRetry {
		t.Fatalf("ECH key = %+v", key)
	}
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("server cfg = %+v", cfg)
	}

	if _, err := TLSServerConfig(ServerOptions{CertFile: certFile, KeyFile: keyFile, ECHKeys: []config.ECHKey{{Config: "!!!", Key: kit.PrivateKey}}}); err == nil {
		t.Fatal("invalid ECH config accepted")
	}
	if _, err := TLSServerConfig(ServerOptions{CertFile: certFile, KeyFile: keyFile, ECHKeys: []config.ECHKey{{Config: kit.Config, Key: "!!!"}}}); err == nil {
		t.Fatal("invalid ECH key accepted")
	}
}

func TestNewCertAndNewECH(t *testing.T) {
	if _, _, _, err := NewCert(); err == nil {
		t.Fatal("NewCert with no names accepted")
	}
	_, _, pin, err := NewCert("example.com", "127.0.0.1")
	if err != nil || len(pin) != 64 {
		t.Fatalf("NewCert pin=%q err=%v", pin, err)
	}
	if _, err := NewECH("", 1); err == nil {
		t.Fatal("NewECH empty public name accepted")
	}
	kit, err := NewECH("example.com", 2)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"config_list": kit.ConfigList, "config": kit.Config, "private_key": kit.PrivateKey} {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(raw) == 0 {
			t.Fatalf("%s invalid: %q %v", name, v, err)
		}
	}
}

func TestECHAccepted(t *testing.T) {
	certFile, keyFile, pin := writeCertFiles(t)
	kit, err := NewECH("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, err := TLSServerConfig(ServerOptions{
		CertFile: certFile, KeyFile: keyFile,
		ECHKeys: []config.ECHKey{{Config: kit.Config, Key: kit.PrivateKey, Retry: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	cfg, err := TLSClientConfig(ClientOptions{ServerName: "example.com", Pins: []string{pin}, ECHConfig: kit.ConfigList})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("ECH handshake failed: %v", err)
	}
	defer conn.Close()
	if !conn.ConnectionState().ECHAccepted {
		t.Fatal("server did not accept ECH")
	}
}
