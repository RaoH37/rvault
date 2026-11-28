package config

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:12345": true,
		"127.0.0.2:80":    true,
		"[::1]:8080":      true,
		"localhost:1":     true,
		"0.0.0.0:12345":   false,
		":12345":          false,
		"[::]:12345":      false,
		"192.168.1.2:80":  false,
		"example.com:80":  false,
		"127.0.0.1":       false,
		"127.0.0.1:":      false,
	} {
		if err := CheckLoopback(addr); (err == nil) != ok {
			t.Errorf("CheckLoopback(%q) = %v, want ok=%v", addr, err, ok)
		}
	}
}

func parse(t *testing.T, args ...string) (Config, error) {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	resolve := Flags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return resolve()
}

func TestPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)

	cfg, err := parse(t)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != DefaultAddr || cfg.AdminAddr != DefaultAdminAddr || cfg.TLS != TLSOff ||
		cfg.DB != filepath.Join(dir, "credentials", "credentials.db") {
		t.Fatalf("defaults: %+v", cfg)
	}

	file := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(file, []byte("addr = \"127.0.0.1:2000\"\ndb = \"/tmp/file.db\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = parse(t, "-config", file)
	if err != nil || cfg.Addr != "127.0.0.1:2000" || cfg.DB != "/tmp/file.db" {
		t.Fatalf("file: %v %+v", err, cfg)
	}

	cfg, err = parse(t, "-config", file, "-addr", "127.0.0.1:3000", "-db", "/tmp/flag.db")
	if err != nil || cfg.Addr != "127.0.0.1:3000" || cfg.DB != "/tmp/flag.db" {
		t.Fatalf("flags: %v %+v", err, cfg)
	}

	// An empty -admin-addr disables the admin interface.
	cfg, err = parse(t, "-admin-addr", "")
	if err != nil || cfg.AdminAddr != "" {
		t.Fatalf("-admin-addr \"\": %v %+v", err, cfg)
	}
	// So does an empty admin_addr in the file.
	if err := os.WriteFile(file, []byte("admin_addr = \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = parse(t, "-config", file)
	if err != nil || cfg.AdminAddr != "" {
		t.Fatalf("admin_addr = \"\": %v %+v", err, cfg)
	}
}

func TestValidate(t *testing.T) {
	base := Config{Addr: DefaultAddr, AdminAddr: DefaultAdminAddr, DB: "/tmp/x.db", TLS: TLSOff}
	tests := []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"defaults", func(*Config) {}, true},
		{"admin disabled", func(c *Config) { c.AdminAddr = "" }, true},
		{"same addresses", func(c *Config) { c.AdminAddr = c.Addr }, false},
		{"invalid admin addr", func(c *Config) { c.AdminAddr = "127.0.0.1" }, false},
		{"admin not loopback", func(c *Config) { c.AdminAddr = "0.0.0.0:1" }, false},
		{"invalid tls mode", func(c *Config) { c.TLS = "yes" }, false},
		{"tls on", func(c *Config) { c.TLS, c.TLSCert, c.TLSKey = TLSOn, "/etc/c.crt", "credential:tls.key" }, true},
		{"tls on without key", func(c *Config) { c.TLS, c.TLSCert = TLSOn, "/etc/c.crt" }, false},
		{"tls on bad credential", func(c *Config) { c.TLS, c.TLSCert, c.TLSKey = TLSOn, "/etc/c.crt", "credential:../x" }, false},
		{"tls on empty credential", func(c *Config) { c.TLS, c.TLSCert, c.TLSKey = TLSOn, "/etc/c.crt", "credential:" }, false},
		{"cert without tls", func(c *Config) { c.TLSCert, c.TLSKey = "/a", "/b" }, false},
		{"proxies without proxy mode", func(c *Config) { c.TrustedProxies = []string{"127.0.0.1"} }, false},
		{"proxy mode without proxies", func(c *Config) { c.TLS = TLSProxy }, false},
		{"invalid proxy", func(c *Config) { c.TLS, c.TrustedProxies = TLSProxy, []string{"nope"} }, false},
		{"proxy host bits", func(c *Config) { c.TLS, c.TrustedProxies = TLSProxy, []string{"10.0.0.1/8"} }, false},
		{"invalid allowed host", func(c *Config) { c.AllowedHosts = []string{"vault.example:443"} }, false},
		{"allowed host with scheme", func(c *Config) { c.AllowedHosts = []string{"https://vault.example"} }, false},
		{"tls on, not loopback", func(c *Config) {
			c.TLS, c.TLSCert, c.TLSKey, c.Addr = TLSOn, "/a", "/b", "0.0.0.0:443"
		}, true},
		{"tls on, admin not loopback", func(c *Config) {
			c.TLS, c.TLSCert, c.TLSKey, c.AdminAddr = TLSOn, "/a", "/b", "[::]:8443"
		}, true},
		{"proxy mode", func(c *Config) { c.TLS, c.TrustedProxies = TLSProxy, []string{"127.0.0.1"} }, true},
		{"proxy mode, not loopback", func(c *Config) {
			c.TLS, c.TrustedProxies, c.Addr = TLSProxy, []string{"10.0.0.0/8"}, "10.0.0.5:12345"
		}, true},
		{"allowed hosts", func(c *Config) { c.AllowedHosts = []string{"vault.example", "192.0.2.10"} }, true},
		{"plain http, not loopback", func(c *Config) { c.Addr = "0.0.0.0:12345" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := base
			tt.edit(&c)
			if err := c.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	c := Config{TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8", "::1", "::ffff:192.0.2.1"}}
	got, err := c.ParseTrustedProxies()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.1/32", "10.0.0.0/8", "::1/128", "192.0.2.1/32"}
	for i, p := range got {
		if p.String() != want[i] {
			t.Errorf("entry %d: got %s, want %s", i, p, want[i])
		}
	}
}

func TestResolvePath(t *testing.T) {
	if p, err := ResolvePath("/etc/tls.crt"); err != nil || p != "/etc/tls.crt" {
		t.Fatalf("plain path: %q %v", p, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := ResolvePath("credential:tls.key"); err == nil {
		t.Fatal("expected an error without $CREDENTIALS_DIRECTORY")
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/credentials.service")
	if p, err := ResolvePath("credential:tls.key"); err != nil || p != "/run/credentials/credentials.service/tls.key" {
		t.Fatalf("credential path: %q %v", p, err)
	}
}

func TestConfigErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := map[string][]string{
		"unknown key":     {"-config", write("typo.toml", `adr = "127.0.0.1:1"`)},
		"invalid toml":    {"-config", write("bad.toml", `addr = `)},
		"missing file":    {"-config", filepath.Join(dir, "missing.toml")},
		"non loopback":    {"-addr", "0.0.0.0:12345"},
		"file not loopbk": {"-config", write("open.toml", `addr = "0.0.0.0:1"`)},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(t, args...); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestDefaultDBPathIgnoresRelativeXDG(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "relative/dir")
	p, err := DefaultDBPath()
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(p, "relative") {
		t.Fatalf("relative XDG_DATA_HOME must be ignored, got %q", p)
	}
}
