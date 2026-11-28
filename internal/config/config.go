// Package config resolves the runtime configuration from defaults, an
// optional TOML file and command-line flags.
package config

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	// DefaultAddr is the default listen address of the API.
	DefaultAddr = "127.0.0.1:12345"
	// DefaultAdminAddr is the default listen address of the admin interface.
	DefaultAdminAddr = "127.0.0.1:12346"
)

// TLSMode tells how connections are secured.
type TLSMode string

const (
	// TLSOff serves plain HTTP: loopback addresses only.
	TLSOff TLSMode = "off"
	// TLSOn serves HTTPS with the configured certificate.
	TLSOn TLSMode = "on"
	// TLSProxy serves plain HTTP behind a TLS-terminating reverse proxy.
	TLSProxy TLSMode = "proxy"
)

// credentialPrefix marks a path as a systemd credential name, resolved
// against $CREDENTIALS_DIRECTORY (see LoadCredential= in systemd.exec(5)).
const credentialPrefix = "credential:"

// Config holds the runtime settings. Precedence: flags > TOML file > defaults.
type Config struct {
	// Addr is the listen address of the JSON API.
	Addr string `toml:"addr"`
	// AdminAddr is the listen address of the admin interface; empty
	// disables it.
	AdminAddr string `toml:"admin_addr"`
	DB        string `toml:"db"`

	TLS TLSMode `toml:"tls"`
	// TLSCert and TLSKey are PEM file paths, or "credential:NAME".
	TLSCert string `toml:"tls_cert"`
	TLSKey  string `toml:"tls_key"`

	// TrustedProxies lists the addresses or CIDR prefixes of the reverse
	// proxies whose X-Forwarded-For header is trusted (tls = "proxy").
	TrustedProxies []string `toml:"trusted_proxies"`
	// AllowedHosts lists the host names accepted in the Host header, in
	// addition to loopback names and addresses.
	AllowedHosts []string `toml:"allowed_hosts"`
}

// Flags registers -config, -addr, -admin-addr and -db on fs. Call the
// returned function after fs.Parse to obtain the resolved, validated
// configuration.
func Flags(fs *flag.FlagSet) func() (Config, error) {
	path := fs.String("config", "", "TOML configuration `file`")
	addr := fs.String("addr", "", "API listen `address` (default "+DefaultAddr+")")
	adminAddr := fs.String("admin-addr", "", "admin interface listen `address`, empty to disable (default "+DefaultAdminAddr+")")
	db := fs.String("db", "", "SQLite database `path` (default $XDG_DATA_HOME/credentials/credentials.db)")
	return func() (Config, error) {
		cfg := Config{Addr: DefaultAddr, AdminAddr: DefaultAdminAddr, TLS: TLSOff}
		if *path != "" {
			if err := LoadFile(*path, &cfg); err != nil {
				return Config{}, err
			}
		}
		// -admin-addr "" must be able to disable the admin interface, so
		// test whether the flag was given rather than its value.
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "addr":
				cfg.Addr = *addr
			case "admin-addr":
				cfg.AdminAddr = *adminAddr
			case "db":
				cfg.DB = *db
			}
		})
		if cfg.TLS == "" {
			cfg.TLS = TLSOff
		}
		if cfg.DB == "" {
			p, err := DefaultDBPath()
			if err != nil {
				return Config{}, err
			}
			cfg.DB = p
		}
		return cfg, cfg.Validate()
	}
}

// LoadFile decodes the TOML file at path into cfg. Unknown keys are rejected
// so that typos do not go unnoticed.
func LoadFile(path string, cfg *Config) error {
	md, err := toml.DecodeFile(path, cfg)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return fmt.Errorf("config %s: unknown key %q", path, undecoded[0].String())
	}
	return nil
}

// Validate checks the configuration. It does not access the file system:
// tools such as "credentials rekey" share the configuration file but run
// outside the service, where systemd credentials are not available.
func (c Config) Validate() error {
	if c.DB == "" {
		return errors.New("database path is empty")
	}
	if err := checkListenAddr("addr", c.Addr); err != nil {
		return err
	}
	if c.AdminAddr != "" {
		if err := checkListenAddr("admin_addr", c.AdminAddr); err != nil {
			return err
		}
		if c.AdminAddr == c.Addr {
			return fmt.Errorf("addr and admin_addr must differ (both are %q)", c.Addr)
		}
	}

	switch c.TLS {
	case TLSOff, TLSProxy:
		if c.TLSCert != "" || c.TLSKey != "" {
			return fmt.Errorf("tls_cert and tls_key require tls = %q", TLSOn)
		}
	case TLSOn:
		if c.TLSCert == "" || c.TLSKey == "" {
			return fmt.Errorf("tls = %q requires tls_cert and tls_key", TLSOn)
		}
		for _, p := range []string{c.TLSCert, c.TLSKey} {
			if err := checkPath(p); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("invalid tls mode %q (want %q, %q or %q)", c.TLS, TLSOff, TLSOn, TLSProxy)
	}

	if _, err := c.ParseTrustedProxies(); err != nil {
		return err
	}
	if c.TLS == TLSProxy && len(c.TrustedProxies) == 0 {
		return fmt.Errorf("tls = %q requires trusted_proxies", TLSProxy)
	}
	if c.TLS != TLSProxy && len(c.TrustedProxies) > 0 {
		return fmt.Errorf("trusted_proxies requires tls = %q", TLSProxy)
	}
	for _, h := range c.AllowedHosts {
		if !validHostName(h) {
			return fmt.Errorf("invalid allowed_hosts entry %q (want a host name or IP address, without port)", h)
		}
	}

	// Plain HTTP must never leave the machine: responses contain secrets.
	if c.TLS == TLSOff {
		for _, l := range c.listeners() {
			if err := CheckLoopback(l.addr); err != nil {
				return fmt.Errorf("%s: %w (or enable tls)", l.name, err)
			}
		}
	}
	return c.checkNotExposed()
}

// checkNotExposed refuses any setting that would make the server reachable
// from other machines while the API and the admin interface have no
// authentication. It is lifted once authentication is implemented.
func (c Config) checkNotExposed() error {
	const why = "not available until the API and the admin interface require authentication"
	for _, l := range c.listeners() {
		if err := CheckLoopback(l.addr); err != nil {
			return fmt.Errorf("%s: %w: listening on other interfaces is %s", l.name, err, why)
		}
	}
	if c.TLS == TLSProxy {
		return fmt.Errorf("tls = %q is %s", TLSProxy, why)
	}
	if len(c.AllowedHosts) > 0 {
		return fmt.Errorf("allowed_hosts is %s", why)
	}
	return nil
}

// listeners returns the enabled listen addresses with their setting name.
func (c Config) listeners() []struct{ name, addr string } {
	l := []struct{ name, addr string }{{"addr", c.Addr}}
	if c.AdminAddr != "" {
		l = append(l, struct{ name, addr string }{"admin_addr", c.AdminAddr})
	}
	return l
}

// ParseTrustedProxies returns TrustedProxies as prefixes; a bare address is
// a single-address prefix.
func (c Config) ParseTrustedProxies() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, s := range c.TrustedProxies {
		if p, err := netip.ParsePrefix(s); err == nil {
			if p != p.Masked() {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q: host bits set (did you mean %s?)", s, p.Masked())
			}
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("invalid trusted_proxies entry %q (want an IP address or CIDR prefix)", s)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// ResolvePath returns the file system path designated by p: either p itself
// or, for "credential:NAME", $CREDENTIALS_DIRECTORY/NAME.
func ResolvePath(p string) (string, error) {
	name, ok := strings.CutPrefix(p, credentialPrefix)
	if !ok {
		return p, nil
	}
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", fmt.Errorf("%s: $CREDENTIALS_DIRECTORY is not set (is LoadCredential=%s:... configured?)", p, name)
	}
	return filepath.Join(dir, name), nil
}

func checkPath(p string) error {
	name, ok := strings.CutPrefix(p, credentialPrefix)
	if !ok {
		return nil
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("invalid credential name in %q", p)
	}
	return nil
}

func validHostName(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	if h == "" || len(h) > 253 || h[0] == '.' || h[0] == '-' {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// DefaultDBPath follows the XDG Base Directory specification:
// $XDG_DATA_HOME/credentials/credentials.db, or ~/.local/share/... when
// XDG_DATA_HOME is unset. This keeps the database out of any source tree.
func DefaultDBPath() (string, error) {
	dir := os.Getenv("XDG_DATA_HOME")
	if dir == "" || !filepath.IsAbs(dir) { // the spec says relative values must be ignored
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory, use -db: %w", err)
		}
		dir = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dir, "credentials", "credentials.db"), nil
}

func checkListenAddr(name, addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", name, addr, err)
	}
	if port == "" {
		return fmt.Errorf("invalid %s %q: missing port", name, addr)
	}
	return nil
}

// CheckLoopback rejects listen addresses that are not on a loopback
// interface.
func CheckLoopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("invalid listen address %q: missing port", addr)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: only loopback addresses (127.0.0.1, ::1, localhost) are allowed", host)
}
