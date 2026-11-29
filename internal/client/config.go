package client

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// DefaultURL is used when no server URL is configured.
const DefaultURL = "http://localhost:12345"

// MaxContentSize is the largest secret the server accepts, in bytes. It
// mirrors store.MaxContentSize (checked by a test) without importing the
// server packages into the client.
const MaxContentSize = 1 << 20

// Config is the client configuration. Precedence: flags > environment
// (CREDENTIALS_URL, CREDENTIALS_KEY, CREDENTIALS_CA) > file > defaults.
type Config struct {
	URL string `toml:"url"`
	// Key is the private key file; with ssh-agent, only its .pub file is
	// read, to select the agent key.
	Key string `toml:"key"`
	// CA is an optional PEM file of extra trusted certificate authorities.
	CA string `toml:"ca"`
}

// DefaultConfigPath returns $XDG_CONFIG_HOME/credentials/client.toml (or
// ~/.config/...).
func DefaultConfigPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" || !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "credentials", "client.toml")
}

// LoadConfig reads the configuration file at path. A missing file is an
// error only if required is set (the path was given explicitly).
func LoadConfig(path string, required bool) (Config, error) {
	var cfg Config
	if path != "" {
		md, err := toml.DecodeFile(path, &cfg)
		switch {
		case errors.Is(err, os.ErrNotExist) && !required:
		case err != nil:
			return Config{}, fmt.Errorf("read client config %s: %w", path, err)
		default:
			if undecoded := md.Undecoded(); len(undecoded) > 0 {
				return Config{}, fmt.Errorf("client config %s: unknown key %q", path, undecoded[0].String())
			}
		}
	}
	for env, dst := range map[string]*string{
		"CREDENTIALS_URL": &cfg.URL,
		"CREDENTIALS_KEY": &cfg.Key,
		"CREDENTIALS_CA":  &cfg.CA,
	} {
		if v := os.Getenv(env); v != "" {
			*dst = v
		}
	}
	if cfg.URL == "" {
		cfg.URL = DefaultURL
	}
	var err error
	if cfg.Key, err = expandHome(cfg.Key); err != nil {
		return Config{}, err
	}
	if cfg.CA, err = expandHome(cfg.CA); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// expandHome replaces a leading "~/" with the home directory.
func expandHome(p string) (string, error) {
	rest, ok := strings.CutPrefix(p, "~/")
	if !ok {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("expand %s: %w", p, err)
	}
	return filepath.Join(home, rest), nil
}
