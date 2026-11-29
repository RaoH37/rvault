package store

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// Format describes how a credential's content is encoded.
type Format string

// Supported formats.
const (
	FormatTXT  Format = "txt"
	FormatJSON Format = "json"
	FormatYAML Format = "yaml"
	FormatTOML Format = "toml"
	FormatEnv  Format = "env"
	FormatPEM  Format = "pem"
)

// Formats lists the supported formats in display order.
var Formats = []Format{FormatTXT, FormatJSON, FormatYAML, FormatTOML, FormatEnv, FormatPEM}

var contentTypes = map[Format]string{
	FormatTXT:  "text/plain; charset=utf-8",
	FormatJSON: "application/json",
	FormatYAML: "application/yaml",
	FormatTOML: "application/toml",
	FormatEnv:  "text/plain; charset=utf-8",
	FormatPEM:  "application/x-pem-file",
}

// extFormats maps file extensions (lower case, without the dot) to formats.
var extFormats = map[string]Format{
	"txt":  FormatTXT,
	"json": FormatJSON,
	"yaml": FormatYAML,
	"yml":  FormatYAML,
	"toml": FormatTOML,
	"env":  FormatEnv,
	"pem":  FormatPEM,
	"crt":  FormatPEM,
	"cer":  FormatPEM,
	"key":  FormatPEM,
}

// FormatFromFilename deduces a format from a file name's extension, ignoring
// case and any directory: "config.yml" is yaml, ".env" and ".env.local" are
// env. It returns FormatTXT for an unknown or missing extension.
func FormatFromFilename(name string) Format {
	base := strings.ToLower(path.Base(strings.ReplaceAll(name, "\\", "/")))
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return FormatEnv
	}
	if i := strings.LastIndexByte(base, '.'); i > 0 {
		if f, ok := extFormats[base[i+1:]]; ok {
			return f
		}
	}
	return FormatTXT
}

// ContentType returns the MIME type used when serving content of this format.
func (f Format) ContentType() string {
	if ct, ok := contentTypes[f]; ok {
		return ct
	}
	return "application/octet-stream"
}

// Valid reports whether f is a supported format.
func (f Format) Valid() bool {
	_, ok := contentTypes[f]
	return ok
}

// Validate checks that content is well-formed for the format.
func (f Format) Validate(content string) error {
	var v any
	switch f {
	case FormatTXT, FormatEnv:
		return nil
	case FormatJSON:
		if err := json.Unmarshal([]byte(content), &v); err != nil {
			return fmt.Errorf("invalid JSON: %w", err)
		}
	case FormatYAML:
		if err := yaml.Unmarshal([]byte(content), &v); err != nil {
			return fmt.Errorf("invalid YAML: %w", err)
		}
	case FormatTOML:
		if _, err := toml.Decode(content, &v); err != nil {
			return fmt.Errorf("invalid TOML: %w", err)
		}
	case FormatPEM:
		if block, _ := pem.Decode(bytes.TrimSpace([]byte(content))); block == nil {
			return fmt.Errorf("invalid PEM: no PEM block found")
		}
	default:
		return fmt.Errorf("unknown format %q", f)
	}
	return nil
}
