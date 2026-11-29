package store

import "testing"

func TestFormatFromFilename(t *testing.T) {
	for name, want := range map[string]Format{
		"config.json":          FormatJSON,
		"/etc/app/CONFIG.JSON": FormatJSON,
		"values.yaml":          FormatYAML,
		"values.yml":           FormatYAML,
		"Cargo.toml":           FormatTOML,
		"prod.env":             FormatEnv,
		".env":                 FormatEnv,
		".env.local":           FormatEnv,
		"tls.pem":              FormatPEM,
		"server.crt":           FormatPEM,
		"ca.cer":               FormatPEM,
		"server.key":           FormatPEM,
		"token.txt":            FormatTXT,
		`C:\secrets\api.json`:  FormatJSON,
		"archive.json.bak":     FormatTXT,
		"noextension":          FormatTXT,
		".json":                FormatTXT, // hidden file, no extension
		"dir.json/":            FormatJSON,
		"":                     FormatTXT,
	} {
		if got := FormatFromFilename(name); got != want {
			t.Errorf("FormatFromFilename(%q) = %q, want %q", name, got, want)
		}
	}
}
