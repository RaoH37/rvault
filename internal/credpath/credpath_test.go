package credpath

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	for in, want := range map[string][]string{
		"password":              {"password"},
		"users.alice.password":  {"users", "alice", "password"},
		`db\.host`:              {"db.host"},
		`a\\.b`:                 {`a\`, "b"},
		"servers.0.host":        {"servers", "0", "host"},
		"with space.and-dash_1": {"with space", "and-dash_1"},
	} {
		got, err := ParsePath(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("ParsePath(%q) = %q, %v; want %q", in, got, err, want)
		}
		if j := joinPath(got); j != in && in != `a\\.b` {
			t.Errorf("joinPath(%q) = %q, want %q", got, j, in)
		}
	}
	for _, in := range []string{"", ".", "a.", ".a", "a..b", `a\`} {
		if _, err := ParsePath(in); err == nil {
			t.Errorf("ParsePath(%q): no error", in)
		}
	}
}

const jsonContent = `{
  "user": "bob",
  "password": "s3cret",
  "port": 5432,
  "ratio": 1.50,
  "enabled": true,
  "none": null,
  "admin": {"password": "adm"},
  "users": {"maxime": {"password": "mx", "keys": ["k1", "k2"]}},
  "servers": [{"host": "a"}, {"host": "b"}],
  "db.host": "dotted"
}`

const yamlContent = `
user: bob
password: s3cret
pin: 0123
quoted: "0123"
enabled: yes
none: ~
admin:
  password: adm
users:
  maxime:
    password: mx
servers:
  - host: a
  - host: b
defaults: &defaults
  timeout: 30
  password: inherited
prod:
  <<: *defaults
  host: prod.example
alias: *defaults
multi: |
  line 1
  line 2
`

const tomlContent = `
user = "bob"
password = "s3cret"
port = 5432
ratio = 1.5
when = 2026-01-02
at = 2026-01-02T03:04:05Z
local = 2026-01-02T03:04:05
clock = 07:08:09

[admin]
password = "adm"

[users.maxime]
password = "mx"

[[servers]]
host = "a"

[[servers]]
host = "b"
`

const envContent = `# comment
USER=bob
export PASSWORD="s3 \"cret\""
SINGLE='a #b'
INLINE=value # comment
EMPTY=
app.key=dotted
`

func TestLookup(t *testing.T) {
	for _, tc := range []struct {
		format, content, path, want string
	}{
		{"json", jsonContent, "password", "s3cret"},
		{"json", jsonContent, "admin.password", "adm"},
		{"json", jsonContent, "users.maxime.password", "mx"},
		{"json", jsonContent, "users.maxime.keys.1", "k2"},
		{"json", jsonContent, "servers.1.host", "b"},
		{"json", jsonContent, "port", "5432"},
		{"json", jsonContent, "ratio", "1.50"},
		{"json", jsonContent, "enabled", "true"},
		{"json", jsonContent, `db\.host`, "dotted"},
		{"json", jsonContent, "admin", "{\n  \"password\": \"adm\"\n}\n"},
		{"json", jsonContent, "users.maxime.keys", "[\n  \"k1\",\n  \"k2\"\n]\n"},

		{"yaml", yamlContent, "password", "s3cret"},
		{"yaml", yamlContent, "pin", "0123"},
		{"yaml", yamlContent, "quoted", "0123"},
		{"yaml", yamlContent, "enabled", "yes"},
		{"yaml", yamlContent, "admin.password", "adm"},
		{"yaml", yamlContent, "users.maxime.password", "mx"},
		{"yaml", yamlContent, "servers.0.host", "a"},
		{"yaml", yamlContent, "prod.password", "inherited"},
		{"yaml", yamlContent, "prod.host", "prod.example"},
		{"yaml", yamlContent, "alias.timeout", "30"},
		{"yaml", yamlContent, "multi", "line 1\nline 2\n"},
		{"yaml", yamlContent, "admin", "password: adm\n"},

		{"toml", tomlContent, "password", "s3cret"},
		{"toml", tomlContent, "port", "5432"},
		{"toml", tomlContent, "ratio", "1.5"},
		{"toml", tomlContent, "when", "2026-01-02"},
		{"toml", tomlContent, "at", "2026-01-02T03:04:05Z"},
		{"toml", tomlContent, "local", "2026-01-02T03:04:05"},
		{"toml", tomlContent, "clock", "07:08:09"},
		{"toml", tomlContent, "admin.password", "adm"},
		{"toml", tomlContent, "users.maxime.password", "mx"},
		{"toml", tomlContent, "servers.1.host", "b"},
		{"toml", tomlContent, "admin", "password = \"adm\"\n"},

		{"env", envContent, "USER", "bob"},
		{"env", envContent, "PASSWORD", `s3 "cret"`},
		{"env", envContent, "SINGLE", "a #b"},
		{"env", envContent, "INLINE", "value"},
		{"env", envContent, "EMPTY", ""},
		{"env", envContent, "app.key", "dotted"},

		// txt: the format is detected.
		{"txt", jsonContent, "admin.password", "adm"},
		{"txt", yamlContent, "users.maxime.password", "mx"},
		{"txt", tomlContent, "servers.0.host", "a"},
		{"txt", envContent, "PASSWORD", `s3 "cret"`},
	} {
		got, err := Lookup(tc.format, tc.content, tc.path)
		if err != nil || got != tc.want {
			t.Errorf("Lookup(%s, %q) = %q, %v; want %q", tc.format, tc.path, got, err, tc.want)
		}
	}
}

func TestLookupErrors(t *testing.T) {
	for _, tc := range []struct {
		format, content, path, msg string
		notFound                   bool
	}{
		{"json", jsonContent, "pasword", `"pasword"`, true},
		{"json", jsonContent, "admin.pasword", `"admin.pasword"`, true},
		{"json", jsonContent, "password.x", `"password" is a string`, true},
		{"json", jsonContent, "servers.2.host", `"servers.2"`, true},
		{"json", jsonContent, "servers.01.host", `"servers.01"`, true},
		{"json", jsonContent, "servers.-1.host", `"servers.-1"`, true},
		{"json", jsonContent, "none", "null", false},
		{"json", `"just a string"`, "a", "the content is a string", true},
		{"json", `{"a":1} trailing`, "a", "invalid JSON", false},
		{"json", `{"a":`, "a", "invalid JSON", false},
		{"yaml", yamlContent, "users.bob", `"users.bob"`, true},
		{"yaml", yamlContent, "none", "null", false},
		{"yaml", yamlContent, "password.x", `"password" is a scalar`, true},
		{"yaml", "a: [", "a", "invalid YAML", false},
		{"toml", tomlContent, "admin.user", `"admin.user"`, true},
		{"toml", "a = ", "a", "invalid TOML", false},
		{"env", envContent, "MISSING", `"MISSING"`, true},
		{"env", envContent, "USER.x", `"USER" is a string`, true},
		{"env", "not an env line", "a", "invalid env", false},
		{"txt", "just a token", "a", "no keys", false},
		{"pem", "-----BEGIN X-----", "a", "no keys", false},
		{"json", jsonContent, "a..b", "empty element", false},
	} {
		_, err := Lookup(tc.format, tc.content, tc.path)
		if err == nil || !strings.Contains(err.Error(), tc.msg) || errors.Is(err, ErrNotFound) != tc.notFound {
			t.Errorf("Lookup(%s, %q): error %v, want one containing %q (not found: %v)", tc.format, tc.path, err, tc.msg, tc.notFound)
		}
	}
}
