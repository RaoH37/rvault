// Package credpath extracts a value from the content of a credential by a
// dotted key path, such as "users.alice.password".
//
// Structured formats are json, yaml, toml and env. The content of a txt
// credential is detected among them, since content read from stdin is
// stored as txt unless a format is given.
//
// It must not depend on the server packages (store, server, vault): it is
// used by the command line client.
package credpath

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// ErrNotFound is matched with errors.Is when the path does not designate a
// value of the content.
var ErrNotFound = errors.New("key not found")

// ParsePath splits a dotted path into keys. A backslash escapes the next
// character, so that "a\.b" is the single key "a.b". Empty keys are
// refused.
func ParsePath(path string) ([]string, error) {
	if path == "" {
		return nil, errors.New("empty key")
	}
	var (
		keys []string
		cur  strings.Builder
	)
	for i := 0; i < len(path); i++ {
		switch c := path[i]; c {
		case '\\':
			if i+1 == len(path) {
				return nil, fmt.Errorf("invalid key %q: trailing backslash", path)
			}
			i++
			cur.WriteByte(path[i])
		case '.':
			if cur.Len() == 0 {
				return nil, fmt.Errorf("invalid key %q: empty element", path)
			}
			keys = append(keys, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() == 0 {
		return nil, fmt.Errorf("invalid key %q: empty element", path)
	}
	return append(keys, cur.String()), nil
}

// Lookup returns the value designated by path in content, whose format is
// one of txt, json, yaml, toml, env or pem. A scalar is returned as its
// text; an object or a list is encoded in the format of the content (JSON
// for a TOML list).
func Lookup(format, content, path string) (string, error) {
	keys, err := ParsePath(path)
	if err != nil {
		return "", err
	}
	root, err := parse(format, content)
	if err != nil {
		return "", err
	}
	return root.lookup(keys)
}

// tree is parsed content.
type tree interface {
	lookup(keys []string) (string, error)
}

func parse(format, content string) (tree, error) {
	switch format {
	case "json":
		return parseJSON(content)
	case "yaml":
		return parseYAML(content)
	case "toml":
		return parseTOML(content)
	case "env":
		return parseEnv(content)
	case "txt", "":
		return detect(content)
	case "pem":
		return nil, errors.New("a pem credential has no keys: copy it whole")
	default:
		return nil, fmt.Errorf("unknown format %q", format)
	}
}

// detect parses content of unknown format: JSON, then TOML, then YAML (an
// object or a list only, since any text is a YAML string), then env.
func detect(content string) (tree, error) {
	if t, err := parseJSON(content); err == nil {
		return t, nil
	}
	if t, err := parseTOML(content); err == nil {
		return t, nil
	}
	if t, err := parseYAML(content); err == nil {
		if n := t.(yamlTree).root; n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
			return t, nil
		}
	}
	if t, err := parseEnv(content); err == nil {
		return t, nil
	}
	return nil, errors.New("the content (format txt) is not JSON, YAML, TOML or env: it has no keys")
}

// notFound reports that keys[:i+1] is missing.
func notFound(keys []string, i int) error {
	return fmt.Errorf("%w: %q", ErrNotFound, joinPath(keys[:i+1]))
}

// notContainer reports that keys[:i] designates a scalar, which has no
// key keys[i].
func notContainer(keys []string, i int, what string) error {
	if i == 0 {
		return fmt.Errorf("%w: %q (the content is %s)", ErrNotFound, joinPath(keys[:1]), what)
	}
	return fmt.Errorf("%w: %q (%q is %s)", ErrNotFound, joinPath(keys[:i+1]), joinPath(keys[:i]), what)
}

// joinPath is the inverse of ParsePath.
func joinPath(keys []string) string {
	esc := make([]string, len(keys))
	for i, k := range keys {
		esc[i] = strings.NewReplacer(`\`, `\\`, `.`, `\.`).Replace(k)
	}
	return strings.Join(esc, ".")
}

// index parses a list index, refusing signs and leading zeros.
func index(key string, n int) (int, bool) {
	if key == "" || (len(key) > 1 && key[0] == '0') || strings.TrimLeft(key, "0123456789") != "" {
		return 0, false
	}
	i, err := strconv.Atoi(key)
	return i, err == nil && i < n
}

// --- JSON and TOML: generic values ----------------------------------------

// valueTree is decoded JSON or TOML: map[string]any, []any and scalars.
type valueTree struct {
	root   any
	format string
}

func parseJSON(content string) (tree, error) {
	dec := json.NewDecoder(strings.NewReader(content))
	dec.UseNumber() // keep numbers as written
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid JSON: data after the value")
	}
	return valueTree{root: v, format: "json"}, nil
}

func parseTOML(content string) (tree, error) {
	var v map[string]any
	if _, err := toml.Decode(content, &v); err != nil {
		return nil, fmt.Errorf("invalid TOML: %w", err)
	}
	return valueTree{root: v, format: "toml"}, nil
}

func (t valueTree) lookup(keys []string) (string, error) {
	v := t.root
	for i, k := range keys {
		switch c := v.(type) {
		case map[string]any:
			next, ok := c[k]
			if !ok {
				return "", notFound(keys, i)
			}
			v = next
		case []map[string]any: // TOML array of tables
			n, ok := index(k, len(c))
			if !ok {
				return "", notFound(keys, i)
			}
			v = c[n]
		case []any:
			n, ok := index(k, len(c))
			if !ok {
				return "", notFound(keys, i)
			}
			v = c[n]
		default:
			return "", notContainer(keys, i, "a "+t.kind(v))
		}
	}
	return t.text(v, keys)
}

func (t valueTree) kind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case time.Time:
		return "date"
	default:
		return "number"
	}
}

func (t valueTree) text(v any, keys []string) (string, error) {
	switch s := v.(type) {
	case nil:
		return "", fmt.Errorf("%q is null", joinPath(keys))
	case string:
		return s, nil
	case json.Number:
		return s.String(), nil
	case bool:
		return strconv.FormatBool(s), nil
	case int64:
		return strconv.FormatInt(s, 10), nil
	case float64:
		return strconv.FormatFloat(s, 'g', -1, 64), nil
	case time.Time:
		return formatTOMLTime(s), nil
	case map[string]any:
		if t.format == "toml" {
			var b bytes.Buffer
			if err := toml.NewEncoder(&b).Encode(s); err != nil {
				return "", fmt.Errorf("encode %q: %w", joinPath(keys), err)
			}
			return b.String(), nil
		}
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode %q: %w", joinPath(keys), err)
	}
	return string(b) + "\n", nil
}

// formatTOMLTime writes a TOML date or time as in the content. The decoder
// gives local dates and times (without offset) a zone named after their
// kind; the wall clock in that zone is the written value.
func formatTOMLTime(t time.Time) string {
	switch t.Location().String() {
	case "datetime-local":
		return t.Format("2006-01-02T15:04:05.999999999")
	case "date-local":
		return t.Format("2006-01-02")
	case "time-local":
		return t.Format("15:04:05.999999999")
	}
	return t.Format(time.RFC3339Nano)
}

// --- YAML: nodes, to keep scalars exactly as written ----------------------

type yamlTree struct{ root *yaml.Node }

func parseYAML(content string) (tree, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	root := &doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		root = doc.Content[0]
	}
	return yamlTree{root: root}, nil
}

// maxMergeDepth bounds the resolution of merge keys (<<), which may be
// nested.
const maxMergeDepth = 32

// yamlMapGet returns the value of key in the mapping m, then in the
// mappings merged into it with "<<".
func yamlMapGet(m *yaml.Node, key string, depth int) *yaml.Node {
	if depth > maxMergeDepth {
		return nil
	}
	var merges []*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.Tag == "!!merge" {
			merges = append(merges, v)
			continue
		}
		if k.Kind == yaml.ScalarNode && k.Value == key {
			return v
		}
	}
	for _, v := range merges {
		v = yamlDeref(v)
		srcs := []*yaml.Node{v}
		if v.Kind == yaml.SequenceNode {
			srcs = v.Content
		}
		for _, s := range srcs {
			if s = yamlDeref(s); s.Kind == yaml.MappingNode {
				if found := yamlMapGet(s, key, depth+1); found != nil {
					return found
				}
			}
		}
	}
	return nil
}

func yamlDeref(n *yaml.Node) *yaml.Node {
	for i := 0; n.Kind == yaml.AliasNode && n.Alias != nil && i < maxMergeDepth; i++ {
		n = n.Alias
	}
	return n
}

func (t yamlTree) lookup(keys []string) (string, error) {
	n := yamlDeref(t.root)
	for i, k := range keys {
		switch n.Kind {
		case yaml.MappingNode:
			next := yamlMapGet(n, k, 0)
			if next == nil {
				return "", notFound(keys, i)
			}
			n = next
		case yaml.SequenceNode:
			idx, ok := index(k, len(n.Content))
			if !ok {
				return "", notFound(keys, i)
			}
			n = n.Content[idx]
		case yaml.ScalarNode:
			return "", notContainer(keys, i, "a scalar")
		default:
			return "", notContainer(keys, i, "empty")
		}
		n = yamlDeref(n)
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return "", fmt.Errorf("%q is null", joinPath(keys))
		}
		return n.Value, nil
	case yaml.MappingNode, yaml.SequenceNode:
		b, err := yaml.Marshal(n)
		if err != nil {
			return "", fmt.Errorf("encode %q: %w", joinPath(keys), err)
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("%q has no value", joinPath(keys))
	}
}

// --- env: KEY=VALUE lines -------------------------------------------------

type envTree map[string]string

// parseEnv parses KEY=VALUE lines, ignoring blank lines and # comments and
// accepting an "export " prefix and single or double quoted values.
func parseEnv(content string) (tree, error) {
	vars := envTree{}
	for i, raw := range strings.Split(content, "\n") {
		line := i + 1
		s := strings.TrimSpace(raw)
		if s == "" || s[0] == '#' {
			continue
		}
		s = strings.TrimPrefix(s, "export ")
		k, v, ok := strings.Cut(s, "=")
		k = strings.TrimSpace(k)
		if !ok || !validEnvName(k) {
			return nil, fmt.Errorf("invalid env: line %d is not KEY=VALUE", line)
		}
		v, err := envValue(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("invalid env: line %d: %w", line, err)
		}
		vars[k] = v
	}
	return vars, nil
}

func validEnvName(k string) bool {
	if k == "" || (k[0] >= '0' && k[0] <= '9') {
		return false
	}
	for _, c := range []byte(k) {
		if !(c == '_' || c == '.' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func envValue(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch q := v[0]; q {
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 {
			return "", errors.New("unterminated quote")
		}
		return v[1 : end+1], nil
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; c {
			case '"':
				return b.String(), nil
			case '\\':
				if i+1 < len(v) {
					i++
					switch v[i] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(v[i])
					}
					continue
				}
				b.WriteByte(c)
			default:
				b.WriteByte(c)
			}
		}
		return "", errors.New("unterminated quote")
	}
	// Unquoted: an inline comment starts with " #".
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v, nil
}

func (t envTree) lookup(keys []string) (string, error) {
	// Env names may contain dots: try the whole path as one name first.
	if v, ok := t[strings.Join(keys, ".")]; ok {
		return v, nil
	}
	if len(keys) > 1 {
		if _, ok := t[keys[0]]; ok {
			return "", notContainer(keys, 1, "a string")
		}
	}
	return "", fmt.Errorf("%w: %q", ErrNotFound, joinPath(keys))
}
