package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/RaoH37/rvault/internal/server"
	"github.com/RaoH37/rvault/internal/store"
	"github.com/RaoH37/rvault/internal/vault"
)

func newEd25519(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, s
}

// newServer starts a real API server and registers signer with perm.
func newServer(t *testing.T, signer ssh.Signer, perm store.Permission) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"), []byte("test passphrase"),
		store.WithKDFParams(vault.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if signer != nil {
		if _, err := st.KeyAdd(context.Background(), "test", string(ssh.MarshalAuthorizedKey(signer.PublicKey())), perm, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(server.NewAPI(st, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Options{}))
	t.Cleanup(srv.Close)
	return srv, st
}

func TestNewValidatesURL(t *testing.T) {
	_, s := newEd25519(t)
	for u, ok := range map[string]bool{
		"http://localhost:12345":     true,
		"http://127.0.0.1:12345/":    true,
		"http://[::1]:8080":          true,
		"https://vault.example":      true,
		"https://vault.example:8443": true,
		"http://vault.example":       false, // plain HTTP to a remote host
		"http://192.168.1.2:12345":   false,
		"ftp://localhost":            false,
		"https://":                   false,
		"https://u:p@vault.example":  false,
		"https://vault.example/api":  false,
		"https://vault.example?x=1":  false,
		"localhost:12345":            false,
	} {
		if _, err := New(u, s, Options{}); (err == nil) != ok {
			t.Errorf("New(%q) = %v, want ok=%v", u, err, ok)
		}
	}
}

func TestCredentialPath(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"42", ""}:        "/credentials/42",
		{"42", "/raw"}:    "/credentials/42/raw",
		{"my db", "/raw"}: "/by-name/my%20db/raw",
		{"a?b#c", ""}:     "/by-name/a%3Fb%23c",
		{"é", ""}:         "/by-name/%C3%A9",
	} {
		if got := CredentialPath(in[0], in[1]); got != want {
			t.Errorf("CredentialPath(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestClientAgainstServer(t *testing.T) {
	ctx := context.Background()
	_, signer := newEd25519(t)
	srv, _ := newServer(t, signer, store.PermReadWrite)
	c, err := New(srv.URL, signer, Options{})
	if err != nil {
		t.Fatal(err)
	}

	// A name that needs escaping exercises the signed request URI.
	body := `{"name":"my db? #1 é","format":"txt","credentials":"s3cr3t"}`
	if _, err := c.Do(ctx, "POST", "/credentials", []byte(body)); err != nil {
		t.Fatal(err)
	}
	raw, err := c.Do(ctx, "GET", CredentialPath("my db? #1 é", "/raw"), nil)
	if err != nil || string(raw) != "s3cr3t" {
		t.Fatalf("raw by name: %q %v", raw, err)
	}
	if raw, err := c.Do(ctx, "GET", CredentialPath("1", "/raw"), nil); err != nil || string(raw) != "s3cr3t" {
		t.Fatalf("raw by id: %q %v", raw, err)
	}
	if _, err := c.Do(ctx, "DELETE", "/credentials/1", nil); err != nil {
		t.Fatal(err)
	}
	var apiErr *APIError
	if _, err := c.Do(ctx, "GET", "/credentials/1", nil); !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("after delete: %v", err)
	}

	// An unregistered key is refused.
	_, other := newEd25519(t)
	c2, err := New(srv.URL, other, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Do(ctx, "GET", "/credentials", nil); !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized ||
		!strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("unregistered key: %v", err)
	}
	for _, bad := range []string{"credentials", "http://evil.example/credentials", "//evil.example/x"} {
		if _, err := c.Do(ctx, "GET", bad, nil); err == nil || errors.As(err, &apiErr) {
			t.Errorf("path %q: got %v, want a local error", bad, err)
		}
	}
}

func TestClientReadOnlyKey(t *testing.T) {
	_, signer := newEd25519(t)
	srv, _ := newServer(t, signer, store.PermRead)
	c, err := New(srv.URL, signer, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var apiErr *APIError
	_, err = c.Do(context.Background(), "POST", "/credentials", []byte(`{"name":"x"}`))
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("got %v", err)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	_, signer := newEd25519(t)
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL+"/credentials", http.StatusFound))
	defer srv.Close()
	c, err := New(srv.URL, signer, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(context.Background(), "GET", "/credentials", nil); err == nil {
		t.Fatal("redirect treated as success")
	}
	if hits != 0 {
		t.Fatal("redirect followed")
	}
}

// writeKeyFiles writes priv (encrypted if passphrase is set) and its .pub.
func writeKeyFiles(t *testing.T, dir string, priv any, pub ssh.PublicKey, passphrase string) string {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(pub), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileSigner(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	priv, signer := newEd25519(t)

	plain := writeKeyFiles(t, t.TempDir(), priv, signer.PublicKey(), "")
	s, closer, err := LoadSigner(plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	closer.Close()
	if ssh.FingerprintSHA256(s.PublicKey()) != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatal("wrong key loaded")
	}
	// The .pub path is accepted too.
	if _, _, err := LoadSigner(plain+".pub", nil); err != nil {
		t.Fatalf(".pub path: %v", err)
	}

	enc := writeKeyFiles(t, t.TempDir(), priv, signer.PublicKey(), "key passphrase")
	if _, _, err := LoadSigner(enc, nil); err == nil || !strings.Contains(err.Error(), "ssh-add") {
		t.Fatalf("encrypted key without prompt: %v", err)
	}
	prompt := func(p string) PromptFunc {
		return func(string) ([]byte, error) { return []byte(p), nil }
	}
	if _, _, err := LoadSigner(enc, prompt("wrong")); err == nil {
		t.Fatal("wrong key passphrase accepted")
	}
	if _, _, err := LoadSigner(enc, prompt("key passphrase")); err != nil {
		t.Fatalf("encrypted key: %v", err)
	}

	// Without a .pub file, the private key is used directly.
	noPub := t.TempDir()
	p := writeKeyFiles(t, noPub, priv, signer.PublicKey(), "")
	if err := os.Remove(p + ".pub"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSigner(p, nil); err != nil {
		t.Fatalf("no .pub: %v", err)
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := ssh.NewPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPath := writeKeyFiles(t, t.TempDir(), ec, ecPub, "")
	if err := os.Remove(ecPath + ".pub"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSigner(ecPath, nil); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("ECDSA key: %v", err)
	}
	if _, _, err := LoadSigner("", nil); err == nil {
		t.Fatal("no key and no agent accepted")
	}
}

// startAgent serves keyring on a Unix socket and points SSH_AUTH_SOCK at it.
func startAgent(t *testing.T, keyring agent.Agent) {
	t.Helper()
	dir, err := os.MkdirTemp("", "agent") // short path: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
}

func TestAgentSigner(t *testing.T) {
	priv, signer := newEd25519(t)
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	startAgent(t, keyring)

	// The key file is encrypted and no prompt is given: success proves the
	// agent was used.
	path := writeKeyFiles(t, t.TempDir(), priv, signer.PublicKey(), "never typed")
	s, closer, err := LoadSigner(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	srv, _ := newServer(t, signer, store.PermRead)
	c, err := New(srv.URL, s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(context.Background(), "GET", "/credentials", nil); err != nil {
		t.Fatalf("request signed by the agent: %v", err)
	}

	// No key given: the only supported agent key is used.
	if s, closer, err := LoadSigner("", nil); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("single agent key: %v", err)
	} else {
		closer.Close()
	}

	// A key that is not in the agent falls back to its file.
	priv2, signer2 := newEd25519(t)
	path2 := writeKeyFiles(t, t.TempDir(), priv2, signer2.PublicKey(), "")
	if s, _, err := LoadSigner(path2, nil); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != ssh.FingerprintSHA256(signer2.PublicKey()) {
		t.Fatalf("fallback to file: %v", err)
	}

	// Several supported keys: the choice must be explicit.
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv2}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSigner("", nil); err == nil || !strings.Contains(err.Error(), "several") {
		t.Fatalf("ambiguous agent keys: %v", err)
	}
}

func TestAgentSignerSkipsUnsupportedKeys(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: ec}); err != nil {
		t.Fatal(err)
	}
	if _, err := agentSigner(keyring, nil); err == nil || !strings.Contains(err.Error(), "no supported key") {
		t.Fatalf("got %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, env := range []string{"RVAULT_URL", "RVAULT_KEY", "RVAULT_CA"} {
		t.Setenv(env, "")
	}
	cfg, err := LoadConfig(filepath.Join(home, "missing.toml"), false)
	if err != nil || cfg.URL != DefaultURL {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	if _, err := LoadConfig(filepath.Join(home, "missing.toml"), true); err == nil {
		t.Fatal("missing explicit config accepted")
	}

	path := filepath.Join(home, "client.toml")
	if err := os.WriteFile(path, []byte("url = \"https://vault.example\"\nkey = \"~/.ssh/api\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(path, true)
	if err != nil || cfg.URL != "https://vault.example" || cfg.Key != filepath.Join(home, ".ssh", "api") {
		t.Fatalf("file: %+v %v", cfg, err)
	}
	t.Setenv("RVAULT_URL", "https://other.example")
	if cfg, _ := LoadConfig(path, true); cfg.URL != "https://other.example" {
		t.Fatalf("environment does not override the file: %+v", cfg)
	}
	if err := os.WriteFile(path, []byte("uri = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path, true); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestTypedAPI(t *testing.T) {
	ctx := context.Background()
	_, signer := newEd25519(t)
	srv, st := newServer(t, signer, store.PermReadWrite)
	c, err := New(srv.URL, signer, Options{})
	if err != nil {
		t.Fatal(err)
	}

	created, err := c.Create(ctx, CredentialInput{Name: "db", Description: "main", Content: `{"u":"bob"}`, Filename: "db.json"})
	if err != nil || created.ID == 0 || created.Format != "json" || created.Content != `{"u":"bob"}` {
		t.Fatalf("create: %v %+v", err, created)
	}
	list, err := c.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "db" || list[0].Content != "" {
		t.Fatalf("list: %v %+v", err, list)
	}
	got, err := c.Get(ctx, "db")
	if err != nil || got.ID != created.ID || got.Description != "main" || got.CreatedAt.IsZero() {
		t.Fatalf("get: %v %+v", err, got)
	}
	updated, err := c.Update(ctx, got.ID, CredentialInput{Name: "db", Format: "txt", Content: "new"})
	if err != nil || updated.Content != "new" || updated.Description != "" {
		t.Fatalf("update: %v %+v", err, updated)
	}
	if raw, err := c.Raw(ctx, strconv.FormatInt(got.ID, 10)); err != nil || string(raw) != "new" {
		t.Fatalf("raw: %q %v", raw, err)
	}
	if err := c.Delete(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "db"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after delete: %v", err)
	}

	// Names that need escaping, or look like path or id syntax.
	for _, name := range []string{".", "..", "...", "a b", "é", "a+b", "100%", "a?b#c", "+5", "-1", "~x", "a&b=c;d", `"q"`, "a\\b"} {
		if _, err := c.Create(ctx, CredentialInput{Name: name, Content: "v-" + name}); err != nil {
			t.Errorf("create %q: %v", name, err)
			continue
		}
		if raw, err := c.Raw(ctx, name); err != nil || string(raw) != "v-"+name {
			t.Errorf("raw %q (%s): %q %v", name, CredentialPath(name, "/raw"), raw, err)
		}
	}

	// Errors match the sentinels.
	_, reader := newEd25519(t)
	if _, err := st.KeyAdd(ctx, "reader", string(ssh.MarshalAuthorizedKey(reader.PublicKey())), store.PermRead, time.Time{}); err != nil {
		t.Fatal(err)
	}
	rc, err := New(srv.URL, reader, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Create(ctx, CredentialInput{Name: "x"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("create with a read-only key: %v", err)
	}
	_, stranger := newEd25519(t)
	sc, err := New(srv.URL, stranger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sc.List(ctx); !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrNotFound) {
		t.Fatalf("unregistered key: %v", err)
	}
}

func TestNewFromConfig(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	ctx := context.Background()
	priv, signer := newEd25519(t)
	srv, _ := newServer(t, signer, store.PermRead)

	// An encrypted key file, decrypted with the Prompt option.
	path := writeKeyFiles(t, t.TempDir(), priv, signer.PublicKey(), "key passphrase")
	asked := 0
	c, err := NewFromConfig(Config{URL: srv.URL, Key: path}, Options{Prompt: func(string) ([]byte, error) {
		asked++
		return []byte("key passphrase"), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if list, err := c.List(ctx); err != nil || len(list) != 0 || asked != 1 {
		t.Fatalf("list: %v %v, prompts %d", list, err, asked)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}

	// Without Prompt, an encrypted key file must be in ssh-agent.
	if _, err := NewFromConfig(Config{URL: srv.URL, Key: path}, Options{}); err == nil || !strings.Contains(err.Error(), "ssh-agent") {
		t.Fatalf("encrypted key without prompt: %v", err)
	}
	// An invalid URL is refused.
	plain := writeKeyFiles(t, t.TempDir(), priv, signer.PublicKey(), "")
	if _, err := NewFromConfig(Config{URL: "http://vault.example", Key: plain}, Options{}); err == nil {
		t.Fatal("plain HTTP to a remote host accepted")
	}
}
