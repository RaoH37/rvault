package clientcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/credentials/internal/client"
	"github.com/RaoH37/credentials/internal/server"
	"github.com/RaoH37/credentials/internal/store"
	"github.com/RaoH37/credentials/internal/vault"
)

// The client must not import the store (and SQLite) just for this limit.
func TestMaxContentSize(t *testing.T) {
	if client.MaxContentSize != store.MaxContentSize {
		t.Fatalf("client.MaxContentSize = %d, store.MaxContentSize = %d", client.MaxContentSize, store.MaxContentSize)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := Run(context.Background(), "credentials-client", "1.2.3", []string{"-version"}, &out, io.Discard); err != nil || out.String() != "1.2.3\n" {
		t.Fatalf("-version: %q %v", out.String(), err)
	}
}

func TestClientCommand(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, env := range []string{"CREDENTIALS_URL", "CREDENTIALS_KEY", "CREDENTIALS_CA"} {
		t.Setenv(env, "")
	}

	// Key files.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	pubLine := ssh.MarshalAuthorizedKey(signer.PublicKey())
	if err := os.WriteFile(keyPath+".pub", pubLine, 0o644); err != nil {
		t.Fatal(err)
	}

	// Server.
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"), []byte("test passphrase"),
		store.WithKDFParams(vault.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.KeyAdd(ctx, "cli", string(pubLine), store.PermReadWrite); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.NewAPI(st, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Options{}))
	defer srv.Close()

	run := func(args ...string) (string, string, error) {
		var out, errOut bytes.Buffer
		err := Run(ctx, "credentials-client", "", append([]string{"-url", srv.URL, "-key", keyPath}, args...), &out, &errOut)
		return out.String(), errOut.String(), err
	}

	secret := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(secret, []byte(`{"user":"bob"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := run("create", "-name", "my svc", "-format", "json", "-file", secret); err != nil ||
		!strings.Contains(stderr, "Created #1 my svc") {
		t.Fatalf("create: %v %q", err, stderr)
	}
	if out, _, err := run("raw", "my svc"); err != nil || out != `{"user":"bob"}` {
		t.Fatalf("raw: %q %v", out, err)
	}
	if out, _, err := run("list"); err != nil || !strings.Contains(out, `"my svc"`) || strings.Contains(out, "bob") {
		t.Fatalf("list: %q %v", out, err)
	}
	if _, _, err := run("update", "1", "-description", "the service"); err != nil {
		t.Fatalf("update: %v", err)
	}
	out, _, err := run("get", "my svc")
	if err != nil || !strings.Contains(out, `"the service"`) || !strings.Contains(out, `bob`) {
		t.Fatalf("get after update (content must be kept): %q %v", out, err)
	}
	// Without -format, the server deduces it from the file extension.
	yml := filepath.Join(dir, "values.yml")
	if err := os.WriteFile(yml, []byte("a: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run("create", "-name", "yml", "-file", yml); err != nil {
		t.Fatalf("create yml: %v", err)
	}
	if out, _, err := run("get", "yml"); err != nil || !strings.Contains(out, `"format": "yaml"`) {
		t.Fatalf("get yml: %q %v", out, err)
	}

	if _, stderr, err := run("delete", "my svc"); err != nil || !strings.Contains(stderr, "Deleted #1") {
		t.Fatalf("delete: %v %q", err, stderr)
	}
	if _, _, err := run("get", "1"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("get after delete: %v", err)
	}

	for name, args := range map[string][]string{
		"unknown command":   {"frobnicate"},
		"missing argument":  {"get"},
		"create no name":    {"create", "-file", secret},
		"update no change":  {"update", "1"},
		"plain http remote": {"-url", "http://vault.example", "list"},
	} {
		if _, _, err := run(args...); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
