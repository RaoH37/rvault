package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func copyLegacy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "legacy.db")
	if err := os.WriteFile(path, []byte(readAll(t, filepath.Join("testdata", "legacy.db"))), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func metaValue(t *testing.T, db *sql.DB, key string) (string, bool) {
	t.Helper()
	var v []byte
	err := db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(v), true
}

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestMigrationFromLegacy(t *testing.T) {
	ctx := context.Background()
	path := copyLegacy(t)

	// A wrong passphrase must leave the database untouched.
	if _, err := Open(ctx, path, []byte("wrong"), fastKDF); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("got %v, want ErrWrongPassphrase", err)
	}
	if _, ok := metaValue(t, rawDB(t, path), metaSchemaVersion); ok {
		t.Fatal("database migrated despite a wrong passphrase")
	}

	s, err := Open(ctx, path, []byte("legacy-passphrase"), fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := metaValue(t, s.db, metaSchemaVersion); v != "2" {
		t.Fatalf("schema version = %q, want 2", v)
	}
	if login, bootstrap, err := s.AdminLogin(ctx); err != nil || !bootstrap || login != DefaultAdminLogin {
		t.Fatalf("AdminLogin = %q %v %v", login, bootstrap, err)
	}
	if keys, err := s.KeyList(ctx); err != nil || len(keys) != 0 {
		t.Fatalf("KeyList = %v %v", keys, err)
	}
	// Existing credentials are untouched.
	if c, err := s.GetByName(ctx, "legacy-service"); err != nil || c.Content != `{"user":"alice","password":"s3cr3t"}` {
		t.Fatalf("legacy credential: %v %+v", err, c)
	}
	s.Close()

	// Reopening a migrated database is a no-op.
	s = openTestPass(t, path, "legacy-passphrase")
	if v, _ := metaValue(t, s.db, metaSchemaVersion); v != "2" {
		t.Fatalf("schema version after reopen = %q", v)
	}
}

func TestNewerSchemaRefused(t *testing.T) {
	ctx := context.Background()
	s, path := newTestStore(t)
	if _, err := s.db.Exec(`UPDATE meta SET value = '99' WHERE key = ?`, metaSchemaVersion); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(ctx, path, []byte(testPass), fastKDF); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("got %v, want ErrNewerSchema", err)
	}
}

func openTestPass(t *testing.T, path, pass string) *Store {
	t.Helper()
	s, err := Open(context.Background(), path, []byte(pass), fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestVerifyPassphrase(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	if err := s.VerifyPassphrase(ctx, []byte(testPass)); err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
	for _, p := range []string{"", "wrong", testPass + " "} {
		if err := s.VerifyPassphrase(ctx, []byte(p)); !errors.Is(err, ErrWrongPassphrase) {
			t.Fatalf("%q: got %v, want ErrWrongPassphrase", p, err)
		}
	}
}

func TestAdminAccount(t *testing.T) {
	ctx := context.Background()
	s, path := newTestStore(t)

	// Bootstrap: "admin" + database passphrase.
	if bootstrap, err := s.AdminVerify(ctx, "admin", []byte(testPass)); err != nil || !bootstrap {
		t.Fatalf("bootstrap login: %v %v", bootstrap, err)
	}
	for _, c := range []struct{ login, pass string }{
		{"Admin", testPass}, {"admin", "wrong"}, {"root", testPass}, {"admin", ""},
	} {
		if _, err := s.AdminVerify(ctx, c.login, []byte(c.pass)); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("%q/%q: got %v, want ErrBadLogin", c.login, c.pass, err)
		}
	}

	// Invalid new credentials.
	for name, c := range map[string]struct{ login, pass string }{
		"same as passphrase": {"admin", testPass},
		"too short":          {"admin", "short"},
		"empty login":        {" ", "a long enough password"},
		"login with space":   {"my admin", "a long enough password"},
		"login too long":     {strings.Repeat("a", MaxAdminLoginLen+1), "a long enough password"},
		"password too long":  {"admin", strings.Repeat("a", MaxAdminPasswordLen+1)},
		"invalid utf-8":      {"admin", "a long enough password\xff"},
	} {
		var ve *ValidationError
		if err := s.AdminSet(ctx, c.login, []byte(c.pass)); !errors.As(err, &ve) {
			t.Fatalf("%s: got %v, want a ValidationError", name, err)
		}
	}

	if err := s.AdminSet(ctx, " maxime ", []byte("a long enough password")); err != nil {
		t.Fatal(err)
	}
	if login, bootstrap, err := s.AdminLogin(ctx); err != nil || bootstrap || login != "maxime" {
		t.Fatalf("AdminLogin = %q %v %v", login, bootstrap, err)
	}
	if bootstrap, err := s.AdminVerify(ctx, "maxime", []byte("a long enough password")); err != nil || bootstrap {
		t.Fatalf("new login: %v %v", bootstrap, err)
	}
	// The bootstrap credentials no longer work.
	for _, login := range []string{"admin", "maxime"} {
		if _, err := s.AdminVerify(ctx, login, []byte(testPass)); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("%s + passphrase after setup: got %v", login, err)
		}
	}

	// The account survives a reopen and a rekey.
	s.Close()
	s = openTestPass(t, path, testPass)
	var ve *ValidationError
	if _, err := s.Rekey(ctx, []byte("a long enough password"), fastKDF); !errors.As(err, &ve) {
		t.Fatalf("rekey to the admin password: got %v, want a ValidationError", err)
	}
	if _, err := s.Rekey(ctx, []byte("another database passphrase"), fastKDF); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdminVerify(ctx, "maxime", []byte("a long enough password")); err != nil {
		t.Fatalf("after rekey: %v", err)
	}

	// Reset restores the bootstrap credentials, with the current passphrase.
	if err := s.AdminReset(ctx); err != nil {
		t.Fatal(err)
	}
	if bootstrap, err := s.AdminVerify(ctx, "admin", []byte("another database passphrase")); err != nil || !bootstrap {
		t.Fatalf("after reset: %v %v", bootstrap, err)
	}
}

func TestAdminTampering(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	if err := s.AdminSet(ctx, "maxime", []byte("a long enough password")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE admin SET sealed = substr(sealed, 1, 20) || x'00' || substr(sealed, 22)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdminVerify(ctx, "maxime", []byte("a long enough password")); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("got %v, want ErrCorrupted", err)
	}
}

func newKeyLine(t *testing.T, comment string) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, ssh.FingerprintSHA256(sp)
}

func TestAPIKeyExpiry(t *testing.T) {
	ctx := context.Background()
	s, path := newTestStore(t)

	var ve *ValidationError
	past, _ := newKeyLine(t, "")
	if _, err := s.KeyAdd(ctx, "past", past, PermRead, time.Now().Add(-time.Minute)); !errors.As(err, &ve) || ve.Field != "expires_at" {
		t.Fatalf("expiry in the past: %v", err)
	}

	line, fp := newKeyLine(t, "")
	expires := time.Now().Add(time.Hour).Round(0)
	k, err := s.KeyAdd(ctx, "temp", line, PermRead, expires)
	if err != nil {
		t.Fatal(err)
	}
	want := expires.Truncate(time.Second)
	if !k.ExpiresAt.Equal(want) || k.Expired() || !k.ExpiredAt(want) || k.ExpiredAt(want.Add(-time.Second)) {
		t.Fatalf("new key: expires %v, want %v", k.ExpiresAt, want)
	}
	never, neverFP := newKeyLine(t, "")
	if _, err := s.KeyAdd(ctx, "never", never, PermRead, time.Time{}); err != nil {
		t.Fatal(err)
	}

	// The expiry is sealed and survives a reopen and a rekey.
	s.Close()
	s = openTestPass(t, path, testPass)
	if _, err := s.Rekey(ctx, []byte("another database passphrase"), fastKDF); err != nil {
		t.Fatal(err)
	}
	got, err := s.KeyByFingerprint(ctx, fp)
	if err != nil || !got.ExpiresAt.Equal(want) {
		t.Fatalf("after rekey: %v %+v", err, got)
	}
	got, err = s.KeyByFingerprint(ctx, neverFP)
	if err != nil || !got.ExpiresAt.IsZero() || got.ExpiredAt(time.Unix(1<<40, 0)) {
		t.Fatalf("key without expiry: %v %+v", err, got)
	}

	// The expiry can be changed, then removed.
	later := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	if got, err := s.KeySetExpiry(ctx, k.ID, later); err != nil || !got.ExpiresAt.Equal(later) || got.Name != "temp" || got.Permission != PermRead {
		t.Fatalf("set expiry: %v %+v", err, got)
	}
	if got, err := s.KeyByFingerprint(ctx, fp); err != nil || !got.ExpiresAt.Equal(later) {
		t.Fatalf("after set expiry: %v %+v", err, got)
	}
	if _, err := s.KeySetExpiry(ctx, k.ID, time.Now().Add(-time.Second)); !errors.As(err, &ve) {
		t.Fatalf("set expiry in the past: %v", err)
	}
	if _, err := s.KeySetExpiry(ctx, 999, later); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("set expiry of unknown key: %v", err)
	}
	if got, err := s.KeySetExpiry(ctx, k.ID, time.Time{}); err != nil || !got.ExpiresAt.IsZero() {
		t.Fatalf("remove expiry: %v %+v", err, got)
	}
	if got, err := s.KeyByFingerprint(ctx, fp); err != nil || !got.ExpiresAt.IsZero() {
		t.Fatalf("after remove expiry: %v %+v", err, got)
	}
	if _, err := s.KeySetExpiry(ctx, k.ID, later); err != nil {
		t.Fatal(err)
	}
	want = later

	// An expired key is still registered (it must be revoked to be added
	// again), and revoking keeps its expiry.
	if err := s.KeyRevoke(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	list, err := s.KeyList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range list {
		if l.ID == k.ID && (!l.Revoked() || !l.ExpiresAt.Equal(want)) {
			t.Fatalf("revoked key: %+v", l)
		}
	}
	if _, err := s.KeySetExpiry(ctx, k.ID, later); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("set expiry of a revoked key: %v", err)
	}
}

func TestAPIKeys(t *testing.T) {
	ctx := context.Background()
	s, path := newTestStore(t)
	line, fp := newKeyLine(t, "ci@runner")

	k, err := s.KeyAdd(ctx, " ci ", line, PermRead, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if k.Name != "ci" || k.Fingerprint != fp || k.Comment != "ci@runner" || k.Type != "ssh-ed25519" ||
		k.Permission != PermRead || k.Revoked() || k.CreatedAt.IsZero() {
		t.Fatalf("unexpected key: %+v", k)
	}

	other, otherFP := newKeyLine(t, "")
	for name, c := range map[string]struct {
		name, key string
		perm      Permission
	}{
		"same key":        {"ci2", line, PermRead},
		"same name":       {"ci", other, PermRead},
		"bad permission":  {"x", other, "admin"},
		"bad key":         {"x", "ssh-ed25519 AAAA", PermRead},
		"empty name":      {"  ", other, PermRead},
		"control in name": {"a\tb", other, PermRead},
	} {
		var ve *ValidationError
		if _, err := s.KeyAdd(ctx, c.name, c.key, c.perm, time.Time{}); !errors.As(err, &ve) {
			t.Fatalf("%s: got %v, want a ValidationError", name, err)
		}
	}
	k2, err := s.KeyAdd(ctx, "deploy", other, PermReadWrite, time.Time{})
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.KeyByFingerprint(ctx, fp)
	if err != nil || got.ID != k.ID || got.PublicKey != strings.TrimSuffix(line, " ci@runner") || got.Permission != PermRead {
		t.Fatalf("KeyByFingerprint: %v %+v", err, got)
	}
	if _, err := s.KeyByFingerprint(ctx, "SHA256:unknown"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("unknown fingerprint: %v", err)
	}

	used := time.Unix(1_700_000_000, 0)
	if err := s.KeyTouch(ctx, k.ID, used); err != nil {
		t.Fatal(err)
	}

	if err := s.KeyRevoke(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.KeyRevoke(ctx, k.ID); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if err := s.KeyRevoke(ctx, 999); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("revoke unknown: %v", err)
	}
	if _, err := s.KeyByFingerprint(ctx, fp); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("revoked key still found: %v", err)
	}

	// A revoked key (and its name) can be registered again.
	k3, err := s.KeyAdd(ctx, "ci", line, PermReadWrite, time.Time{})
	if err != nil {
		t.Fatalf("re-add after revoke: %v", err)
	}

	// Survives a reopen and a rekey.
	s.Close()
	s = openTestPass(t, path, testPass)
	if _, err := s.Rekey(ctx, []byte("another database passphrase"), fastKDF); err != nil {
		t.Fatal(err)
	}
	list, err := s.KeyList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].ID != k3.ID || list[1].ID != k2.ID || list[2].ID != k.ID {
		t.Fatalf("KeyList order: %+v", list)
	}
	if !list[2].Revoked() || !list[2].LastUsedAt.Equal(used) || list[2].Corrupted {
		t.Fatalf("revoked key: %+v", list[2])
	}
	if got, err := s.KeyByFingerprint(ctx, otherFP); err != nil || got.ID != k2.ID || !got.Permission.CanWrite() {
		t.Fatalf("after rekey: %v %+v", err, got)
	}
}

func TestAPIKeyTampering(t *testing.T) {
	ctx := context.Background()

	t.Run("un-revoke via clear-text column", func(t *testing.T) {
		s, _ := newTestStore(t)
		line, fp := newKeyLine(t, "")
		k, err := s.KeyAdd(ctx, "a", line, PermRead, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.KeyRevoke(ctx, k.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE api_keys SET revoked_at = NULL`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.KeyByFingerprint(ctx, fp); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("got %v, want ErrCorrupted", err)
		}
	})

	t.Run("fingerprint column points to another key", func(t *testing.T) {
		s, _ := newTestStore(t)
		line, _ := newKeyLine(t, "")
		_, attackerFP := newKeyLine(t, "")
		if _, err := s.KeyAdd(ctx, "a", line, PermReadWrite, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE api_keys SET fingerprint = ?`, attackerFP); err != nil {
			t.Fatal(err)
		}
		if _, err := s.KeyByFingerprint(ctx, attackerFP); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("got %v, want ErrCorrupted", err)
		}
	})

	t.Run("sealed records swapped between rows", func(t *testing.T) {
		s, _ := newTestStore(t)
		readLine, readFP := newKeyLine(t, "")
		writeLine, _ := newKeyLine(t, "")
		if _, err := s.KeyAdd(ctx, "reader", readLine, PermRead, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.KeyAdd(ctx, "writer", writeLine, PermReadWrite, time.Time{}); err != nil {
			t.Fatal(err)
		}
		// Give the reader the writer's sealed record (and thus permission).
		if _, err := s.db.Exec(`UPDATE api_keys SET sealed = (SELECT sealed FROM api_keys WHERE name = 'writer')
			WHERE name = 'reader'`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.KeyByFingerprint(ctx, readFP); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("got %v, want ErrCorrupted", err)
		}
		// The corrupted row is listed, flagged, and can still be revoked.
		list, err := s.KeyList(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var corrupted *APIKey
		for i := range list {
			if list[i].Name == "reader" {
				corrupted = &list[i]
			}
		}
		if corrupted == nil || !corrupted.Corrupted {
			t.Fatalf("corrupted row not flagged: %+v", list)
		}
		if err := s.KeyRevoke(ctx, corrupted.ID); err != nil {
			t.Fatal(err)
		}
		list, err = s.KeyList(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range list {
			if k.ID == corrupted.ID && (!k.Revoked() || k.Corrupted || k.PublicKey != "") {
				t.Fatalf("after revoke: %+v", k)
			}
		}
	})
}
