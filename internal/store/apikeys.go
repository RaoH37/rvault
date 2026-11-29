package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/RaoH37/rvault/internal/sshkey"
)

// MaxKeyNameLen bounds API key names.
const MaxKeyNameLen = 128 // runes

// ErrKeyNotFound is returned when no active API key matches.
var ErrKeyNotFound = errors.New("API key not found")

// Permission is what an API key is allowed to do.
type Permission string

// Permissions.
const (
	PermRead      Permission = "read"
	PermReadWrite Permission = "read-write"
)

// Permissions lists the valid permissions, for forms.
var Permissions = []Permission{PermRead, PermReadWrite}

// Valid reports whether p is a known permission.
func (p Permission) Valid() bool { return p == PermRead || p == PermReadWrite }

// CanWrite reports whether p allows creating, updating and deleting.
func (p Permission) CanWrite() bool { return p == PermReadWrite }

// APIKey is a public key allowed to use the API.
type APIKey struct {
	ID          int64
	Name        string
	Type        string // e.g. "ssh-ed25519"
	Fingerprint string // "SHA256:..."
	PublicKey   string // "type base64", without comment
	Comment     string
	Permission  Permission
	CreatedAt   time.Time
	LastUsedAt  time.Time // zero if never used
	RevokedAt   time.Time // zero if active
	// ExpiresAt is when the key stops being accepted; zero if it never
	// expires. An expired key stays registered until it is revoked.
	ExpiresAt time.Time
	// Corrupted is set by KeyList when the row fails its integrity check;
	// only ID, Name, Fingerprint and the timestamps are then meaningful.
	Corrupted bool
}

// Revoked reports whether the key has been revoked.
func (k *APIKey) Revoked() bool { return !k.RevokedAt.IsZero() }

// ExpiredAt reports whether the key has expired at t.
func (k *APIKey) ExpiredAt(t time.Time) bool { return !k.ExpiresAt.IsZero() && !t.Before(k.ExpiresAt) }

// Expired reports whether the key has expired now.
func (k *APIKey) Expired() bool { return k.ExpiredAt(time.Now()) }

// ParseKey returns the parsed public key.
func (k *APIKey) ParseKey() (*sshkey.Key, error) { return sshkey.Parse(k.PublicKey) }

// keyRecord is the sealed content of an api_keys row: everything that
// decides whether and how a request is authorized.
type keyRecord struct {
	Name        string     `json:"name"`
	PublicKey   string     `json:"public_key"`
	Comment     string     `json:"comment,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Permission  Permission `json:"permission"`
	CreatedAt   int64      `json:"created_at"`
	RevokedAt   int64      `json:"revoked_at,omitempty"`
	// ExpiresAt is sealed so that it cannot be extended by editing the
	// database. Records written before it existed never expire.
	ExpiresAt int64 `json:"expires_at,omitempty"`
}

func keyAAD(id int64) []byte { return []byte("apikey:" + strconv.FormatInt(id, 10)) }

// KeyAdd registers a public key (authorized_keys format) under name. A
// non-zero expiresAt, which must be in the future, is when the key stops
// being accepted (truncated to the second).
func (s *Store) KeyAdd(ctx context.Context, name, publicKey string, perm Permission, expiresAt time.Time) (*APIKey, error) {
	name = strings.TrimSpace(name)
	if err := validateKeyName(name); err != nil {
		return nil, err
	}
	if !perm.Valid() {
		return nil, &ValidationError{"permission", fmt.Sprintf("unknown permission %q", perm)}
	}
	key, err := sshkey.Parse(publicKey)
	if err != nil {
		return nil, &ValidationError{"public_key", err.Error()}
	}
	now := time.Now().Truncate(time.Second)
	expires := int64(0)
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.Truncate(time.Second)
		if !expiresAt.After(now) {
			return nil, &ValidationError{"expires_at", "must be in the future"}
		}
		expires = expiresAt.Unix()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var other string
	err = tx.QueryRowContext(ctx,
		`SELECT name FROM api_keys WHERE fingerprint = ? AND revoked_at IS NULL`, key.Fingerprint).Scan(&other)
	switch {
	case err == nil:
		return nil, &ValidationError{"public_key", fmt.Sprintf("this key is already registered as %q (revoke it to register it again)", other)}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("add API key: %w", err)
	}
	err = tx.QueryRowContext(ctx,
		`SELECT name FROM api_keys WHERE name = ? AND revoked_at IS NULL`, name).Scan(&other)
	switch {
	case err == nil:
		return nil, &ValidationError{"name", "an active key with this name already exists"}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("add API key: %w", err)
	}

	// The AAD depends on the id assigned by SQLite: insert a placeholder,
	// then write the sealed record within the same transaction.
	res, err := tx.ExecContext(ctx,
		`INSERT INTO api_keys(name, fingerprint, sealed, created_at) VALUES (?, ?, x'', ?)`,
		name, key.Fingerprint, now.Unix())
	if err != nil {
		return nil, fmt.Errorf("add API key: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	rec := keyRecord{
		Name:        name,
		PublicKey:   key.AuthorizedKey,
		Comment:     key.Comment,
		Fingerprint: key.Fingerprint,
		Permission:  perm,
		CreatedAt:   now.Unix(),
		ExpiresAt:   expires,
	}
	sealed, err := s.seal(rec, keyAAD(id))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE api_keys SET sealed = ? WHERE id = ?`, sealed, id); err != nil {
		return nil, fmt.Errorf("add API key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("add API key: %w", err)
	}
	return rec.apiKey(id, key.Type, time.Time{}), nil
}

// KeyList returns all keys, active ones first, then by name. Rows that fail
// their integrity check are returned with Corrupted set, so that they can
// still be revoked.
func (s *Store) KeyList(ctx context.Context) ([]APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, fingerprint, sealed, created_at, last_used_at, revoked_at FROM api_keys
		 ORDER BY revoked_at IS NOT NULL, name, id`)
	if err != nil {
		return nil, fmt.Errorf("list API keys: %w", err)
	}
	defer rows.Close()
	out := []APIKey{}
	for rows.Next() {
		r, err := scanKeyRow(rows)
		if err != nil {
			return nil, fmt.Errorf("list API keys: %w", err)
		}
		k, err := s.openKeyRow(r)
		if err != nil {
			k = r.corrupted()
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list API keys: %w", err)
	}
	return out, nil
}

// KeyByFingerprint returns the non-revoked key with the given fingerprint,
// which may have expired (see APIKey.Expired). It returns ErrKeyNotFound if
// there is none, and an error wrapping ErrCorrupted if the row fails its
// integrity check.
func (s *Store) KeyByFingerprint(ctx context.Context, fingerprint string) (*APIKey, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, fingerprint, sealed, created_at, last_used_at, revoked_at FROM api_keys
		 WHERE fingerprint = ? AND revoked_at IS NULL`, fingerprint)
	r, err := scanKeyRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get API key: %w", err)
	}
	k, err := s.openKeyRow(r)
	if err != nil {
		return nil, err
	}
	// The fingerprint must be the one of the sealed public key: the
	// clear-text column alone could have been edited.
	parsed, err := k.ParseKey()
	if err != nil || parsed.Fingerprint != fingerprint || k.Revoked() {
		return nil, fmt.Errorf("%w: API key %d", ErrCorrupted, k.ID)
	}
	return k, nil
}

// KeyRevoke revokes the key with the given id. Revoking an already revoked
// key is a no-op.
func (s *Store) KeyRevoke(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx,
		`SELECT id, name, fingerprint, sealed, created_at, last_used_at, revoked_at FROM api_keys WHERE id = ?`, id)
	r, err := scanKeyRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrKeyNotFound
	}
	if err != nil {
		return fmt.Errorf("revoke API key: %w", err)
	}
	var rec keyRecord
	if err := s.unseal(r.sealed, keyAAD(r.id), &rec); err != nil {
		// A corrupted row is replaced by a revoked record without key.
		rec = keyRecord{Name: r.name, Fingerprint: r.fingerprint, CreatedAt: r.createdAt}
	} else if rec.RevokedAt != 0 && r.revokedAt.Valid {
		return nil
	}
	now := time.Now().Unix()
	rec.RevokedAt = now
	sealed, err := s.seal(rec, keyAAD(id))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE api_keys SET sealed = ?, revoked_at = ? WHERE id = ?`, sealed, now, id); err != nil {
		return fmt.Errorf("revoke API key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("revoke API key: %w", err)
	}
	return nil
}

// KeySetExpiry changes the expiry of the non-revoked key with the given id,
// expired or not: a zero expiresAt removes it, otherwise it must be in the
// future (truncated to the second). It returns the updated key.
func (s *Store) KeySetExpiry(ctx context.Context, id int64, expiresAt time.Time) (*APIKey, error) {
	expires := int64(0)
	if !expiresAt.IsZero() {
		expiresAt = expiresAt.Truncate(time.Second)
		if !expiresAt.After(time.Now()) {
			return nil, &ValidationError{"expires_at", "must be in the future"}
		}
		expires = expiresAt.Unix()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx,
		`SELECT id, name, fingerprint, sealed, created_at, last_used_at, revoked_at FROM api_keys
		 WHERE id = ? AND revoked_at IS NULL`, id)
	r, err := scanKeyRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("set API key expiry: %w", err)
	}
	// The row is checked against its sealed record: a corrupted key must
	// not be re-sealed, which would make it look valid.
	rec, err := s.openKeyRecord(r)
	if err != nil {
		return nil, err
	}
	rec.ExpiresAt = expires
	sealed, err := s.seal(rec, keyAAD(id))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE api_keys SET sealed = ? WHERE id = ?`, sealed, id); err != nil {
		return nil, fmt.Errorf("set API key expiry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("set API key expiry: %w", err)
	}
	return rec.apiKey(id, rec.keyType(), r.lastUsed()), nil
}

// KeyTouch records that the key was used at t. It is informational only:
// last_used_at is not covered by the integrity check.
func (s *Store) KeyTouch(ctx context.Context, id int64, t time.Time) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET last_used_at = ? WHERE id = ? AND revoked_at IS NULL`, t.Unix(), id); err != nil {
		return fmt.Errorf("update API key usage: %w", err)
	}
	return nil
}

type keyRow struct {
	id                    int64
	name, fingerprint     string
	sealed                []byte
	createdAt             int64
	lastUsedAt, revokedAt sql.NullInt64
}

func scanKeyRow(sc interface{ Scan(...any) error }) (keyRow, error) {
	var r keyRow
	err := sc.Scan(&r.id, &r.name, &r.fingerprint, &r.sealed, &r.createdAt, &r.lastUsedAt, &r.revokedAt)
	return r, err
}

// openKeyRow decrypts the sealed record and checks that the clear-text
// columns agree with it.
func (s *Store) openKeyRow(r keyRow) (*APIKey, error) {
	rec, err := s.openKeyRecord(r)
	if err != nil {
		return nil, err
	}
	return rec.apiKey(r.id, rec.keyType(), r.lastUsed()), nil
}

// openKeyRecord returns the sealed record of r, after checking that the
// clear-text columns agree with it.
func (s *Store) openKeyRecord(r keyRow) (keyRecord, error) {
	var rec keyRecord
	if err := s.unseal(r.sealed, keyAAD(r.id), &rec); err != nil {
		return keyRecord{}, fmt.Errorf("%w: API key %d: %w", ErrCorrupted, r.id, err)
	}
	revokedCol := int64(0)
	if r.revokedAt.Valid {
		revokedCol = r.revokedAt.Int64
	}
	// A tombstone (see KeyRevoke) is revoked, has no key and no permission.
	tombstone := rec.RevokedAt != 0 && rec.PublicKey == "" && rec.Permission == ""
	if rec.Name != r.name || rec.Fingerprint != r.fingerprint || rec.RevokedAt != revokedCol ||
		rec.CreatedAt != r.createdAt || !(rec.Permission.Valid() || tombstone) {
		return keyRecord{}, fmt.Errorf("%w: API key %d does not match its sealed record", ErrCorrupted, r.id)
	}
	return rec, nil
}

// keyType returns the key type, e.g. "ssh-ed25519".
func (rec keyRecord) keyType() string {
	t, _, _ := strings.Cut(rec.PublicKey, " ")
	return t
}

// lastUsed returns the last use of the key, zero if never used.
func (r keyRow) lastUsed() time.Time {
	if !r.lastUsedAt.Valid {
		return time.Time{}
	}
	return time.Unix(r.lastUsedAt.Int64, 0)
}

func (r keyRow) corrupted() *APIKey {
	k := &APIKey{ID: r.id, Name: r.name, Fingerprint: r.fingerprint, CreatedAt: time.Unix(r.createdAt, 0), Corrupted: true}
	if r.lastUsedAt.Valid {
		k.LastUsedAt = time.Unix(r.lastUsedAt.Int64, 0)
	}
	if r.revokedAt.Valid {
		k.RevokedAt = time.Unix(r.revokedAt.Int64, 0)
	}
	return k
}

func (rec keyRecord) apiKey(id int64, keyType string, lastUsed time.Time) *APIKey {
	k := &APIKey{
		ID:          id,
		Name:        rec.Name,
		Type:        keyType,
		Fingerprint: rec.Fingerprint,
		PublicKey:   rec.PublicKey,
		Comment:     rec.Comment,
		Permission:  rec.Permission,
		CreatedAt:   time.Unix(rec.CreatedAt, 0),
		LastUsedAt:  lastUsed,
	}
	if rec.RevokedAt != 0 {
		k.RevokedAt = time.Unix(rec.RevokedAt, 0)
	}
	if rec.ExpiresAt != 0 {
		k.ExpiresAt = time.Unix(rec.ExpiresAt, 0)
	}
	return k
}

func validateKeyName(name string) error {
	switch {
	case name == "":
		return &ValidationError{"name", "is required"}
	case !utf8.ValidString(name):
		return &ValidationError{"name", "must be valid UTF-8"}
	case utf8.RuneCountInString(name) > MaxKeyNameLen:
		return &ValidationError{"name", fmt.Sprintf("must be at most %d characters", MaxKeyNameLen)}
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return &ValidationError{"name", "must not contain control characters"}
	}
	return nil
}
