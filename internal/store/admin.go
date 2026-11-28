package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/RaoH37/credentials/internal/vault"
)

// Admin account limits.
const (
	// DefaultAdminLogin is the login of the bootstrap account, whose
	// password is the database passphrase.
	DefaultAdminLogin   = "admin"
	MaxAdminLoginLen    = 64   // runes
	MinAdminPasswordLen = 12   // runes
	MaxAdminPasswordLen = 1024 // bytes: bounds the Argon2 input
)

// ErrBadLogin is returned when the admin login or password is wrong. It does
// not tell which one.
var ErrBadLogin = errors.New("invalid login or password")

// adminAAD binds the sealed admin record to its table.
const adminAAD = "admin"

// adminRecord is the sealed content of the admin row.
type adminRecord struct {
	Login        string `json:"login"`
	PasswordHash string `json:"password_hash"`
}

// AdminLogin returns the admin login, and bootstrap = true while no admin
// password has been set (login "admin", password = database passphrase).
func (s *Store) AdminLogin(ctx context.Context) (login string, bootstrap bool, err error) {
	rec, err := s.adminRecord(ctx)
	if err != nil {
		return "", false, err
	}
	if rec == nil {
		return DefaultAdminLogin, true, nil
	}
	return rec.Login, false, nil
}

// AdminVerify checks the admin credentials. While no admin password has been
// set, it accepts DefaultAdminLogin with the database passphrase and returns
// bootstrap = true: the caller must then require a new password. It returns
// ErrBadLogin on mismatch. The expensive password check always runs, so that
// response times do not reveal whether the login was right.
func (s *Store) AdminVerify(ctx context.Context, login string, password []byte) (bootstrap bool, err error) {
	if len(password) == 0 || len(password) > MaxAdminPasswordLen {
		return false, ErrBadLogin
	}
	rec, err := s.adminRecord(ctx)
	if err != nil {
		return false, err
	}
	var passwordOK bool
	wantLogin := DefaultAdminLogin
	if rec == nil {
		switch err := s.VerifyPassphrase(ctx, password); {
		case err == nil:
			passwordOK = true
		case !errors.Is(err, ErrWrongPassphrase):
			return false, err
		}
	} else {
		wantLogin = rec.Login
		if passwordOK, err = vault.VerifyPassword(password, rec.PasswordHash); err != nil {
			return false, fmt.Errorf("verify admin password: %w", err)
		}
	}
	loginOK := subtle.ConstantTimeCompare([]byte(login), []byte(wantLogin)) == 1
	if !loginOK || !passwordOK {
		return false, ErrBadLogin
	}
	return rec == nil, nil
}

// AdminSet sets the admin login and password. The password must differ from
// the database passphrase. Checking the current credentials is the caller's
// responsibility.
func (s *Store) AdminSet(ctx context.Context, login string, password []byte) error {
	login = strings.TrimSpace(login)
	if err := validateAdminLogin(login); err != nil {
		return err
	}
	switch {
	case !utf8.Valid(password):
		return &ValidationError{"password", "must be valid UTF-8"}
	case utf8.RuneCount(password) < MinAdminPasswordLen:
		return &ValidationError{"password", fmt.Sprintf("must be at least %d characters", MinAdminPasswordLen)}
	case len(password) > MaxAdminPasswordLen:
		return &ValidationError{"password", fmt.Sprintf("must be at most %d bytes", MaxAdminPasswordLen)}
	}
	switch err := s.VerifyPassphrase(ctx, password); {
	case err == nil:
		return &ValidationError{"password", "must differ from the database passphrase"}
	case !errors.Is(err, ErrWrongPassphrase):
		return err
	}

	hash, err := vault.HashPassword(password, s.kdf)
	if err != nil {
		return err
	}
	sealed, err := s.seal(adminRecord{Login: login, PasswordHash: hash}, []byte(adminAAD))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO admin(id, sealed, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET sealed = excluded.sealed, updated_at = excluded.updated_at`,
		sealed, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("write admin account: %w", err)
	}
	return nil
}

// AdminReset removes the admin password: the bootstrap credentials
// (DefaultAdminLogin and the database passphrase) apply again.
func (s *Store) AdminReset(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM admin`); err != nil {
		return fmt.Errorf("reset admin account: %w", err)
	}
	return nil
}

// adminRecord returns the sealed admin record, or nil if none is set.
func (s *Store) adminRecord(ctx context.Context) (*adminRecord, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT sealed FROM admin WHERE id = 1`).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read admin account: %w", err)
	}
	var rec adminRecord
	if err := s.unseal(sealed, []byte(adminAAD), &rec); err != nil {
		return nil, fmt.Errorf("%w: admin account: %w", ErrCorrupted, err)
	}
	if rec.Login == "" || rec.PasswordHash == "" {
		return nil, fmt.Errorf("%w: admin account is incomplete", ErrCorrupted)
	}
	return &rec, nil
}

func validateAdminLogin(login string) error {
	switch {
	case login == "":
		return &ValidationError{"login", "is required"}
	case !utf8.ValidString(login):
		return &ValidationError{"login", "must be valid UTF-8"}
	case utf8.RuneCountInString(login) > MaxAdminLoginLen:
		return &ValidationError{"login", fmt.Sprintf("must be at most %d characters", MaxAdminLoginLen)}
	case strings.IndexFunc(login, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0:
		return &ValidationError{"login", "must not contain spaces or control characters"}
	}
	return nil
}

// seal encrypts the JSON encoding of v with the vault key.
func (s *Store) seal(v any, aad []byte) ([]byte, error) {
	pt, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	return s.cipher.Load().Encrypt(pt, aad)
}

// unseal reverses seal.
func (s *Store) unseal(blob, aad []byte, v any) error {
	pt, err := s.cipher.Load().Decrypt(blob, aad)
	if err != nil {
		return err
	}
	defer clear(pt)
	return json.Unmarshal(pt, v)
}
