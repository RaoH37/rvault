package vault

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// ErrMalformedHash is returned when a stored password hash cannot be parsed.
var ErrMalformedHash = errors.New("vault: malformed password hash")

var b64 = base64.RawStdEncoding

// HashPassword returns an Argon2id hash of password in the PHC string format:
// $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>.
func HashPassword(password []byte, p KDFParams) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	salt, err := NewSalt()
	if err != nil {
		return "", err
	}
	key := DeriveKey(password, salt, p)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword reports whether password matches encoded, a hash returned
// by HashPassword. The comparison is constant-time.
func VerifyPassword(password []byte, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, ErrMalformedHash
	}
	var p KDFParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return false, ErrMalformedHash
	}
	// Bound the cost: a tampered hash must not exhaust memory.
	if err := p.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", ErrMalformedHash, err)
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) != SaltLen {
		return false, ErrMalformedHash
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) != KeyLen {
		return false, ErrMalformedHash
	}
	got := DeriveKey(password, salt, p)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
