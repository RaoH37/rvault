// Package sshkey parses the OpenSSH public keys allowed to authenticate API
// clients.
package sshkey

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MaxLineLen bounds the size of an authorized_keys line.
const MaxLineLen = 8 << 10

// AllowedTypes lists the accepted key algorithms. RSA, DSA and ECDSA keys are
// refused: Ed25519 is fast, has no parameter pitfalls and fixed-size keys.
var AllowedTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519}

// Key is a parsed public key.
type Key struct {
	// Type is the key algorithm, e.g. "ssh-ed25519".
	Type string
	// Fingerprint is the OpenSSH SHA-256 fingerprint ("SHA256:...").
	Fingerprint string
	// AuthorizedKey is the canonical "type base64" form, without comment.
	AuthorizedKey string
	// Comment is the optional comment that followed the key.
	Comment string

	pub ssh.PublicKey
}

// PublicKey returns the underlying key.
func (k *Key) PublicKey() ssh.PublicKey { return k.pub }

// Parse parses a single public key in authorized_keys format
// ("ssh-ed25519 AAAA... comment"). Options (command=, from=...) are refused:
// they would suggest restrictions that this program does not enforce.
func Parse(line string) (*Key, error) {
	line = strings.TrimSpace(line)
	switch {
	case line == "":
		return nil, errors.New("public key is empty")
	case len(line) > MaxLineLen:
		return nil, fmt.Errorf("public key is longer than %d bytes", MaxLineLen)
	case strings.ContainsAny(line, "\r\n"):
		return nil, errors.New("expected a single public key on one line")
	}
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, errors.New("not a valid OpenSSH public key (expected e.g. \"ssh-ed25519 AAAA... comment\")")
	}
	if len(options) > 0 {
		return nil, errors.New("authorized_keys options are not supported")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("expected a single public key")
	}
	if !allowed(pub.Type()) {
		return nil, fmt.Errorf("key type %q is not supported (use %s)", pub.Type(), strings.Join(AllowedTypes, " or "))
	}
	return &Key{
		Type:          pub.Type(),
		Fingerprint:   ssh.FingerprintSHA256(pub),
		AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Comment:       strings.TrimSpace(comment),
		pub:           pub,
	}, nil
}

func allowed(t string) bool {
	for _, a := range AllowedTypes {
		if t == a {
			return true
		}
	}
	return false
}
