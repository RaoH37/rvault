// Package apisig defines how API requests are signed: the canonical string
// covered by the signature and the Authorization header that carries it.
// It is shared by the server and the client.
//
// A request is signed with an SSH key (SSHSIG format, namespace Namespace)
// over:
//
//	credentials-sig-v1
//	<METHOD>
//	<request URI: path and query, as sent>
//	<host: lowercase, without port>
//	<ts: Unix time, seconds>
//	<nonce>
//	<keyid: SHA-256 fingerprint of the public key>
//	sha-256=:<base64 SHA-256 of the body, empty for GET/DELETE>:
//
// lines separated by "\n", without trailing newline. The signature is sent
// as:
//
//	Authorization: Signature keyid="SHA256:...", ts="...", nonce="...", sig="<base64>"
package apisig

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/credentials/internal/sshkey"
)

const (
	// Namespace is the SSHSIG namespace of API signatures: a signature made
	// for another purpose (git commits, files...) is never valid here.
	Namespace = "credentials-api"
	// Scheme is the Authorization scheme.
	Scheme = "Signature"
	// MaxSkew is the accepted difference between ts and the server clock.
	MaxSkew = 60 * time.Second

	version     = "credentials-sig-v1"
	minNonceLen = 16
	maxNonceLen = 128
	maxHeader   = 4096
)

// Params are the parameters of the Authorization header.
type Params struct {
	KeyID     string
	Timestamp int64
	Nonce     string
	Signature []byte // binary SSHSIG blob
}

// Canonical returns the string to sign.
func Canonical(method, requestURI, host string, p Params, bodyDigest string) string {
	return strings.Join([]string{
		version,
		strings.ToUpper(method),
		requestURI,
		NormalizeHost(host),
		strconv.FormatInt(p.Timestamp, 10),
		p.Nonce,
		p.KeyID,
		bodyDigest,
	}, "\n")
}

// Digest returns the body digest in the Content-Digest format of RFC 9530:
// sha-256=:<base64>:.
func Digest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// NormalizeHost lowercases host and strips the port, brackets and trailing
// dot: proxies commonly rewrite the port, so it is not part of the
// signature.
func NormalizeHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	return strings.ToLower(host)
}

// NewNonce returns a random nonce.
func NewNonce() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Format returns the Authorization header value.
func Format(p Params) string {
	return fmt.Sprintf(`%s keyid="%s", ts="%d", nonce="%s", sig="%s"`,
		Scheme, p.KeyID, p.Timestamp, p.Nonce, base64.StdEncoding.EncodeToString(p.Signature))
}

// Parse parses an Authorization header value. It is strict: every parameter
// is required, quoted, and appears once; unknown parameters are refused.
func Parse(header string) (Params, error) {
	var p Params
	if len(header) > maxHeader {
		return p, errors.New("authorization header too long")
	}
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, Scheme) {
		return p, fmt.Errorf("authorization scheme must be %q", Scheme)
	}
	seen := map[string]bool{}
	for _, field := range strings.Split(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
		if !ok || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return p, fmt.Errorf("malformed authorization parameter %q", field)
		}
		v = v[1 : len(v)-1]
		if strings.ContainsAny(v, `"\`) {
			return p, fmt.Errorf("malformed authorization parameter %q", k)
		}
		k = strings.ToLower(k)
		if seen[k] {
			return p, fmt.Errorf("duplicate authorization parameter %q", k)
		}
		seen[k] = true
		switch k {
		case "keyid":
			if !strings.HasPrefix(v, "SHA256:") || len(v) > 64 {
				return p, errors.New("keyid must be a SHA256 key fingerprint")
			}
			p.KeyID = v
		case "ts":
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil || ts <= 0 {
				return p, errors.New("ts must be a Unix time in seconds")
			}
			p.Timestamp = ts
		case "nonce":
			if !validNonce(v) {
				return p, fmt.Errorf("nonce must be %d to %d characters [A-Za-z0-9_-]", minNonceLen, maxNonceLen)
			}
			p.Nonce = v
		case "sig":
			sig, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(sig) == 0 {
				return p, errors.New("sig must be base64")
			}
			p.Signature = sig
		default:
			return p, fmt.Errorf("unknown authorization parameter %q", k)
		}
	}
	for _, k := range []string{"keyid", "ts", "nonce", "sig"} {
		if !seen[k] {
			return p, fmt.Errorf("missing authorization parameter %q", k)
		}
	}
	return p, nil
}

func validNonce(s string) bool {
	if len(s) < minNonceLen || len(s) > maxNonceLen {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// SignRequest signs a request with signer (a key file or ssh-agent) and
// returns the Authorization header value.
func SignRequest(signer ssh.Signer, method, requestURI, host string, body []byte, now time.Time) (string, error) {
	nonce, err := NewNonce()
	if err != nil {
		return "", err
	}
	p := Params{
		KeyID:     ssh.FingerprintSHA256(signer.PublicKey()),
		Timestamp: now.Unix(),
		Nonce:     nonce,
	}
	msg := Canonical(method, requestURI, host, p, Digest(body))
	if p.Signature, err = sshkey.Sign(signer, Namespace, []byte(msg)); err != nil {
		return "", err
	}
	return Format(p), nil
}
