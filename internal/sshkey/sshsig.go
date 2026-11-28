package sshkey

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/ssh"
)

// SSHSIG signatures, as produced by "ssh-keygen -Y sign" (see PROTOCOL.sshsig
// in the OpenSSH sources).

const (
	sigMagic   = "SSHSIG"
	sigVersion = 1
	// MaxSignatureLen bounds a binary SSHSIG blob.
	MaxSignatureLen = 2048
)

// ErrBadSignature is returned when a signature does not verify.
var ErrBadSignature = errors.New("invalid signature")

// sigBlob is the binary SSHSIG format, after the 6-byte magic.
type sigBlob struct {
	Version       uint32
	PublicKey     []byte
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Signature     []byte
}

// signedData is what the key actually signs, after the 6-byte magic.
type signedData struct {
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Hash          []byte
}

func newHash(alg string) (hash.Hash, error) {
	switch alg {
	case "sha512":
		return sha512.New(), nil
	case "sha256":
		return sha256.New(), nil
	}
	return nil, fmt.Errorf("unsupported signature hash %q", alg)
}

func toSign(namespace, alg string, message []byte) ([]byte, error) {
	h, err := newHash(alg)
	if err != nil {
		return nil, err
	}
	h.Write(message)
	return append([]byte(sigMagic), ssh.Marshal(signedData{
		Namespace:     namespace,
		HashAlgorithm: alg,
		Hash:          h.Sum(nil),
	})...), nil
}

// Sign returns the binary SSHSIG signature of message (SHA-512), for the
// given namespace. signer may be backed by ssh-agent.
func Sign(signer ssh.Signer, namespace string, message []byte) ([]byte, error) {
	if namespace == "" {
		return nil, errors.New("empty signature namespace")
	}
	data, err := toSign(namespace, "sha512", message)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return append([]byte(sigMagic), ssh.Marshal(sigBlob{
		Version:       sigVersion,
		PublicKey:     signer.PublicKey().Marshal(),
		Namespace:     namespace,
		HashAlgorithm: "sha512",
		Signature:     ssh.Marshal(sig),
	})...), nil
}

// Verify checks that blob is a valid SSHSIG signature of message by pub, in
// the given namespace. The key embedded in the signature must be pub itself.
func Verify(pub ssh.PublicKey, namespace string, message, blob []byte) error {
	if len(blob) > MaxSignatureLen || !bytes.HasPrefix(blob, []byte(sigMagic)) {
		return ErrBadSignature
	}
	var sb sigBlob
	if err := ssh.Unmarshal(blob[len(sigMagic):], &sb); err != nil {
		return ErrBadSignature
	}
	if sb.Version != sigVersion || sb.Namespace != namespace || namespace == "" {
		return ErrBadSignature
	}
	if !bytes.Equal(sb.PublicKey, pub.Marshal()) {
		return ErrBadSignature
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(sb.Signature, &sig); err != nil {
		return ErrBadSignature
	}
	// The signature algorithm must be the key's own (no downgrade).
	if sig.Format != pub.Type() {
		return ErrBadSignature
	}
	data, err := toSign(namespace, sb.HashAlgorithm, message)
	if err != nil {
		return ErrBadSignature
	}
	if err := pub.Verify(data, &sig); err != nil {
		return ErrBadSignature
	}
	return nil
}
