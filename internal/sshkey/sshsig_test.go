package sshkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv
}

func TestSignVerify(t *testing.T) {
	signer, _ := newSigner(t)
	other, _ := newSigner(t)
	msg := []byte("GET /credentials")
	blob, err := Sign(signer, "credentials-api", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signer.PublicKey(), "credentials-api", msg, blob); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 1
	otherBlob, err := Sign(other, "credentials-api", msg)
	if err != nil {
		t.Fatal(err)
	}
	gitBlob, err := Sign(signer, "git", msg)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		pub       ssh.PublicKey
		namespace string
		msg, blob []byte
	}{
		"other message":     {signer.PublicKey(), "credentials-api", []byte("GET /credentials/1"), blob},
		"other namespace":   {signer.PublicKey(), "credentials-api", msg, gitBlob},
		"empty namespace":   {signer.PublicKey(), "", msg, blob},
		"other key":         {other.PublicKey(), "credentials-api", msg, blob},
		"signed by another": {signer.PublicKey(), "credentials-api", msg, otherBlob},
		"tampered":          {signer.PublicKey(), "credentials-api", msg, tampered},
		"truncated":         {signer.PublicKey(), "credentials-api", msg, blob[:len(blob)/2]},
		"garbage":           {signer.PublicKey(), "credentials-api", msg, []byte("SSHSIGgarbage")},
		"empty":             {signer.PublicKey(), "credentials-api", msg, nil},
	} {
		if err := Verify(c.pub, c.namespace, c.msg, c.blob); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// writeKeyPair writes an OpenSSH private key and its public key for
// ssh-keygen.
func writeKeyPair(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(sp), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func armor(blob []byte) string {
	return "-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(blob) + "\n-----END SSH SIGNATURE-----\n"
}

func dearmor(t *testing.T, s string) []byte {
	t.Helper()
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "-----BEGIN SSH SIGNATURE-----")
	s = strings.TrimSuffix(s, "-----END SSH SIGNATURE-----")
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestInteropSSHKeygen checks the format against OpenSSH in both directions.
func TestInteropSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	signer, priv := newSigner(t)
	keyPath := writeKeyPair(t, priv)
	dir := filepath.Dir(keyPath)
	msg := []byte("credentials-sig-v1\nGET\n/credentials\nlocalhost")
	msgPath := filepath.Join(dir, "msg")
	if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
		t.Fatal(err)
	}

	// ssh-keygen signs, we verify.
	out, err := exec.Command("ssh-keygen", "-Y", "sign", "-q", "-f", keyPath, "-n", "credentials-api", msgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v: %s", err, out)
	}
	sig, err := os.ReadFile(msgPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signer.PublicKey(), "credentials-api", msg, dearmor(t, string(sig))); err != nil {
		t.Fatalf("signature from ssh-keygen rejected: %v", err)
	}

	// We sign, ssh-keygen verifies.
	blob, err := Sign(signer, "credentials-api", msg)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "ours.sig")
	if err := os.WriteFile(sigPath, []byte(armor(blob)), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signers, append([]byte("test "), pub...), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", signers, "-I", "test", "-n", "credentials-api", "-s", sigPath)
	cmd.Stdin = strings.NewReader(string(msg))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen rejected our signature: %v: %s", err, out)
	}
}
