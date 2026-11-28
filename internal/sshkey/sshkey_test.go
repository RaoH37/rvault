package sshkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func ed25519Line(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), sp
}

func TestParseEd25519(t *testing.T) {
	line, sp := ed25519Line(t)
	k, err := Parse("  " + line + " alice@laptop \n")
	if err != nil {
		t.Fatal(err)
	}
	if k.Type != ssh.KeyAlgoED25519 || k.Comment != "alice@laptop" || k.AuthorizedKey != line {
		t.Fatalf("unexpected key: %+v", k)
	}
	if k.Fingerprint != ssh.FingerprintSHA256(sp) || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint = %q", k.Fingerprint)
	}
	if string(k.PublicKey().Marshal()) != string(sp.Marshal()) {
		t.Fatal("PublicKey() differs")
	}
}

func TestParseSecurityKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Wire format of sk-ssh-ed25519@openssh.com: type, key, application.
	wire := ssh.Marshal(struct {
		Type        string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, pub, "ssh:"})
	sp, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Parse(string(ssh.MarshalAuthorizedKey(sp)))
	if err != nil {
		t.Fatal(err)
	}
	if k.Type != ssh.KeyAlgoSKED25519 {
		t.Fatalf("type = %q", k.Type)
	}
}

func TestParseRejects(t *testing.T) {
	line, _ := ed25519Line(t)
	other, _ := ed25519Line(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := ssh.NewPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"empty":         "   ",
		"garbage":       "not a key",
		"bad base64":    "ssh-ed25519 !!!!",
		"options":       `command="/bin/true" ` + line,
		"two keys":      line + "\n" + other,
		"two keys, CR":  line + "\r" + other,
		"ecdsa":         string(ssh.MarshalAuthorizedKey(ecPub)),
		"private key":   "-----BEGIN OPENSSH PRIVATE KEY-----",
		"too long":      line + " " + strings.Repeat("x", MaxLineLen),
		"type mismatch": "ssh-rsa " + strings.Fields(line)[1],
	} {
		t.Run(name, func(t *testing.T) {
			if k, err := Parse(in); err == nil {
				t.Fatalf("accepted: %+v", k)
			}
		})
	}
}
