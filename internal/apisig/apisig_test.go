package apisig

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/credentials/internal/sshkey"
)

func TestCanonical(t *testing.T) {
	p := Params{KeyID: "SHA256:abc", Timestamp: 1764331200, Nonce: "0123456789abcdef"}
	got := Canonical("post", "/credentials?x=1", "Vault.Example:8443", p, Digest([]byte("{}")))
	want := "credentials-sig-v1\nPOST\n/credentials?x=1\nvault.example\n1764331200\n0123456789abcdef\nSHA256:abc\n" +
		"sha-256=:RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=:"
	if got != want {
		t.Fatalf("canonical string:\n%s\nwant:\n%s", got, want)
	}
	if d := Digest(nil); d != "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:" {
		t.Fatalf("empty digest = %s", d)
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"localhost:12345":   "localhost",
		"LOCALHOST":         "localhost",
		"vault.example.":    "vault.example",
		"[::1]:443":         "::1",
		"[::1]":             "::1",
		"192.0.2.1:80":      "192.0.2.1",
		"Vault.Example:443": "vault.example",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFormatParse(t *testing.T) {
	p := Params{KeyID: "SHA256:abc+/def", Timestamp: 1764331200, Nonce: "AbCdEf0123456789_-", Signature: []byte("SSHSIG\x00\x01")}
	got, err := Parse(Format(p))
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyID != p.KeyID || got.Timestamp != p.Timestamp || got.Nonce != p.Nonce || string(got.Signature) != string(p.Signature) {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestParseRejects(t *testing.T) {
	const ok = `keyid="SHA256:abc", ts="1764331200", nonce="0123456789abcdef", sig="U1NIU0lH"`
	if _, err := Parse("Signature " + ok); err != nil {
		t.Fatalf("valid header rejected: %v", err)
	}
	for name, h := range map[string]string{
		"empty":           "",
		"bearer":          "Bearer " + ok,
		"no params":       "Signature",
		"missing sig":     `Signature keyid="SHA256:abc", ts="1764331200", nonce="0123456789abcdef"`,
		"duplicate":       "Signature " + ok + `, ts="1764331201"`,
		"unknown":         "Signature " + ok + `, alg="none"`,
		"unquoted":        `Signature keyid=SHA256:abc, ts="1764331200", nonce="0123456789abcdef", sig="U1NIU0lH"`,
		"bad keyid":       strings.Replace("Signature "+ok, "SHA256:abc", "MD5:abc", 1),
		"bad ts":          strings.Replace("Signature "+ok, "1764331200", "-5", 1),
		"short nonce":     strings.Replace("Signature "+ok, "0123456789abcdef", "abc", 1),
		"bad nonce chars": strings.Replace("Signature "+ok, "0123456789abcdef", "0123456789abcde/", 1),
		"bad base64":      strings.Replace("Signature "+ok, "U1NIU0lH", "!!!", 1),
		"too long":        "Signature " + ok + strings.Repeat(" ", maxHeader),
	} {
		if p, err := Parse(h); err == nil {
			t.Errorf("%s: accepted: %+v", name, p)
		}
	}
}

func TestSignRequest(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1764331200, 0)
	body := []byte(`{"name":"x"}`)
	h, err := SignRequest(signer, "PUT", "/credentials/1", "localhost:12345", body, now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(h)
	if err != nil {
		t.Fatal(err)
	}
	if p.KeyID != ssh.FingerprintSHA256(signer.PublicKey()) || p.Timestamp != now.Unix() {
		t.Fatalf("params: %+v", p)
	}
	msg := Canonical("PUT", "/credentials/1", "localhost", p, Digest(body))
	if err := sshkey.Verify(signer.PublicKey(), Namespace, []byte(msg), p.Signature); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	h2, _ := SignRequest(signer, "PUT", "/credentials/1", "localhost:12345", body, now)
	if p2, _ := Parse(h2); p2.Nonce == p.Nonce {
		t.Fatal("nonce reused")
	}
}
