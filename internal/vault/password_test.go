package vault

import (
	"errors"
	"strings"
	"testing"
)

var fastParams = KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword([]byte("a long admin password"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected format: %q", h)
	}
	if ok, err := VerifyPassword([]byte("a long admin password"), h); err != nil || !ok {
		t.Fatalf("right password: %v %v", ok, err)
	}
	if ok, err := VerifyPassword([]byte("a long admin passwore"), h); err != nil || ok {
		t.Fatalf("wrong password: %v %v", ok, err)
	}
	h2, err := HashPassword([]byte("a long admin password"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	if h == h2 {
		t.Fatal("hashes of the same password must differ (random salt)")
	}
}

func TestPasswordRejectsWeakParams(t *testing.T) {
	if _, err := HashPassword([]byte("x"), KDFParams{Time: 1, Memory: 1, Threads: 1}); err == nil {
		t.Fatal("weak parameters accepted")
	}
}

func TestVerifyPasswordMalformed(t *testing.T) {
	h, err := HashPassword([]byte("pw"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(h, "$")
	for name, enc := range map[string]string{
		"empty":          "",
		"wrong algo":     strings.Replace(h, "argon2id", "argon2i", 1),
		"wrong version":  strings.Replace(h, "v=19", "v=16", 1),
		"missing part":   strings.Join(parts[:5], "$"),
		"bad params":     strings.Replace(h, "m=8192,t=1,p=1", "m=x", 1),
		"huge memory":    strings.Replace(h, "m=8192", "m=99999999", 1),
		"short salt":     strings.Replace(h, parts[4], "AAAA", 1),
		"bad hash b64":   strings.Replace(h, parts[5], "!!!", 1),
		"truncated hash": strings.Replace(h, parts[5], parts[5][:10], 1),
	} {
		t.Run(name, func(t *testing.T) {
			if ok, err := VerifyPassword([]byte("pw"), enc); !errors.Is(err, ErrMalformedHash) || ok {
				t.Fatalf("got %v %v, want ErrMalformedHash", ok, err)
			}
		})
	}
}
