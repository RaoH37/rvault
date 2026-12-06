package clipboard

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestCandidates(t *testing.T) {
	names := func(goos string, env map[string]string) []string {
		var out []string
		for _, c := range candidates(goos, func(k string) string { return env[k] }) {
			out = append(out, c.name)
		}
		return out
	}
	for _, tc := range []struct {
		goos string
		env  map[string]string
		want []string
	}{
		{"darwin", nil, []string{"pbcopy"}},
		{"windows", nil, []string{"clip.exe"}},
		{"linux", nil, nil},
		{"linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, []string{"wl-copy"}},
		{"linux", map[string]string{"DISPLAY": ":0"}, []string{"xclip", "xsel"}},
		{"linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"}, []string{"wl-copy", "xclip", "xsel"}},
		{"linux", map[string]string{"WSL_DISTRO_NAME": "Debian"}, []string{"clip.exe"}},
	} {
		if got := names(tc.goos, tc.env); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("candidates(%s, %v) = %v, want %v", tc.goos, tc.env, got, tc.want)
		}
	}
}

func TestClearIfUnchanged(t *testing.T) {
	sum := sha256.Sum256([]byte("secret"))
	for _, tc := range []struct {
		name    string
		cur     string
		readErr error
		cleared bool
	}{
		{"unchanged", "secret", nil, true},
		{"changed", "something else", nil, false},
		{"unreadable", "", errors.New("empty"), true},
	} {
		cleared := false
		read := func(context.Context) ([]byte, error) { return []byte(tc.cur), tc.readErr }
		clear := func(context.Context) error { cleared = true; return nil }
		_ = clearIfUnchanged(context.Background(), sum, read, clear)
		if cleared != tc.cleared {
			t.Errorf("%s: cleared = %v, want %v", tc.name, cleared, tc.cleared)
		}
	}
}

func TestClearAfterRange(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, MaxClearDelay + time.Second} {
		if err := ClearAfter([]byte("x"), d); err == nil {
			t.Errorf("ClearAfter(%v): no error", d)
		}
	}
}
