package clipboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// clearEnv, set in the environment of a process, makes it a clearer: it
// waits for the duration this variable holds, then empties the clipboard
// if it still holds the text whose SHA-256 it reads on its standard input.
const clearEnv = "RVAULT_INTERNAL_CLEAR_CLIPBOARD_AFTER"

// MaxClearDelay bounds the delay of ClearAfter.
const MaxClearDelay = 24 * time.Hour

// ClearAfter starts a background process, detached from the terminal, that
// empties the clipboard after d unless its content changed meanwhile. The
// process is the running executable, which must call RunClearerIfRequested
// first thing in main. Only the SHA-256 of text is given to it.
func ClearAfter(text []byte, d time.Duration) error {
	if d <= 0 || d > MaxClearDelay {
		return fmt.Errorf("clear delay %v out of range (0, %v]", d, MaxClearDelay)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find the executable: %w", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("clear the clipboard: %w", err)
	}
	defer r.Close()
	// The hash fits in the pipe buffer: write it before the child starts,
	// so that this process may exit right away.
	sum := sha256.Sum256(text)
	_, err = w.Write(sum[:])
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("clear the clipboard: %w", err)
	}

	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), clearEnv+"="+d.String())
	cmd.Stdin = r
	cmd.Stdout, cmd.Stderr = nil, nil
	cmd.SysProcAttr = detached()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the clipboard clearer: %w", err)
	}
	// Not waited for: it outlives this process.
	return cmd.Process.Release()
}

// RunClearerIfRequested runs the clearer started by ClearAfter and returns
// true when the process is one; the caller must then exit.
func RunClearerIfRequested() bool {
	v, ok := os.LookupEnv(clearEnv)
	if !ok {
		return false
	}
	// Tools started from here must not become clearers.
	os.Unsetenv(clearEnv)
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 || d > MaxClearDelay {
		return true
	}
	var sum [sha256.Size]byte
	if _, err := io.ReadFull(os.Stdin, sum[:]); err != nil {
		return true
	}
	time.Sleep(d)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = clearIfUnchanged(ctx, sum, Read, Clear)
	return true
}

// clearIfUnchanged empties the clipboard unless it could be read and holds
// something else than the text of hash sum: when unsure, clear.
func clearIfUnchanged(ctx context.Context, sum [sha256.Size]byte,
	read func(context.Context) ([]byte, error), clear func(context.Context) error) error {
	if cur, err := read(ctx); err == nil {
		h := sha256.Sum256(cur)
		if !bytes.Equal(h[:], sum[:]) {
			return errChanged
		}
	}
	return clear(ctx)
}

var errChanged = errors.New("the clipboard changed")
