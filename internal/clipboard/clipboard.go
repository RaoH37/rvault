// Package clipboard writes text to the system clipboard with the platform's
// command line tool: wl-copy (Wayland), xclip or xsel (X11), pbcopy (macOS)
// or clip.exe (Windows, WSL).
//
// The text is given to the tool on its standard input, never as an
// argument, so that it does not appear in the process list.
package clipboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

// ErrUnavailable is matched with errors.Is when no clipboard tool is found.
var ErrUnavailable = errors.New("no clipboard tool found")

// tool is a clipboard command line tool.
type tool struct {
	name string
	args []string
	// paste reads the clipboard: command and arguments, nil when the
	// clipboard cannot be read.
	paste []string
	// clear empties the clipboard: arguments of name; nil to write empty
	// text instead.
	clear []string
}

// candidates returns the tools to try, in order, for the session described
// by goos and getenv.
func candidates(goos string, getenv func(string) string) []tool {
	pbcopy := tool{name: "pbcopy", paste: []string{"pbpaste"}}
	clip := tool{name: "clip.exe"}
	switch goos {
	case "darwin":
		return []tool{pbcopy}
	case "windows":
		return []tool{clip}
	}
	var ts []tool
	if getenv("WAYLAND_DISPLAY") != "" {
		ts = append(ts, tool{name: "wl-copy", paste: []string{"wl-paste", "--no-newline"}, clear: []string{"--clear"}})
	}
	if getenv("DISPLAY") != "" {
		ts = append(ts,
			tool{name: "xclip", args: []string{"-selection", "clipboard", "-in"},
				paste: []string{"xclip", "-selection", "clipboard", "-out"}},
			tool{name: "xsel", args: []string{"--clipboard", "--input"},
				paste: []string{"xsel", "--clipboard", "--output"},
				clear: []string{"--clipboard", "--delete"}})
	}
	if getenv("WSL_DISTRO_NAME") != "" {
		ts = append(ts, clip)
	}
	return ts
}

// find returns the first available tool and its path.
func find() (tool, string, error) {
	for _, t := range candidates(runtime.GOOS, os.Getenv) {
		if path, err := exec.LookPath(t.name); err == nil {
			return t, path, nil
		}
	}
	return tool{}, "", fmt.Errorf("%w for this session (Wayland: wl-copy, from wl-clipboard; X11: xclip or xsel; macOS: pbcopy)", ErrUnavailable)
}

// run runs a clipboard tool with text on its standard input.
func run(ctx context.Context, path string, args []string, text []byte) error {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = bytes.NewReader(text)
	// No pipe on stdout and stderr: wl-copy, xclip and xsel leave a process
	// serving the clipboard, which would keep a pipe open and make Run wait
	// for it.
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.Run()
}

// Write copies text to the clipboard.
func Write(ctx context.Context, text []byte) error {
	t, path, err := find()
	if err != nil {
		return err
	}
	if err := run(ctx, path, t.args, text); err != nil {
		return fmt.Errorf("%s: %w", t.name, err)
	}
	return nil
}

// Clear empties the clipboard.
func Clear(ctx context.Context) error {
	t, path, err := find()
	if err != nil {
		return err
	}
	args := t.args
	if t.clear != nil {
		args = t.clear
	}
	if err := run(ctx, path, args, nil); err != nil {
		return fmt.Errorf("%s: %w", t.name, err)
	}
	return nil
}

// maxRead bounds what is read from the clipboard.
const maxRead = 16 << 20

// Read returns the content of the clipboard. It fails when the clipboard
// cannot be read, e.g. when it is empty for some tools.
func Read(ctx context.Context) ([]byte, error) {
	t, _, err := find()
	if err != nil {
		return nil, err
	}
	if t.paste == nil {
		return nil, fmt.Errorf("%s: the clipboard cannot be read", t.name)
	}
	cmd := exec.CommandContext(ctx, t.paste[0], t.paste[1:]...)
	var out limitedBuffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", t.paste[0], err)
	}
	if out.over {
		return nil, fmt.Errorf("%s: more than %d bytes", t.paste[0], maxRead)
	}
	return out.Bytes(), nil
}

// limitedBuffer keeps the first maxRead bytes written to it.
type limitedBuffer struct {
	bytes.Buffer
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxRead - b.Len(); len(p) > room {
		b.over = true
		b.Buffer.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
