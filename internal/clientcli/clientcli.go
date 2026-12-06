// Package clientcli implements rvault, the command line client of the rvault
// API.
//
// It must not depend on the server packages (store, server, vault), so that
// the client binary stays small and free of SQLite.
package clientcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"github.com/RaoH37/rvault/client"
	"github.com/RaoH37/rvault/internal/clipboard"
	"github.com/RaoH37/rvault/internal/credpath"
)

const usage = `Usage: %[1]s [options] <command> [arguments]

Calls the API of an rvault server, signing each request with an SSH key
(from ssh-agent when available, otherwise from the key file).

Commands:
  list                                 list credentials (without secrets)
  get <id|name>                        print a credential as JSON
  raw <id|name>                        print the secret only
  copy [-clear DURATION] <id|name> [key]
                                       copy the secret to the clipboard, or only the
                                       value of key, a dotted path into the JSON, YAML,
                                       TOML or env content (e.g. users.alice.password,
                                       servers.0.host; \. for a dot in a key); with
                                       -clear (e.g. 45s), empty the clipboard after this
                                       delay, unless it changed meanwhile
  create -name N [-format F] [-description D] [-file PATH]
                                       create a credential (content from -file, default stdin);
                                       without -format, the server deduces it from the
                                       extension of -file (txt when unknown or from stdin)
  update <id|name> [-name N] [-format F] [-description D] [-file PATH]
                                       change the given fields only
  delete <id|name>                     delete a credential

An all-digit reference is an id; anything else is a name.

The server URL comes from -url, else $RVAULT_URL, else the "url" key of
the client configuration, else %[2]s.

Options:
`

// Run runs the client with the command line args (without the program
// name). prog is the command name shown in messages, e.g. "rvault". If
// version is not empty, a -version flag prints it.
func Run(ctx context.Context, prog, version string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "client configuration `file` (default "+client.DefaultConfigPath()+")")
	urlFlag := fs.String("url", "", "server `URL` (default $RVAULT_URL, then the configuration, then "+client.DefaultURL+")")
	keyFlag := fs.String("key", "", "private key `file` (default $RVAULT_KEY; with ssh-agent, its .pub selects the key)")
	caFlag := fs.String("ca", "", "extra trusted CA certificates, PEM `file` (default $RVAULT_CA)")
	var showVersion *bool
	if version != "" {
		showVersion = fs.Bool("version", false, "print the version and exit")
	}
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), usage, prog, client.DefaultURL)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if showVersion != nil && *showVersion {
		_, err := fmt.Fprintln(stdout, version)
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("missing command")
	}

	cmd, cmdArgs := fs.Arg(0), fs.Args()[1:]
	run, ok := commands[cmd]
	if !ok {
		fs.Usage()
		return fmt.Errorf("unknown command %q", cmd)
	}

	path, required := *configPath, true
	if path == "" {
		path, required = client.DefaultConfigPath(), false
	}
	cfg, err := client.LoadConfig(path, required)
	if err != nil {
		return err
	}
	if *urlFlag != "" {
		cfg.URL = *urlFlag
	}
	if *keyFlag != "" {
		cfg.Key = *keyFlag
	}
	if *caFlag != "" {
		cfg.CA = *caFlag
	}

	c, err := client.NewFromConfig(cfg, client.Options{Prompt: promptKeyPassphrase(stderr)})
	if err != nil {
		return err
	}
	defer c.Close()
	return run(ctx, &cli{c: c, prog: prog, stdout: stdout, stderr: stderr,
		clipboard: clipboardWrite, clearAfter: clipboardClearAfter}, cmdArgs)
}

// clipboardWrite writes to the clipboard and clipboardClearAfter schedules
// its clearing; tests replace them.
var (
	clipboardWrite      = clipboard.Write
	clipboardClearAfter = clipboard.ClearAfter
)

// cli carries what a command needs.
type cli struct {
	c              *client.Client
	prog           string
	stdout, stderr io.Writer
	clipboard      func(ctx context.Context, text []byte) error
	clearAfter     func(text []byte, d time.Duration) error
}

type command func(ctx context.Context, x *cli, args []string) error

var commands = map[string]command{
	"list":   list,
	"get":    get,
	"raw":    raw,
	"copy":   copyCmd,
	"create": create,
	"update": update,
	"delete": del,
}

func (x *cli) oneRef(cmd string, args []string) (string, error) {
	if len(args) != 1 || args[0] == "" {
		return "", fmt.Errorf("usage: %s %s <id|name>", x.prog, cmd)
	}
	return args[0], nil
}

func list(ctx context.Context, x *cli, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: %s list", x.prog)
	}
	data, err := x.c.Do(ctx, "GET", "/credentials", nil)
	if err != nil {
		return err
	}
	_, err = x.stdout.Write(data)
	return err
}

func get(ctx context.Context, x *cli, args []string) error {
	ref, err := x.oneRef("get", args)
	if err != nil {
		return err
	}
	data, err := x.c.Do(ctx, "GET", client.CredentialPath(ref, ""), nil)
	if err != nil {
		return err
	}
	_, err = x.stdout.Write(data)
	return err
}

func raw(ctx context.Context, x *cli, args []string) error {
	ref, err := x.oneRef("raw", args)
	if err != nil {
		return err
	}
	data, err := x.c.Do(ctx, "GET", client.CredentialPath(ref, "/raw"), nil)
	if err != nil {
		return err
	}
	_, err = x.stdout.Write(data)
	return err
}

// copyCmd copies the secret, or the value of a key of it, to the clipboard.
func copyCmd(ctx context.Context, x *cli, args []string) error {
	usage := fmt.Errorf("usage: %s copy [-clear DURATION] <id|name> [key]", x.prog)
	fs := flag.NewFlagSet("copy", flag.ContinueOnError)
	fs.SetOutput(x.stderr)
	clearAfter := fs.Duration("clear", 0, "empty the clipboard after this `duration` (e.g. 45s), unless it changed meanwhile")
	// Options may come before or after the arguments.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		pos, args = append(pos, fs.Arg(0)), fs.Args()[1:]
	}
	if len(pos) < 1 || len(pos) > 2 || pos[0] == "" {
		return usage
	}
	if *clearAfter < 0 || *clearAfter > clipboard.MaxClearDelay {
		return fmt.Errorf("copy: -clear must be between 0 (never) and %v", clipboard.MaxClearDelay)
	}
	ref := pos[0]
	var key string
	if len(pos) == 2 {
		if key = pos[1]; key == "" {
			return usage
		}
		// Fail before the request on a malformed path.
		if _, err := credpath.ParsePath(key); err != nil {
			return err
		}
	}
	cred, err := x.c.Get(ctx, ref)
	if err != nil {
		return err
	}
	value, what := cred.Content, "credentials"
	if key != "" {
		if value, err = credpath.Lookup(cred.Format, cred.Content, key); err != nil {
			return fmt.Errorf("#%d %s: %w", cred.ID, cred.Name, err)
		}
		what = fmt.Sprintf("%q", key)
	}
	if err := x.clipboard(ctx, []byte(value)); err != nil {
		return fmt.Errorf("copy to the clipboard: %w", err)
	}
	if *clearAfter == 0 {
		fmt.Fprintf(x.stderr, "Copied %s of #%d %s to the clipboard\n", what, cred.ID, cred.Name)
		return nil
	}
	if err := x.clearAfter([]byte(value), *clearAfter); err != nil {
		// The secret stays in the clipboard: say so, and fail.
		return fmt.Errorf("copied %s of #%d %s to the clipboard, but cannot clear it later: %w", what, cred.ID, cred.Name, err)
	}
	fmt.Fprintf(x.stderr, "Copied %s of #%d %s to the clipboard; clearing it in %v\n", what, cred.ID, cred.Name, *clearAfter)
	return nil
}

type fieldFlags struct {
	fs                              *flag.FlagSet
	name, description, format, file *string
}

func newFieldFlags(cmd string, stderr io.Writer, fileHelp string) fieldFlags {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fieldFlags{
		fs:          fs,
		name:        fs.String("name", "", "credential `name`"),
		description: fs.String("description", "", "`description`"),
		format:      fs.String("format", "", "`format`: txt, json, yaml, toml, env or pem"+formatHelp[cmd]),
		file:        fs.String("file", "", fileHelp),
	}
}

var formatHelp = map[string]string{
	"create": " (default: from the -file extension, else txt)",
	"update": " (default: unchanged)",
}

func (f fieldFlags) set() map[string]bool {
	set := map[string]bool{}
	f.fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	return set
}

// readContent reads the secret from path ("-" for stdin), bounded.
func readContent(path string) (string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, client.MaxContentSize+1))
	if err != nil {
		return "", fmt.Errorf("read content: %w", err)
	}
	if len(b) > client.MaxContentSize {
		return "", fmt.Errorf("content is larger than %d bytes", client.MaxContentSize)
	}
	return string(b), nil
}

func create(ctx context.Context, x *cli, args []string) error {
	f := newFieldFlags("create", x.stderr, "read the secret from `path` (- for stdin)")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if f.fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", f.fs.Arg(0))
	}
	if *f.name == "" {
		return errors.New("create: -name is required")
	}
	file := *f.file
	if file == "" {
		file = "-"
	}
	content, err := readContent(file)
	if err != nil {
		return err
	}
	in := client.CredentialInput{Name: *f.name, Description: *f.description, Format: *f.format, Content: content}
	if in.Format == "" && file != "-" {
		// The server deduces the format from the extension.
		in.Filename = filepath.Base(file)
	}
	// The result contains the secret: print only its id.
	created, err := x.c.Create(ctx, in)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.stderr, "Created #%d %s\n", created.ID, created.Name)
	return nil
}

func update(ctx context.Context, x *cli, args []string) error {
	if len(args) == 0 || args[0] == "" || args[0][0] == '-' {
		return fmt.Errorf("usage: %s update <id|name> [-name N] [-format F] [-description D] [-file PATH]", x.prog)
	}
	ref := args[0]
	f := newFieldFlags("update", x.stderr, "read the new secret from `path` (- for stdin)")
	if err := f.fs.Parse(args[1:]); err != nil {
		return err
	}
	if f.fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", f.fs.Arg(0))
	}
	set := f.set()
	if len(set) == 0 {
		return errors.New("update: nothing to change (use -name, -description, -format or -file)")
	}
	cur, err := x.c.Get(ctx, ref)
	if err != nil {
		return err
	}
	in := client.CredentialInput{Name: cur.Name, Description: cur.Description, Format: cur.Format, Content: cur.Content}
	if set["name"] {
		in.Name = *f.name
	}
	if set["description"] {
		in.Description = *f.description
	}
	if set["format"] {
		in.Format = *f.format
	}
	if set["file"] {
		if in.Content, err = readContent(*f.file); err != nil {
			return err
		}
	}
	if _, err := x.c.Update(ctx, cur.ID, in); err != nil {
		return err
	}
	fmt.Fprintf(x.stderr, "Updated #%d %s\n", cur.ID, in.Name)
	return nil
}

func del(ctx context.Context, x *cli, args []string) error {
	ref, err := x.oneRef("delete", args)
	if err != nil {
		return err
	}
	cur, err := x.c.Get(ctx, ref)
	if err != nil {
		return err
	}
	if err := x.c.Delete(ctx, cur.ID); err != nil {
		return err
	}
	fmt.Fprintf(x.stderr, "Deleted #%d %s\n", cur.ID, cur.Name)
	return nil
}

// promptKeyPassphrase asks for a key file passphrase on the terminal. It
// reads /dev/tty, so that stdin can carry the secret of "create".
func promptKeyPassphrase(stderr io.Writer) client.PromptFunc {
	return func(keyPath string) ([]byte, error) {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return nil, fmt.Errorf("%s is encrypted and no terminal is available: load it in ssh-agent (ssh-add %s)", keyPath, keyPath)
		}
		defer tty.Close()
		fmt.Fprintf(stderr, "Passphrase for %s: ", keyPath)
		p, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return nil, fmt.Errorf("read key passphrase: %w", err)
		}
		return p, nil
	}
}
