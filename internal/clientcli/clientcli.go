// Package clientcli implements the command line client of the credentials
// API, shared by the credentials-client binary and "credentials client".
//
// It must not depend on the server packages (store, server, vault), so that
// the client binary stays small and free of SQLite.
package clientcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/term"

	"github.com/RaoH37/credentials/internal/client"
)

const usage = `Usage: %[1]s [options] <command> [arguments]

Calls the API of a credentials server, signing each request with an SSH key
(from ssh-agent when available, otherwise from the key file).

Commands:
  list                                 list credentials (without secrets)
  get <id|name>                        print a credential as JSON
  raw <id|name>                        print the secret only
  create -name N [-format F] [-description D] [-file PATH]
                                       create a credential (content from -file, default stdin);
                                       without -format, the server deduces it from the
                                       extension of -file (txt when unknown or from stdin)
  update <id|name> [-name N] [-format F] [-description D] [-file PATH]
                                       change the given fields only
  delete <id|name>                     delete a credential

An all-digit reference is an id; anything else is a name.

The server URL comes from -url, else $CREDENTIALS_URL, else the "url" key of
the client configuration, else %[2]s.

Options:
`

// Run runs the client with the command line args (without the program
// name). prog is the command name shown in messages, e.g.
// "credentials-client" or "credentials client". If version is not empty, a
// -version flag prints it.
func Run(ctx context.Context, prog, version string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "client configuration `file` (default "+client.DefaultConfigPath()+")")
	urlFlag := fs.String("url", "", "server `URL` (default $CREDENTIALS_URL, then the configuration, then "+client.DefaultURL+")")
	keyFlag := fs.String("key", "", "private key `file` (default $CREDENTIALS_KEY; with ssh-agent, its .pub selects the key)")
	caFlag := fs.String("ca", "", "extra trusted CA certificates, PEM `file` (default $CREDENTIALS_CA)")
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

	signer, closer, err := client.LoadSigner(cfg.Key, promptKeyPassphrase(stderr))
	if err != nil {
		return err
	}
	defer closer.Close()
	c, err := client.New(cfg.URL, signer, client.Options{CAFile: cfg.CA})
	if err != nil {
		return err
	}
	return run(ctx, &cli{c: c, prog: prog, stdout: stdout, stderr: stderr}, cmdArgs)
}

// cli carries what a command needs.
type cli struct {
	c              *client.Client
	prog           string
	stdout, stderr io.Writer
}

type command func(ctx context.Context, x *cli, args []string) error

var commands = map[string]command{
	"list":   list,
	"get":    get,
	"raw":    raw,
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

// credentialBody is the API request body.
type credentialBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Format      string `json:"format"`
	Credentials string `json:"credentials"`
	// Filename lets the server deduce the format from the file extension
	// when Format is empty; only the base name is sent.
	Filename string `json:"filename,omitempty"`
}

// fetch returns the id and current fields of a credential.
func fetch(ctx context.Context, c *client.Client, ref string) (int64, credentialBody, error) {
	data, err := c.Do(ctx, "GET", client.CredentialPath(ref, ""), nil)
	if err != nil {
		return 0, credentialBody{}, err
	}
	var cur struct {
		ID int64 `json:"id"`
		credentialBody
	}
	if err := json.Unmarshal(data, &cur); err != nil {
		return 0, credentialBody{}, fmt.Errorf("decode credential: %w", err)
	}
	return cur.ID, cur.credentialBody, nil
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
	in := credentialBody{Name: *f.name, Description: *f.description, Format: *f.format, Credentials: content}
	if in.Format == "" && file != "-" {
		in.Filename = filepath.Base(file)
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	data, err := x.c.Do(ctx, "POST", "/credentials", body)
	if err != nil {
		return err
	}
	// The response contains the secret: print only its id.
	var created struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &created); err != nil {
		return fmt.Errorf("decode response: %w", err)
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
	id, cur, err := fetch(ctx, x.c, ref)
	if err != nil {
		return err
	}
	if set["name"] {
		cur.Name = *f.name
	}
	if set["description"] {
		cur.Description = *f.description
	}
	if set["format"] {
		cur.Format = *f.format
	}
	if set["file"] {
		if cur.Credentials, err = readContent(*f.file); err != nil {
			return err
		}
	}
	body, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if _, err := x.c.Do(ctx, "PUT", "/credentials/"+strconv.FormatInt(id, 10), body); err != nil {
		return err
	}
	fmt.Fprintf(x.stderr, "Updated #%d %s\n", id, cur.Name)
	return nil
}

func del(ctx context.Context, x *cli, args []string) error {
	ref, err := x.oneRef("delete", args)
	if err != nil {
		return err
	}
	id, cur, err := fetch(ctx, x.c, ref)
	if err != nil {
		return err
	}
	if _, err := x.c.Do(ctx, "DELETE", "/credentials/"+strconv.FormatInt(id, 10), nil); err != nil {
		return err
	}
	fmt.Fprintf(x.stderr, "Deleted #%d %s\n", id, cur.Name)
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
