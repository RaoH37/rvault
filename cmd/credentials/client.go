package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"golang.org/x/term"

	"github.com/RaoH37/credentials/internal/client"
	"github.com/RaoH37/credentials/internal/store"
)

const clientUsage = `Usage: credentials client [options] <command> [arguments]

Calls the API of a credentials server, signing each request with an SSH key
(from ssh-agent when available, otherwise from the key file).

Commands:
  list                                 list credentials (without secrets)
  get <id|name>                        print a credential as JSON
  raw <id|name>                        print the secret only
  create -name N [-format F] [-description D] [-file PATH]
                                       create a credential (content from -file, default stdin)
  update <id|name> [-name N] [-format F] [-description D] [-file PATH]
                                       change the given fields only
  delete <id|name>                     delete a credential

An all-digit reference is an id; anything else is a name.

Options:
`

// runClient implements "credentials client".
func runClient(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "client configuration `file` (default "+client.DefaultConfigPath()+")")
	urlFlag := fs.String("url", "", "server `URL` (default $CREDENTIALS_URL, then "+client.DefaultURL+")")
	keyFlag := fs.String("key", "", "private key `file` (default $CREDENTIALS_KEY; with ssh-agent, its .pub selects the key)")
	caFlag := fs.String("ca", "", "extra trusted CA certificates, PEM `file` (default $CREDENTIALS_CA)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), clientUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("missing command")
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

	cmd, cmdArgs := fs.Arg(0), fs.Args()[1:]
	run, ok := clientCommands[cmd]
	if !ok {
		fs.Usage()
		return fmt.Errorf("unknown command %q", cmd)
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
	return run(ctx, c, cmdArgs, stdout, stderr)
}

type clientCommand func(ctx context.Context, c *client.Client, args []string, stdout, stderr io.Writer) error

var clientCommands = map[string]clientCommand{
	"list":   clientList,
	"get":    clientGet,
	"raw":    clientRaw,
	"create": clientCreate,
	"update": clientUpdate,
	"delete": clientDelete,
}

func oneRef(cmd string, args []string) (string, error) {
	if len(args) != 1 || args[0] == "" {
		return "", fmt.Errorf("usage: credentials client %s <id|name>", cmd)
	}
	return args[0], nil
}

func clientList(ctx context.Context, c *client.Client, args []string, stdout, _ io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: credentials client list")
	}
	data, err := c.Do(ctx, "GET", "/credentials", nil)
	if err != nil {
		return err
	}
	_, err = stdout.Write(data)
	return err
}

func clientGet(ctx context.Context, c *client.Client, args []string, stdout, _ io.Writer) error {
	ref, err := oneRef("get", args)
	if err != nil {
		return err
	}
	data, err := c.Do(ctx, "GET", client.CredentialPath(ref, ""), nil)
	if err != nil {
		return err
	}
	_, err = stdout.Write(data)
	return err
}

func clientRaw(ctx context.Context, c *client.Client, args []string, stdout, _ io.Writer) error {
	ref, err := oneRef("raw", args)
	if err != nil {
		return err
	}
	data, err := c.Do(ctx, "GET", client.CredentialPath(ref, "/raw"), nil)
	if err != nil {
		return err
	}
	_, err = stdout.Write(data)
	return err
}

// credentialBody is the API request body.
type credentialBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Format      string `json:"format"`
	Credentials string `json:"credentials"`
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
		format:      fs.String("format", "", "`format`: txt, json, yaml, toml, env or pem"),
		file:        fs.String("file", "", fileHelp),
	}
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
	b, err := io.ReadAll(io.LimitReader(r, store.MaxContentSize+1))
	if err != nil {
		return "", fmt.Errorf("read content: %w", err)
	}
	if len(b) > store.MaxContentSize {
		return "", fmt.Errorf("content is larger than %d bytes", store.MaxContentSize)
	}
	return string(b), nil
}

func clientCreate(ctx context.Context, c *client.Client, args []string, _, stderr io.Writer) error {
	f := newFieldFlags("create", stderr, "read the secret from `path` (- for stdin)")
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
	body, err := json.Marshal(credentialBody{Name: *f.name, Description: *f.description, Format: *f.format, Credentials: content})
	if err != nil {
		return err
	}
	data, err := c.Do(ctx, "POST", "/credentials", body)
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
	fmt.Fprintf(stderr, "Created #%d %s\n", created.ID, created.Name)
	return nil
}

func clientUpdate(ctx context.Context, c *client.Client, args []string, _, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "" || args[0][0] == '-' {
		return errors.New("usage: credentials client update <id|name> [-name N] [-format F] [-description D] [-file PATH]")
	}
	ref := args[0]
	f := newFieldFlags("update", stderr, "read the new secret from `path` (- for stdin)")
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
	id, cur, err := fetch(ctx, c, ref)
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
	if _, err := c.Do(ctx, "PUT", "/credentials/"+strconv.FormatInt(id, 10), body); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Updated #%d %s\n", id, cur.Name)
	return nil
}

func clientDelete(ctx context.Context, c *client.Client, args []string, _, stderr io.Writer) error {
	ref, err := oneRef("delete", args)
	if err != nil {
		return err
	}
	id, cur, err := fetch(ctx, c, ref)
	if err != nil {
		return err
	}
	if _, err := c.Do(ctx, "DELETE", "/credentials/"+strconv.FormatInt(id, 10), nil); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Deleted #%d %s\n", id, cur.Name)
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
