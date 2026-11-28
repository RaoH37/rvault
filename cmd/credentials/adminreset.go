package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/RaoH37/credentials/internal/config"
	"github.com/RaoH37/credentials/internal/store"
)

// runAdminReset implements "credentials admin-reset": it removes the admin
// password, so that the next sign-in uses "admin" and the database
// passphrase (and must set a new password).
func runAdminReset(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin-reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resolve := config.Flags(fs)
	fromStdin := fs.Bool("stdin", false, "read the database passphrase from the first line of stdin")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: credentials admin-reset [options]\n\n"+
			"Resets the admin account: the next sign-in uses the login \""+store.DefaultAdminLogin+"\"\n"+
			"and the database passphrase, then asks for a new password.\n"+
			"The server must be stopped while the command runs.\n\n"+
			"Options:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	cfg, err := resolve()
	if err != nil {
		return err
	}
	// store.Open would create an empty database: require an existing one.
	if _, err := os.Stat(cfg.DB); err != nil {
		return fmt.Errorf("database not found: %w", err)
	}

	// Knowing the passphrase is what authorizes the reset.
	var pass []byte
	if *fromStdin {
		pass, err = readPassphraseLine(os.Stdin)
	} else {
		pass, err = readPassphrase(false, stderr)
	}
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DB, pass)
	clear(pass)
	switch {
	case errors.Is(err, store.ErrWrongPassphrase):
		return errors.New("incorrect passphrase")
	case errors.Is(err, store.ErrLocked):
		return fmt.Errorf("%s: %w: stop the server first", cfg.DB, err)
	case err != nil:
		return err
	}
	defer st.Close()

	if err := st.AdminReset(ctx); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Admin account reset: sign in with %q and the database passphrase.\n", store.DefaultAdminLogin)
	return nil
}

// readPassphraseLine reads a passphrase from the first line of r.
func readPassphraseLine(r io.Reader) ([]byte, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxPassphraseSize+2))
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		return nil, errors.New("-stdin: no passphrase on stdin")
	}
	p := bytes.Clone(bytes.TrimRight(sc.Bytes(), "\r"))
	switch {
	case len(p) == 0:
		return nil, errors.New("-stdin: empty passphrase")
	case len(p) > maxPassphraseSize:
		// The reader is bounded: a longer line was truncated.
		clear(p)
		return nil, fmt.Errorf("-stdin: passphrase longer than %d bytes", maxPassphraseSize)
	}
	return p, nil
}
