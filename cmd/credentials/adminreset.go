package main

import (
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
	pass, err := readPassphrase(false, stderr)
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
