// Command rvault is the command line client of rvault: it calls the API of
// an rvault server (rvaultd), signing each request with an SSH key. It does
// not contain the server, nor its SQLite dependency.
//
// Usage:
//
//	rvault [-url URL] [-key file] [-ca file] [-config file] <command> [arguments]
//	rvault -version
//
// The server URL comes from -url, else $RVAULT_URL, else the client
// configuration file, else http://localhost:12345. See: rvault -h.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/RaoH37/rvault/internal/clientcli"
	"github.com/RaoH37/rvault/internal/clipboard"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	// A background process started by "copy -clear": no command line.
	if clipboard.RunClearerIfRequested() {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := clientcli.Run(ctx, "rvault", buildVersion(), os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "rvault:", err)
		}
		os.Exit(1)
	}
}

// buildVersion returns the version injected at build time, falling back to
// the module version recorded by the Go toolchain.
func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "dev"
}
