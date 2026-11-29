// Command credentials-client calls the API of a credentials server, signing
// each request with an SSH key. It is the client only: it does not contain
// the server, nor its SQLite dependency.
//
// Usage:
//
//	credentials-client [-url URL] [-key file] [-ca file] [-config file] <command> [arguments]
//	credentials-client -version
//
// The server URL comes from -url, else $CREDENTIALS_URL, else the client
// configuration file, else http://localhost:12345. See: credentials-client -h.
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

	"github.com/RaoH37/credentials/internal/clientcli"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := clientcli.Run(ctx, "credentials-client", buildVersion(), os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "credentials-client:", err)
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
