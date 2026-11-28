package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/RaoH37/credentials/internal/config"
	"github.com/RaoH37/credentials/internal/server"
	"github.com/RaoH37/credentials/internal/store"
)

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("credentials", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resolve := config.Flags(fs)
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage:\n"+
			"  credentials [options]          start the server\n"+
			"  credentials rekey [options]    change the database passphrase (see: credentials rekey -h)\n"+
			"  credentials admin-reset [options]  reset the admin account (see: credentials admin-reset -h)\n"+
			"  credentials client <command>   call the API of a server (see: credentials client -h)\n\n"+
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
	if *showVersion {
		fmt.Fprintln(os.Stdout, buildVersion())
		return nil
	}

	cfg, err := resolve()
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))

	proxies, err := cfg.ParseTrustedProxies()
	if err != nil {
		return err
	}
	opts := server.Options{AllowedHosts: cfg.AllowedHosts, TrustedProxies: proxies}
	tlsConfig, err := loadTLS(cfg)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(cfg.DB), 0o700); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}
	_, statErr := os.Stat(cfg.DB)
	isNew := errors.Is(statErr, os.ErrNotExist)

	pass, err := readPassphrase(isNew, stderr)
	if err != nil {
		return err
	}
	if isNew {
		if err := checkNewPassphrase(pass); err != nil {
			return err
		}
	}

	st, err := store.Open(ctx, cfg.DB, pass)
	clear(pass)
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return fmt.Errorf("%s: %w (is another server running?)", cfg.DB, err)
		}
		return err
	}
	defer st.Close()

	// Listen before announcing, so that "address in use" is reported early.
	services := []*service{{name: "api", addr: cfg.Addr, path: "/credentials", handler: server.NewAPI(st, logger, opts)}}
	if cfg.AdminAddr != "" {
		services = append(services, &service{name: "admin", addr: cfg.AdminAddr, path: "/admin", handler: server.NewAdmin(st, logger, opts)})
	}
	for _, svc := range services {
		ln, err := net.Listen("tcp", svc.addr)
		if err != nil {
			closeListeners(services)
			return fmt.Errorf("listen %s (%s): %w", svc.addr, svc.name, err)
		}
		svc.ln = ln
		svc.srv = newHTTPServer(svc.handler, tlsConfig, logger)
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, len(services))
	for _, svc := range services {
		go func() {
			var err error
			if tlsConfig != nil {
				err = svc.srv.ServeTLS(svc.ln, "", "")
			} else {
				err = svc.srv.Serve(svc.ln)
			}
			errc <- fmt.Errorf("%s server: %w", svc.name, err)
		}()
	}

	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}
	attrs := []any{"version", buildVersion(), "db", cfg.DB, "tls", string(cfg.TLS)}
	for _, svc := range services {
		attrs = append(attrs, svc.name, scheme+"://"+svc.ln.Addr().String()+svc.path)
	}
	logger.Info("server started", attrs...)

	// The first server to fail (or a signal) stops all of them.
	var serveErr error
	select {
	case serveErr = <-errc:
	case <-ctx.Done():
	}
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, svc := range services {
		if err := svc.srv.Shutdown(shutdownCtx); err != nil && serveErr == nil {
			serveErr = fmt.Errorf("shutdown %s server: %w", svc.name, err)
		}
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

// service is one HTTP listener: the API or the admin interface.
type service struct {
	name, addr, path string
	handler          http.Handler
	ln               net.Listener
	srv              *http.Server
}

func closeListeners(services []*service) {
	for _, svc := range services {
		if svc.ln != nil {
			_ = svc.ln.Close()
		}
	}
}

func newHTTPServer(h http.Handler, tlsConfig *tls.Config, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// loadTLS returns the TLS configuration, or nil when TLS is not served by
// this process. The certificate is loaded once: restart the service after a
// renewal.
func loadTLS(cfg config.Config) (*tls.Config, error) {
	if cfg.TLS != config.TLSOn {
		return nil, nil
	}
	certFile, err := config.ResolvePath(cfg.TLSCert)
	if err != nil {
		return nil, fmt.Errorf("tls_cert: %w", err)
	}
	keyFile, err := config.ResolvePath(cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("tls_key: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil
}
