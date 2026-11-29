// Package client is the Go client library of rvault: it reads the
// credentials stored on an rvault server, signing every request with an SSH
// key (ssh-agent or key file). The protocol is described in spec/PROTOCOL.md.
//
// Typical use, with the same configuration as the rvault command (RVAULT_URL,
// RVAULT_KEY, RVAULT_CA, ~/.config/rvault/client.toml):
//
//	cfg, err := client.LoadConfig(client.DefaultConfigPath(), false)
//	if err != nil { ... }
//	c, err := client.NewFromConfig(cfg, client.Options{})
//	if err != nil { ... }
//	defer c.Close()
//	secret, err := c.Raw(ctx, "my-service")
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/rvault/internal/apisig"
)

// maxResponseSize bounds responses: the largest credential plus JSON
// encoding overhead.
const maxResponseSize = 8 << 20

// Client calls the API of one server.
type Client struct {
	base   *url.URL
	signer ssh.Signer
	http   *http.Client
	now    func() time.Time
	closer io.Closer // ssh-agent connection opened by NewFromConfig
}

// Options configures New.
type Options struct {
	// CAFile is an optional PEM bundle of extra trusted certificate
	// authorities (e.g. a private CA).
	CAFile string
	// Timeout bounds each request (default 30 s).
	Timeout time.Duration
	// Prompt asks for the passphrase of an encrypted key file, for
	// NewFromConfig. If nil, such a key must be loaded in ssh-agent.
	Prompt PromptFunc
}

// NewFromConfig returns a client for cfg (see LoadConfig): it signs with
// the key cfg.Key, from ssh-agent when available (see LoadSigner). The
// client must be closed. cfg.CA, when set, replaces opts.CAFile.
func NewFromConfig(cfg Config, opts Options) (*Client, error) {
	signer, closer, err := LoadSigner(cfg.Key, opts.Prompt)
	if err != nil {
		return nil, err
	}
	if cfg.CA != "" {
		opts.CAFile = cfg.CA
	}
	c, err := New(cfg.URL, signer, opts)
	if err != nil {
		closer.Close()
		return nil, err
	}
	c.closer = closer
	return c, nil
}

// Close releases the ssh-agent connection opened by NewFromConfig, if any.
func (c *Client) Close() error {
	if c.closer == nil {
		return nil
	}
	err := c.closer.Close()
	c.closer = nil
	return err
}

// New returns a client for the server at baseURL (e.g.
// "https://vault.example" or "http://localhost:12345"). Plain HTTP is only
// accepted for loopback hosts: responses contain secrets.
func New(baseURL string, signer ssh.Signer, opts Options) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL %q: %w", baseURL, err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("invalid server URL %q: scheme must be http or https", baseURL)
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return nil, fmt.Errorf("invalid server URL %q: expected scheme://host[:port]", baseURL)
	case u.Path != "" && u.Path != "/":
		// A path prefix would be rewritten by the proxy, breaking signatures.
		return nil, fmt.Errorf("invalid server URL %q: a path prefix is not supported", baseURL)
	case u.Scheme == "http" && !isLoopback(u.Hostname()):
		return nil, fmt.Errorf("refusing plain HTTP to %s: secrets would travel in clear text, use https", u.Hostname())
	}
	u.Path = ""

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		pem, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificate found", opts.CAFile)
		}
		tlsConfig.RootCAs = pool
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	transport.Proxy = nil // the Host header and path must reach the server unchanged
	return &Client{
		base:   u,
		signer: signer,
		now:    time.Now,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// A redirect would go unsigned (and possibly elsewhere).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// APIError is a non-2xx response.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if e.Status == http.StatusUnauthorized {
		return fmt.Sprintf("%d: authentication failed (is the key registered, not revoked nor expired, and the clock on time?)", e.Status)
	}
	return fmt.Sprintf("%d: %s", e.Status, msg)
}

// Do sends a signed request. path is the escaped request URI ("/credentials",
// "/by-name/my%20db"). It returns the response body of a 2xx response, and
// an *APIError otherwise.
func (c *Client) Do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	u := *c.base
	ref, err := url.Parse(path)
	if err != nil || ref.Scheme != "" || ref.Host != "" || !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("invalid request path %q", path)
	}
	u.Path, u.RawPath, u.RawQuery = ref.Path, ref.RawPath, ref.RawQuery

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	auth, err := apisig.SignRequest(c.signer, method, req.URL.RequestURI(), req.URL.Host, body, c.now())
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Digest", apisig.Digest(body))

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxResponseSize {
		return nil, errors.New("response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{Status: resp.StatusCode}
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil {
			apiErr.Message = e.Error
		}
		return nil, apiErr
	}
	return data, nil
}

// CredentialPath returns the API path of a credential designated by its id
// (all ASCII digits) or its name, with suffix appended ("" or "/raw").
// Names are percent-encoded byte by byte, except unreserved characters
// (A-Z a-z 0-9 - . _ ~); the names "." and ".." are fully encoded, since
// they would otherwise be read as path segments. See spec/PROTOCOL.md.
func CredentialPath(ref, suffix string) string {
	if isID(ref) {
		return "/credentials/" + ref + suffix
	}
	return "/by-name/" + escapeName(ref) + suffix
}

func isID(ref string) bool {
	if ref == "" {
		return false
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] < '0' || ref[i] > '9' {
			return false
		}
	}
	return true
}

func escapeName(name string) string {
	switch name {
	case ".":
		return "%2E"
	case "..":
		return "%2E%2E"
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
