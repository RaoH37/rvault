// Package client is a Go client for the credentials API: it signs every
// request with an SSH key (see package apisig).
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
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/RaoH37/credentials/internal/apisig"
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
}

// Options configures New.
type Options struct {
	// CAFile is an optional PEM bundle of extra trusted certificate
	// authorities (e.g. a private CA).
	CAFile string
	// Timeout bounds each request (default 30 s).
	Timeout time.Duration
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
		return fmt.Sprintf("%d: authentication failed (is the key registered and active, and the clock on time?)", e.Status)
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
// (all digits) or its name, with suffix appended ("" or "/raw").
func CredentialPath(ref, suffix string) string {
	if _, err := strconv.ParseInt(ref, 10, 64); err == nil {
		return "/credentials/" + ref + suffix
	}
	return "/by-name/" + url.PathEscape(ref) + suffix
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
