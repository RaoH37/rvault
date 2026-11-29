package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// Errors matched by an *APIError with errors.Is.
var (
	// ErrNotFound: no credential with this id or name.
	ErrNotFound = errors.New("credential not found")
	// ErrUnauthorized: the request was refused (unknown, revoked or
	// expired key, clock skew...). The server logs the reason.
	ErrUnauthorized = errors.New("authentication failed")
	// ErrForbidden: the key is read-only.
	ErrForbidden = errors.New("forbidden")
)

// Is lets errors.Is match ErrNotFound, ErrUnauthorized and ErrForbidden.
func (e *APIError) Is(target error) bool {
	switch target {
	case ErrNotFound:
		return e.Status == http.StatusNotFound
	case ErrUnauthorized:
		return e.Status == http.StatusUnauthorized
	case ErrForbidden:
		return e.Status == http.StatusForbidden
	}
	return false
}

// Credential is a credential as returned by the server. Content is empty in
// the result of List.
type Credential struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Format      string    `json:"format"`
	Content     string    `json:"credentials,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// CredentialInput is the content of Create and Update. Update replaces
// every field.
type CredentialInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Format is txt, json, yaml, toml, env or pem. When empty, the server
	// deduces it from the extension of Filename, else uses txt.
	Format  string `json:"format"`
	Content string `json:"credentials"`
	// Filename is the name of the file Content was read from (not stored).
	Filename string `json:"filename,omitempty"`
}

// List returns all credentials, without their content.
func (c *Client) List(ctx context.Context) ([]Credential, error) {
	var out []Credential
	if err := c.doJSON(ctx, "GET", "/credentials", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Get returns the credential designated by ref, an id (all digits) or a
// name, with its content.
func (c *Client) Get(ctx context.Context, ref string) (*Credential, error) {
	var out Credential
	if err := c.doJSON(ctx, "GET", CredentialPath(ref, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Raw returns the content (the secret) of the credential designated by ref,
// an id (all digits) or a name.
func (c *Client) Raw(ctx context.Context, ref string) ([]byte, error) {
	return c.Do(ctx, "GET", CredentialPath(ref, "/raw"), nil)
}

// Create creates a credential and returns it.
func (c *Client) Create(ctx context.Context, in CredentialInput) (*Credential, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out Credential
	if err := c.doJSON(ctx, "POST", "/credentials", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update replaces every field of the credential id and returns it. To
// change some fields only, Get the credential first.
func (c *Client) Update(ctx context.Context, id int64, in CredentialInput) (*Credential, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out Credential
	if err := c.doJSON(ctx, "PUT", idPath(id), body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete deletes the credential id.
func (c *Client) Delete(ctx context.Context, id int64) error {
	_, err := c.Do(ctx, "DELETE", idPath(id), nil)
	return err
}

func idPath(id int64) string { return "/credentials/" + strconv.FormatInt(id, 10) }

func (c *Client) doJSON(ctx context.Context, method, path string, body []byte, out any) error {
	data, err := c.Do(ctx, method, path, body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}
