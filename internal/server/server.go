// Package server exposes the credential store over HTTP: a JSON API and a
// server-rendered administration interface.
package server

import (
	"bytes"
	"cmp"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RaoH37/rvault/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	// date formats a timestamp for the admin pages; zero means never.
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	// datetimeLocal formats a timestamp as the value of a datetime-local
	// input; zero gives an empty value.
	"datetimeLocal": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Local().Format(datetimeLocalLayout)
	},
}).ParseFS(templateFS, "templates/*.html"))

// maxBodySize bounds request bodies: the largest credential plus room for
// the other fields and encoding overhead (form URL-encoding can triple size).
const maxBodySize = 3*store.MaxContentSize + 64<<10

// Options configures the HTTP handlers.
type Options struct {
	// AllowedHosts lists the host names accepted in the Host header, in
	// addition to loopback names and addresses.
	AllowedHosts []string
	// TrustedProxies lists the reverse proxies whose X-Forwarded-For
	// header is trusted to determine the client address.
	TrustedProxies []netip.Prefix
}

// Server serves the API and the admin interface.
type Server struct {
	store  *store.Store
	logger *slog.Logger
	opts   Options

	now func() time.Time

	// Admin interface only.
	sessions *sessionStore
	limiter  *loginLimiter
	argon    chan struct{} // single password-hashing slot

	// API only.
	started time.Time
	nonces  *nonceCache
	touchMu sync.Mutex
	touched map[int64]time.Time // last recorded use per key
}

// NewAPI returns the handler of the JSON API, with all security middleware
// applied. Every request must be signed by an API key.
func NewAPI(st *store.Store, logger *slog.Logger, opts Options) http.Handler {
	s := newAPI(st, logger, opts, time.Now)
	return s.middleware(s.authenticate(s.apiRoutes()))
}

// newAPI builds the API server with a clock, for tests.
func newAPI(st *store.Store, logger *slog.Logger, opts Options, now func() time.Time) *Server {
	return &Server{
		store:   st,
		logger:  logger.With("listener", "api"),
		opts:    opts,
		now:     now,
		started: now().Truncate(time.Second),
		nonces:  &nonceCache{m: make(map[string]int64)},
		touched: make(map[int64]time.Time),
	}
}

func (s *Server) apiRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /credentials", s.apiList)
	mux.HandleFunc("GET /credentials/{id}", s.apiGet)
	mux.HandleFunc("GET /credentials/{id}/raw", s.apiRaw)
	mux.HandleFunc("GET /by-name/{name}", s.apiGet)
	mux.HandleFunc("GET /by-name/{name}/raw", s.apiRaw)
	mux.HandleFunc("POST /credentials", s.apiCreate)
	mux.HandleFunc("PUT /credentials/{id}", s.apiUpdate)
	mux.HandleFunc("DELETE /credentials/{id}", s.apiDelete)
	return mux
}

// NewAdmin returns the handler of the admin interface, with all security
// middleware applied. Every page but the login page requires a session.
func NewAdmin(st *store.Store, logger *slog.Logger, opts Options) http.Handler {
	s := newAdmin(st, logger, opts, time.Now)
	return s.middleware(s.adminRoutes())
}

// newAdmin builds the admin server with a clock, for tests.
func newAdmin(st *store.Store, logger *slog.Logger, opts Options, now func() time.Time) *Server {
	return &Server{
		store:    st,
		logger:   logger.With("listener", "admin"),
		opts:     opts,
		now:      now,
		sessions: newSessionStore(now),
		limiter:  newLoginLimiter(now),
		argon:    make(chan struct{}, 1),
	}
}

func (s *Server) adminRoutes() http.Handler {
	private := http.NewServeMux()
	private.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin", http.StatusFound)
	})
	private.HandleFunc("GET /admin", s.adminList)
	private.HandleFunc("GET /admin/new", s.adminNew)
	private.HandleFunc("POST /admin/new", s.adminCreate)
	private.HandleFunc("GET /admin/account", s.accountForm)
	private.HandleFunc("POST /admin/account", s.accountUpdate)
	private.HandleFunc("POST /admin/logout", s.logout)
	private.HandleFunc("GET /admin/keys", s.keysList)
	private.HandleFunc("GET /admin/keys/new", s.keysNew)
	private.HandleFunc("POST /admin/keys", s.keysAdd)
	private.HandleFunc("POST /admin/keys/{id}/revoke", s.keysRevoke)
	private.HandleFunc("POST /admin/keys/{id}/expiry", s.keysSetExpiry)
	private.HandleFunc("GET /admin/{id}", s.adminEdit)
	private.HandleFunc("POST /admin/{id}", s.adminUpdate)
	private.HandleFunc("POST /admin/{id}/delete", s.adminDelete)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/login", s.loginForm)
	mux.HandleFunc("POST /admin/login", s.login)
	mux.Handle("/", s.requireSession(private))
	return mux
}

// middleware wraps h, outermost first: log every request (including
// rejected ones), set the security headers, reject unexpected Host headers
// (DNS rebinding), then cross-origin browser requests (CSRF).
func (s *Server) middleware(h http.Handler) http.Handler {
	h = http.NewCrossOriginProtection().Handler(h)
	h = s.checkHost(h)
	h = securityHeaders(h)
	h = s.logRequests(h)
	return h
}

// checkHost rejects requests whose Host header is neither a loopback name or
// address nor one of the allowed hosts, which defeats DNS rebinding attacks
// from malicious web pages.
func (s *Server) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host, s.opts.AllowedHosts) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hostAllowed(hostport string, allowed []string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(host, strings.TrimSuffix(a, ".")) {
			return true
		}
	}
	return false
}

// clientIP returns the address of the client. X-Forwarded-For is used only
// when the connection comes from a trusted proxy, and is read from right to
// left: the rightmost address that is not a trusted proxy is the client
// (entries further left are supplied by the client and can be forged).
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	peer := ap.Addr().Unmap()
	if !isTrusted(peer, trusted) {
		return peer.String()
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			// Malformed entry: do not guess, report the last trusted hop.
			break
		}
		peer = a.Unmap()
		if !isTrusted(peer, trusted) {
			break
		}
	}
	return peer.String()
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// securityHeaders sets defensive headers on every response. Responses
// contain secrets: they must never be cached, framed or sniffed.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		info := &requestInfo{}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), requestInfoKey{}, info)))
		// Never log query strings or bodies: they may contain secrets.
		attrs := []any{
			"remote", clientIP(r, s.opts.TrustedProxies),
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration", time.Since(start).Round(time.Microsecond),
		}
		if info.key != "" {
			attrs = append(attrs, "key", info.key)
		}
		s.logger.Info("request", attrs...)
	})
}

// ---------- API ----------

// credentialInput is the API request body. A dedicated type prevents
// clients from setting server-managed fields such as id or timestamps.
type credentialInput struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Format      store.Format `json:"format"`
	Credentials string       `json:"credentials"`
	// Filename is the name of the file the content was read from. It is not
	// stored: when format is empty, its extension gives the format.
	Filename string `json:"filename,omitempty"`
}

func (in credentialInput) toCredential(id int64) *store.Credential {
	format := in.Format
	if strings.TrimSpace(string(format)) == "" && in.Filename != "" {
		format = store.FormatFromFilename(in.Filename)
	}
	return &store.Credential{
		ID:          id,
		Name:        in.Name,
		Description: in.Description,
		Format:      format,
		Content:     in.Credentials,
	}
}

type errorResponse struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *store.ValidationError
	var mbe *http.MaxBytesError
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errorResponse{err.Error()})
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, errorResponse{ve.Error()})
	case errors.As(err, &mbe):
		writeJSON(w, http.StatusRequestEntityTooLarge, errorResponse{"request body too large"})
	default:
		s.logger.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
	}
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, &store.ValidationError{Field: "id", Msg: "must be a positive integer"}
	}
	return id, nil
}

// lookup finds the credential designated by the {id} or {name} path value.
func (s *Server) lookup(r *http.Request) (*store.Credential, error) {
	if name := r.PathValue("name"); name != "" {
		return s.store.GetByName(r.Context(), name)
	}
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	return s.store.Get(r.Context(), id)
}

func (s *Server) apiList(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.List(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) apiGet(w http.ResponseWriter, r *http.Request) {
	c, err := s.lookup(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// apiRaw serves only the credential content, with the Content-Type of its
// format, e.g. curl -s localhost:12345/credentials/1/raw > config.yaml
func (s *Server) apiRaw(w http.ResponseWriter, r *http.Request) {
	c, err := s.lookup(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", c.Format.ContentType())
	w.Header().Set("Content-Disposition", "inline")
	_, _ = io.WriteString(w, c.Content)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return &store.ValidationError{Msg: "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodySize))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return &store.ValidationError{Msg: "invalid JSON body: " + err.Error()}
	}
	if dec.More() {
		return &store.ValidationError{Msg: "invalid JSON body: unexpected data after object"}
	}
	return nil
}

func (s *Server) apiCreate(w http.ResponseWriter, r *http.Request) {
	var in credentialInput
	if err := decodeJSON(w, r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	c := in.toCredential(0)
	if err := s.store.Create(r.Context(), c); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/credentials/"+strconv.FormatInt(c.ID, 10))
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) apiUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	var in credentialInput
	if err := decodeJSON(w, r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.store.Update(r.Context(), in.toCredential(id)); err != nil {
		s.writeError(w, r, err)
		return
	}
	c, err := s.store.Get(r.Context(), id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) apiDelete(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.store.Delete(r.Context(), id); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- Admin interface ----------

type pageData struct {
	Title   string
	List    []store.Credential
	Cred    *store.Credential
	Formats []store.Format
	Error   string
	Flash   string
	IsNew   bool

	// ListView holds the search and sort state of the credential list.
	ListView *listView

	// LoginValue pre-fills login fields.
	LoginValue string

	// API keys page.
	Keys        []store.APIKey
	Permissions []store.Permission
	KeyForm     keyForm
	// User is the signed-in admin; MustChange is set while the bootstrap
	// credentials are in use. Both are filled in by render.
	User       string
	MustChange bool
}

var flashMessages = map[string]string{
	"created": "Credential created.",
	"updated": "Credential updated.",
	"deleted": "Credential deleted.",
	"account": "Account updated. Other sessions have been signed out.",
	"logout":  "Signed out.",

	"key-added":   "API key added.",
	"key-revoked": "API key revoked.",
	"key-expiry":  "API key expiry updated.",
}

// render executes the template into a buffer first, so that a template error
// never results in a half-written page.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, d pageData) {
	d.Formats = store.Formats
	if sess, _, ok := currentSession(r); ok {
		d.User, d.MustChange = sess.login, sess.mustChange
	}
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, d); err != nil {
		s.logger.Error("render template", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, err error) {
	var mbe *http.MaxBytesError
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	case errors.As(err, &mbe):
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
	default:
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			http.Error(w, ve.Error(), http.StatusBadRequest)
			return
		}
		s.logger.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// credentialList is the credential list of the admin home page.
var credentialList = &listSpec[store.Credential]{
	path:        "/admin",
	one:         "credential",
	many:        "credentials",
	newHref:     "/admin/new",
	placeholder: "Search by name, description, format or ID",
	defaultSort: "name",
	sorts: map[sortKey]sortDef[store.Credential]{
		"id":     {cmp: func(a, b store.Credential) int { return cmp.Compare(a.ID, b.ID) }},
		"name":   {cmp: func(a, b store.Credential) int { return byNameFold(a.Name, a.ID, b.Name, b.ID) }},
		"format": {cmp: func(a, b store.Credential) int { return cmp.Compare(a.Format, b.Format) }},
		// Most recently updated first.
		"updated": {cmp: func(a, b store.Credential) int { return a.UpdatedAt.Compare(b.UpdatedAt) }, desc: true},
	},
	tiebreak: func(a, b store.Credential) int { return byNameFold(a.Name, a.ID, b.Name, b.ID) },
	fields: func(c store.Credential) []string {
		return []string{strconv.FormatInt(c.ID, 10), c.Name, c.Description, string(c.Format)}
	},
	columns: []column{
		{label: "ID", key: "id"},
		{label: "Name", key: "name"},
		{label: "Format", key: "format"},
		{label: "Description", hideSmall: true},
		{label: "Updated", key: "updated", hideSmall: true},
		{label: "API", hideSmall: true},
	},
}

func (s *Server) adminList(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.List(r.Context())
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	page, view := credentialList.build(list, credentialList.parse(r.URL.Query()))
	s.render(w, r, http.StatusOK, "list.html", pageData{
		Title:    "Credentials",
		List:     page,
		ListView: view,
		Flash:    flashMessages[r.URL.Query().Get("ok")],
	})
}

func (s *Server) adminNew(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "edit.html", pageData{
		Title: "New credential",
		Cred:  &store.Credential{Format: store.FormatJSON},
		IsNew: true,
	})
}

func credentialFromForm(w http.ResponseWriter, r *http.Request) (*store.Credential, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	if err := r.ParseForm(); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, err
		}
		return nil, &store.ValidationError{Msg: "invalid form data"}
	}
	return &store.Credential{
		Name:        r.PostFormValue("name"),
		Description: r.PostFormValue("description"),
		Format:      store.Format(r.PostFormValue("format")),
		// Browsers submit textarea line breaks as CRLF.
		Content: strings.ReplaceAll(r.PostFormValue("credentials"), "\r\n", "\n"),
	}, nil
}

func (s *Server) adminCreate(w http.ResponseWriter, r *http.Request) {
	c, err := credentialFromForm(w, r)
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	if err := s.store.Create(r.Context(), c); err != nil {
		s.formError(w, r, c, true, err)
		return
	}
	http.Redirect(w, r, "/admin?ok=created", http.StatusSeeOther)
}

func (s *Server) adminEdit(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := s.store.Get(r.Context(), id)
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "edit.html", pageData{Title: c.Name, Cred: c})
}

func (s *Server) adminUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := credentialFromForm(w, r)
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	c.ID = id
	if err := s.store.Update(r.Context(), c); err != nil {
		s.formError(w, r, c, false, err)
		return
	}
	http.Redirect(w, r, "/admin?ok=updated", http.StatusSeeOther)
}

func (s *Server) adminDelete(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.store.Delete(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.adminError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin?ok=deleted", http.StatusSeeOther)
}

// formError re-renders the form with the user's input and the validation
// message, or fails with a generic error for anything else.
func (s *Server) formError(w http.ResponseWriter, r *http.Request, c *store.Credential, isNew bool, err error) {
	var ve *store.ValidationError
	if !errors.As(err, &ve) {
		s.adminError(w, r, err)
		return
	}
	title := "New credential"
	if !isNew {
		title = c.Name
	}
	s.render(w, r, http.StatusBadRequest, "edit.html", pageData{Title: title, Cred: c, IsNew: isNew, Error: ve.Error()})
}
