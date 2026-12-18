package server

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RaoH37/rvault/internal/store"
)

// keyForm holds the input of the "add key" form, to re-display it on error.
type keyForm struct {
	Name       string
	PublicKey  string
	Permission store.Permission
	ExpiresAt  string // as typed: "2006-01-02T15:04", "2006-01-02" or ""
}

// datetimeLocalLayout is the value format of a datetime-local input.
const datetimeLocalLayout = "2006-01-02T15:04"

// expiryLayouts are the accepted forms of the expiry fields: the value of a
// datetime-local input, or a date alone (midnight), in the server time zone.
var expiryLayouts = []string{datetimeLocalLayout, "2006-01-02T15:04:05", "2006-01-02"}

// expiryString formats an expiry for the audit log.
func expiryString(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format(time.RFC3339)
}

// parseExpiry parses the optional expiry of the "add key" form; an empty
// value means the key never expires.
func parseExpiry(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, nil
	}
	for _, layout := range expiryLayouts {
		if t, err := time.ParseInLocation(layout, v, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, &store.ValidationError{Field: "expires_at", Msg: "must be a date and time, e.g. 2027-01-31T18:00"}
}

// Key statuses, as shown in the list and matched by the search.
const (
	keyActive    = "active"
	keyExpired   = "expired"
	keyCorrupted = "integrity check failed"
	keyRevoked   = "revoked"
)

// keyStatusRank orders statuses: usable keys first, revoked ones last.
var keyStatusRank = map[string]int{keyActive: 0, keyExpired: 1, keyCorrupted: 2, keyRevoked: 3}

func keyStatus(k *store.APIKey, now time.Time) string {
	switch {
	case k.Corrupted:
		return keyCorrupted
	case k.Revoked():
		return keyRevoked
	case k.ExpiredAt(now):
		return keyExpired
	}
	return keyActive
}

// cmpExpiry orders expiry dates, a key that never expires last.
func cmpExpiry(a, b time.Time) int {
	switch {
	case a.IsZero() && b.IsZero():
		return 0
	case a.IsZero():
		return 1
	case b.IsZero():
		return -1
	}
	return a.Compare(b)
}

// keyList returns the API key list; statuses are computed at now.
func keyList(now time.Time) *listSpec[store.APIKey] {
	byName := func(a, b store.APIKey) int { return byNameFold(a.Name, a.ID, b.Name, b.ID) }
	return &listSpec[store.APIKey]{
		path:        "/admin/keys",
		one:         "key",
		many:        "keys",
		newHref:     "/admin/keys/new",
		placeholder: "Search by name, comment, fingerprint, permission or status",
		defaultSort: "status",
		sorts: map[sortKey]sortDef[store.APIKey]{
			"name":       {cmp: byName},
			"permission": {cmp: func(a, b store.APIKey) int { return cmp.Compare(a.Permission, b.Permission) }},
			// Most recent first; never used keys last.
			"added": {cmp: func(a, b store.APIKey) int { return a.CreatedAt.Compare(b.CreatedAt) }, desc: true},
			"used":  {cmp: func(a, b store.APIKey) int { return a.LastUsedAt.Compare(b.LastUsedAt) }, desc: true},
			// Soonest first; keys that never expire last.
			"expires": {cmp: func(a, b store.APIKey) int { return cmpExpiry(a.ExpiresAt, b.ExpiresAt) }},
			"status": {cmp: func(a, b store.APIKey) int {
				return cmp.Compare(keyStatusRank[keyStatus(&a, now)], keyStatusRank[keyStatus(&b, now)])
			}},
		},
		tiebreak: byName,
		fields: func(k store.APIKey) []string {
			return []string{strconv.FormatInt(k.ID, 10), k.Name, k.Comment, k.Fingerprint, k.Type,
				string(k.Permission), keyStatus(&k, now)}
		},
		columns: []column{
			{label: "Name", key: "name"},
			{label: "Permission", key: "permission"},
			{label: "Fingerprint"},
			{label: "Added", key: "added", hideSmall: true},
			{label: "Last used", key: "used", hideSmall: true},
			{label: "Expires", key: "expires"},
			{label: "Status", key: "status"},
			{label: ""},
		},
	}
}

// keysPage renders the API key list in the view of params, read from the
// query string or from the hidden fields of a row action.
func (s *Server) keysPage(w http.ResponseWriter, r *http.Request, status int, params url.Values, errMsg string) {
	keys, err := s.store.KeyList(r.Context())
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	spec := keyList(s.now())
	rows, view := spec.build(keys, spec.parse(params))
	s.render(w, r, status, "keys.html", pageData{
		Title:    "API keys",
		Keys:     rows,
		ListView: view,
		Error:    errMsg,
		Flash:    flashMessages[r.URL.Query().Get("ok")],
	})
}

// keysBack returns the list URL in the view kept by the hidden fields of a
// row action form, with the flash message ok.
func (s *Server) keysBack(r *http.Request, ok string) string {
	spec := keyList(s.now())
	return spec.url(spec.parse(r.PostForm), "ok", ok)
}

func (s *Server) keysList(w http.ResponseWriter, r *http.Request) {
	s.keysPage(w, r, http.StatusOK, r.URL.Query(), "")
}

// keysNewPage renders the "add key" form.
func (s *Server) keysNewPage(w http.ResponseWriter, r *http.Request, status int, form keyForm, errMsg string) {
	if form.Permission == "" {
		form.Permission = store.PermRead
	}
	s.render(w, r, status, "key_new.html", pageData{
		Title:       "New API key",
		Permissions: store.Permissions,
		KeyForm:     form,
		Error:       errMsg,
	})
}

func (s *Server) keysNew(w http.ResponseWriter, r *http.Request) {
	s.keysNewPage(w, r, http.StatusOK, keyForm{}, "")
}

func (s *Server) keysAdd(w http.ResponseWriter, r *http.Request) {
	if err := parseSmallForm(w, r); err != nil {
		s.adminError(w, r, err)
		return
	}
	form := keyForm{
		Name:       r.PostFormValue("name"),
		PublicKey:  strings.TrimSpace(r.PostFormValue("public_key")),
		Permission: store.Permission(r.PostFormValue("permission")),
		ExpiresAt:  strings.TrimSpace(r.PostFormValue("expires_at")),
	}
	k, err := s.addKey(r, form)
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			s.keysNewPage(w, r, http.StatusBadRequest, form, ve.Error())
			return
		}
		s.adminError(w, r, err)
		return
	}
	sess, _, _ := currentSession(r)
	s.audit(r, "api_key_added", "by", sess.login, "key_id", k.ID, "key_name", k.Name,
		"fingerprint", k.Fingerprint, "permission", string(k.Permission), "expires_at", expiryString(k.ExpiresAt))
	http.Redirect(w, r, "/admin/keys?ok=key-added", http.StatusSeeOther)
}

func (s *Server) addKey(r *http.Request, form keyForm) (*store.APIKey, error) {
	expires, err := parseExpiry(form.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return s.store.KeyAdd(r.Context(), form.Name, form.PublicKey, form.Permission, expires)
}

func (s *Server) keysSetExpiry(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	if err := parseSmallForm(w, r); err != nil {
		s.adminError(w, r, err)
		return
	}
	// Look the key up first, for the audit log.
	keys, err := s.store.KeyList(r.Context())
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	var old *store.APIKey
	for i := range keys {
		if keys[i].ID == id {
			old = &keys[i]
		}
	}
	if old == nil || old.Revoked() {
		http.NotFound(w, r)
		return
	}
	k, err := s.setExpiry(r, id, r.PostFormValue("expires_at"))
	if err != nil {
		var ve *store.ValidationError
		switch {
		case errors.As(err, &ve):
			s.keysPage(w, r, http.StatusBadRequest, r.PostForm, old.Name+": "+ve.Error())
		case errors.Is(err, store.ErrKeyNotFound):
			http.NotFound(w, r)
		default:
			s.adminError(w, r, err)
		}
		return
	}
	sess, _, _ := currentSession(r)
	s.audit(r, "api_key_expiry_changed", "by", sess.login, "key_id", k.ID, "key_name", k.Name,
		"fingerprint", k.Fingerprint, "old_expires_at", expiryString(old.ExpiresAt), "expires_at", expiryString(k.ExpiresAt))
	http.Redirect(w, r, s.keysBack(r, "key-expiry"), http.StatusSeeOther)
}

func (s *Server) setExpiry(r *http.Request, id int64, value string) (*store.APIKey, error) {
	expires, err := parseExpiry(value)
	if err != nil {
		return nil, err
	}
	return s.store.KeySetExpiry(r.Context(), id, expires)
}

func (s *Server) keysRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	if err := parseSmallForm(w, r); err != nil {
		s.adminError(w, r, err)
		return
	}
	// Look the key up first, for the audit log.
	var target *store.APIKey
	keys, err := s.store.KeyList(r.Context())
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	for i := range keys {
		if keys[i].ID == id {
			target = &keys[i]
		}
	}
	if target == nil {
		http.NotFound(w, r)
		return
	}
	if err := s.store.KeyRevoke(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrKeyNotFound) {
			http.NotFound(w, r)
			return
		}
		s.adminError(w, r, err)
		return
	}
	sess, _, _ := currentSession(r)
	s.audit(r, "api_key_revoked", "by", sess.login, "key_id", id, "key_name", target.Name,
		"fingerprint", target.Fingerprint)
	http.Redirect(w, r, s.keysBack(r, "key-revoked"), http.StatusSeeOther)
}
