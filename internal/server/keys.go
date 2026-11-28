package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/RaoH37/credentials/internal/store"
)

// keyForm holds the input of the "add key" form, to re-display it on error.
type keyForm struct {
	Name       string
	PublicKey  string
	Permission store.Permission
}

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request, status int, form keyForm, errMsg string) {
	keys, err := s.store.KeyList(r.Context())
	if err != nil {
		s.adminError(w, r, err)
		return
	}
	if form.Permission == "" {
		form.Permission = store.PermRead
	}
	s.render(w, r, status, "keys.html", pageData{
		Title:       "API keys",
		Keys:        keys,
		Permissions: store.Permissions,
		KeyForm:     form,
		Error:       errMsg,
		Flash:       flashMessages[r.URL.Query().Get("ok")],
	})
}

func (s *Server) keysList(w http.ResponseWriter, r *http.Request) {
	s.keysPage(w, r, http.StatusOK, keyForm{}, "")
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
	}
	k, err := s.store.KeyAdd(r.Context(), form.Name, form.PublicKey, form.Permission)
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			s.keysPage(w, r, http.StatusBadRequest, form, ve.Error())
			return
		}
		s.adminError(w, r, err)
		return
	}
	sess, _, _ := currentSession(r)
	s.audit(r, "api_key_added", "by", sess.login, "key_id", k.ID, "key_name", k.Name,
		"fingerprint", k.Fingerprint, "permission", string(k.Permission))
	http.Redirect(w, r, "/admin/keys?ok=key-added", http.StatusSeeOther)
}

func (s *Server) keysRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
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
	http.Redirect(w, r, "/admin/keys?ok=key-revoked", http.StatusSeeOther)
}
