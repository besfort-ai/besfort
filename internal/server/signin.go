package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

func (s *Server) sessionCookie() string {
	if s.cfg.SecureCookies() {
		return "__Host-besfort_session"
	}
	return "besfort_session" // local http run: browsers refuse __Host- without https
}

func (s *Server) stateCookie() string {
	if s.cfg.SecureCookies() {
		return "__Host-besfort_signin"
	}
	return "besfort_signin"
}

// undoneCookie is there from a button that did nothing until the next page of somebody who is signed in.
func (s *Server) undoneCookie() string {
	if s.cfg.SecureCookies() {
		return "__Host-besfort_undone"
	}
	return "besfort_undone"
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, expires time.Time) {
	c := &http.Cookie{ //nolint:gosec // Secure is false only on a local http run (config refuses http elsewhere).
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies(),
		// Lax, not Strict: the return from the identity provider is a cross-site
		// navigation and must carry the sign-in cookie. Every change is a POST that the
		// cross-origin check guards.
		SameSite: http.SameSiteLaxMode,
	}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.Expires = expires
	}
	http.SetCookie(w, c)
}

// currentUser returns the signed-in user, or nil. An error means that nobody can say now.
func (s *Server) currentUser(r *http.Request) (*store.User, error) {
	c, err := r.Cookie(s.sessionCookie())
	if err != nil || c.Value == "" {
		return nil, nil
	}
	// A database that went silent does not answer at all, and the page must still say something.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	u, err := s.store.UserBySession(ctx, c.Value)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !s.cfg.StillAllowed(u.IdP, u.IdPTenantID) {
		return nil, nil // the list of organizations changed after this person signed in
	}
	return &u, nil
}

// needUser returns the signed-in user. For everybody else it answers the request and returns nil.
func (s *Server) needUser(w http.ResponseWriter, r *http.Request) *store.User {
	u, err := s.currentUser(r)
	switch {
	case err != nil:
		s.sessionFailed(w, r, err)
	case u == nil:
		s.signInAgain(w, r)
	}
	return u
}

// signInAgain leads to the sign-in and from there back to this page. When the request was a button, that page then says
// that nothing has changed.
func (s *Server) signInAgain(w http.ResponseWriter, r *http.Request) {
	signIn, next := "/signin", r.URL.RequestURI()
	button := r.Method != http.MethodGet && r.Method != http.MethodHead
	if button {
		next = pageOf(r)
	}
	if next = ownPage(next); next != "/" {
		signIn += "?" + url.Values{"next": {next}}.Encode()
	}
	if button {
		s.setCookie(w, s.undoneCookie(), "1", time.Now().Add(store.LoginTTL))
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", signIn) // the whole page goes there, not only a part of it
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, signIn, http.StatusSeeOther)
}

// pageOf returns the page that has the form of this request. Nothing is at the address of a button.
func pageOf(r *http.Request) string {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/oauth/authorize":
		return r.URL.RequestURI() // what the AI client asks for stands in it
	case len(parts) == 3 && parts[0] == "clients" && parts[2] == "devices":
		return r.URL.Path
	}
	return "/" + parts[0]
}

// undone says once, on the first page after a sign-in, that a button did nothing because the person was signed out.
func (s *Server) undone(w http.ResponseWriter, r *http.Request) bool {
	if _, err := r.Cookie(s.undoneCookie()); err != nil || r.Method != http.MethodGet || r.Header.Get("HX-Request") == "true" {
		return false
	}
	s.setCookie(w, s.undoneCookie(), "", time.Time{})
	return true
}

// ownPage returns next if it is a page of this server that can follow the sign-in, and "/" for
// everything else. next comes from an address anybody can write, so it must never lead to
// another server. Browsers read "//x", "/\x" and "/<tab>/x" as the server x.
func ownPage(next string) string {
	u, err := url.Parse(next) // refuses control characters
	if err != nil || len(next) > 4000 || u.Scheme != "" || u.Host != "" || u.User != nil || strings.Contains(next, "\\") ||
		!strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	switch first, _, _ := strings.Cut(path.Clean(u.Path)[1:], "/"); first {
	case "signin", "signout", "auth", "dev": // steps of the sign-in itself
		return "/"
	}
	return next
}

func (s *Server) sessionFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "session lookup failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot check your sign-in at the moment. Try again in a minute.")
}

func viewUser(u store.User) views.User {
	return views.User{ID: u.ID, Name: u.DisplayName, Email: u.Email, Role: u.Role, TenantName: u.TenantName, NoAdmin: u.NoAdmin, MayConnect: u.Role == store.Admin}
}

func (s *Server) signInPage(w http.ResponseWriter, r *http.Request) {
	u, err := s.currentUser(r)
	if err != nil {
		s.sessionFailed(w, r, err)
		return
	}
	if u != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderSignIn(w, r, http.StatusOK, ownPage(r.URL.Query().Get("next")), "")
}

func (s *Server) renderSignIn(w http.ResponseWriter, r *http.Request, status int, next, problem string) {
	var opts []views.SignInOption
	for _, id := range s.order {
		opts = append(opts, views.SignInOption{ID: id, Label: s.providers[id].Label()})
	}
	s.render(w, r, status, views.SignIn(s.page("Sign in"), opts, next, problem))
}

// startSignIn stores state, nonce and PKCE verifier, binds the state to this browser with
// a cookie, and sends the browser to the identity provider.
func (s *Server) startSignIn(w http.ResponseWriter, r *http.Request) {
	p, ok := s.providers[r.PathValue("provider")]
	if !ok {
		s.problemWay(w, r, http.StatusNotFound, "Not found", "This sign-in method does not exist.", views.Way{URL: "/signin", Text: "Sign in"})
		return
	}
	if address := s.crowdAddress(r); address != "" && !s.crowd.signIn(address) {
		s.tooMany(w, r)
		return
	}
	ls := store.LoginState{Provider: p.ID(), Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier(), Next: ownPage(r.PostFormValue("next"))}
	state, err := s.store.SaveLoginState(r.Context(), ls)
	if err != nil {
		s.log.ErrorContext(r.Context(), "save login state failed", "err", err)
		s.renderSignIn(w, r, http.StatusServiceUnavailable, ls.Next, "Sign-in is not available right now. Try again in a minute.")
		return
	}
	s.setCookie(w, s.stateCookie(), state, time.Now().Add(store.LoginTTL))
	http.Redirect(w, r, p.AuthURL(state, ls.Nonce, ls.Verifier), http.StatusSeeOther)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.providers[r.PathValue("provider")]
	if !ok {
		s.problemWay(w, r, http.StatusNotFound, "Not found", "This sign-in method does not exist.", views.Way{URL: "/signin", Text: "Sign in"})
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		s.log.WarnContext(r.Context(), "identity provider returned an error", "provider", p.ID(), "error", short(e))
		s.renderSignIn(w, r, http.StatusUnauthorized, "/", "Sign-in was stopped or refused. Try again. If it happens again, tell whoever runs the server. The cause is in its log.")
		return
	}
	state := q.Get("state")
	c, err := r.Cookie(s.stateCookie())
	s.setCookie(w, s.stateCookie(), "", time.Time{})
	if err != nil || state == "" || c.Value != state {
		s.renderSignIn(w, r, http.StatusBadRequest, "/", "This sign-in link is not from this browser or has expired. Try again.")
		return
	}
	ls, err := s.store.TakeLoginState(r.Context(), state)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.ErrorContext(r.Context(), "read login state failed", "err", err)
		s.renderSignIn(w, r, http.StatusServiceUnavailable, "/", "Sign-in is not available right now. Try again in a minute.")
		return
	}
	if err != nil || ls.Provider != p.ID() {
		s.renderSignIn(w, r, http.StatusBadRequest, ownPage(ls.Next), "This sign-in has expired. Try again.")
		return
	}
	id, err := p.Exchange(r.Context(), q.Get("code"), ls.Verifier, ls.Nonce)
	if err != nil {
		if msg, refused := isRefusal(p.ID(), err); refused {
			s.log.WarnContext(r.Context(), "sign-in refused", "provider", p.ID(), "err", err)
			s.renderSignIn(w, r, http.StatusForbidden, ownPage(ls.Next), msg)
			return
		}
		s.log.ErrorContext(r.Context(), "sign-in failed", "provider", p.ID(), "err", short(err.Error()))
		s.renderSignIn(w, r, http.StatusUnauthorized, ownPage(ls.Next), "Sign-in failed. Try again. If it fails again, tell whoever runs the server. The cause is in its log.")
		return
	}
	u, err := s.store.UpsertUser(r.Context(), id)
	if errors.Is(err, store.ErrMaybeGuest) {
		s.log.WarnContext(r.Context(), "sign-in refused", "provider", p.ID(), "err", err)
		s.problemWay(w, r, http.StatusForbidden, "Nobody can become the admin yet", "Microsoft did not say whether you are a guest in this directory, and a guest must not become the first admin of Besfort. Nothing was stored. Whoever runs the server has to add the \"acct\" claim to the app registration of Besfort. Then sign in again.",
			views.Way{URL: "https://github.com/besfort-ai/besfort/blob/main/docs/setup.md#1-register-the-app-in-microsoft-entra", Text: "See how, in point 4"})
		return
	}
	if errors.Is(err, store.ErrRemoved) {
		s.log.WarnContext(r.Context(), "sign-in refused: this person was removed", "provider", p.ID())
		s.problemWay(w, r, http.StatusForbidden, "You have no access", "An admin of your organization removed your access to Besfort. Ask them to let you in again.", views.Way{URL: "/signin", Text: "Sign in with another account"})
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "save user failed", "err", err)
		s.renderSignIn(w, r, http.StatusServiceUnavailable, ownPage(ls.Next), "Sign-in is not available right now. Try again in a minute.")
		return
	}
	token, exp, err := s.store.CreateSession(r.Context(), u)
	if err != nil {
		s.log.ErrorContext(r.Context(), "create session failed", "err", err)
		s.renderSignIn(w, r, http.StatusServiceUnavailable, ownPage(ls.Next), "Sign-in is not available right now. Try again in a minute.")
		return
	}
	s.log.InfoContext(r.Context(), "signed in", "provider", p.ID(), "tenant", u.TenantID, "user", u.ID, "role", u.Role, "guest", cmp.Or(id.Guest, "not said"))
	s.setCookie(w, s.sessionCookie(), token, exp)
	http.Redirect(w, r, ownPage(ls.Next), http.StatusSeeOther)
}

func (s *Server) signOut(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(s.sessionCookie()); err == nil && c.Value != "" {
		if err := s.store.RevokeSession(r.Context(), c.Value); err != nil {
			// The session is still valid, so the cookie stays and signing out can be tried again.
			s.log.ErrorContext(r.Context(), "revoke session failed", "err", err)
			s.problemWay(w, r, http.StatusServiceUnavailable, "You are still signed in", "Signing out did not work. Go back and try again in a minute.", views.Way{URL: "/", Text: "Go back", Back: true})
			return
		}
	}
	s.setCookie(w, s.sessionCookie(), "", time.Time{})
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

// The dev provider's "identity provider" is this form. Registered only when the dev
// provider exists, which config allows only on the local stage.
func (s *Server) devSignInPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.render(w, r, http.StatusOK, views.DevSignIn(s.page("Dev sign-in"), q.Get("state"), q.Get("nonce")))
}

func (s *Server) devSignInPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	code := auth.DevCode(r.PostFormValue("email"), r.PostFormValue("name"), r.PostFormValue("nonce"))
	v := url.Values{"code": {code}, "state": {r.PostFormValue("state")}}
	http.Redirect(w, r, "/auth/callback/dev?"+v.Encode(), http.StatusSeeOther)
}
