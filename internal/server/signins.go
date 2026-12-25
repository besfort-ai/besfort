package server

import (
	"net/http"

	"github.com/besfort-ai/besfort/web/views"
)

// The page with the browsers in which a person is signed in.
func (s *Server) signInsPage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	all, err := s.store.SignIns(r.Context(), *u, s.sessionToken(r))
	if err != nil {
		s.log.ErrorContext(r.Context(), "reading the sign-ins failed", "err", err)
		s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot read your sign-ins at the moment. Try again in a minute.")
		return
	}
	var v []views.OpenSignIn
	for _, one := range all {
		v = append(v, views.OpenSignIn{Since: one.Since.UTC(), Until: one.Until.UTC(), This: one.This})
	}
	if p, ok := s.userPage(w, r, u, "Your sign-ins", ""); ok {
		s.render(w, r, http.StatusOK, views.SignInsPage(p, viewUser(*u), v))
	}
}

func (s *Server) signInsEnd(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	ended, err := s.store.EndSignIns(r.Context(), *u, s.sessionToken(r))
	if err != nil {
		s.log.ErrorContext(r.Context(), "ending sign-ins failed", "err", err)
		s.problemWay(w, r, http.StatusServiceUnavailable, "Not available right now", "Your other sign-ins are still there. Go back and try again in a minute.", back(r))
		return
	}
	s.log.InfoContext(r.Context(), "a person ended their other sign-ins", "tenant", u.TenantID, "user", u.ID, "ended", ended)
	http.Redirect(w, r, "/sign-ins", http.StatusSeeOther)
}

func (s *Server) sessionToken(r *http.Request) string {
	c, err := r.Cookie(s.sessionCookie())
	if err != nil {
		return ""
	}
	return c.Value
}
