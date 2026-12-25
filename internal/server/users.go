package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// People decides who may use Besfort. *people.People implements it.
type People interface {
	List(ctx context.Context, tenantID string) ([]people.Person, error)
	SetRole(ctx context.Context, by store.User, id, role string) error
	Remove(ctx context.Context, by store.User, id string) error
	Restore(ctx context.Context, by store.User, id string) error
	SignOut(ctx context.Context, by store.User, id string) error
}

// WithPeople adds the page "Users". Call it before Handler.
func (s *Server) WithPeople(p People) *Server {
	s.people = p
	return s
}

const askForUsers = "Ask an admin of your organization to change who may use Besfort."

// onlyHere says whether a name or an address leads each computer to itself.
func onlyHere(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || err == nil && ip.Unmap().IsLoopback()
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	u := s.admin(w, r, askForUsers)
	if u == nil {
		return
	}
	all, err := s.people.List(r.Context(), u.TenantID)
	if err != nil {
		s.usersFailed(w, r, err)
		return
	}
	admins := 0
	for _, p := range all {
		if p.Role == store.Admin && !p.Removed {
			admins++
		}
	}
	v := views.Users{Address: s.cfg.PublicURL.String(), OnlyHere: onlyHere(s.cfg.PublicURL.Hostname())}
	for _, p := range all {
		v.People = append(v.People, views.Person{
			ID: p.ID, User: views.User{Name: p.Name, Email: p.Email, Role: p.Role}, Guest: p.Guest == store.GuestYes, LastSignIn: p.LastSignIn.UTC(),
			Removed: p.Removed, You: p.ID == u.ID, LastAdmin: admins == 1 && p.Role == store.Admin && !p.Removed,
		})
		// Dev sign-in has no guests, so nothing is missing there.
		if p.First && p.Guest == "" && p.Role == store.Admin && !p.Removed && u.IdP == "entra" {
			v.FirstAdmin = p.Name
		}
	}
	if p, ok := s.userPage(w, r, u, "Users", "users"); ok {
		s.render(w, r, http.StatusOK, views.UsersPage(p, viewUser(*u), v))
	}
}

func (s *Server) userRole(w http.ResponseWriter, r *http.Request) {
	role := ""
	r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
	switch r.PostFormValue("role") {
	case store.Admin:
		role = store.Admin
	case store.Viewer:
		role = store.Viewer
	default:
		s.problemWay(w, r, http.StatusBadRequest, "No such role", "Nothing was changed. A person is an admin or a viewer.", views.Way{URL: "/users", Text: "See the users"})
		return
	}
	s.changeUser(w, r, "a role was changed", func(u store.User, id string) error { return s.people.SetRole(r.Context(), u, id, role) })
}

func (s *Server) userRemove(w http.ResponseWriter, r *http.Request) {
	s.changeUser(w, r, "a person was removed", func(u store.User, id string) error {
		err := s.people.Remove(r.Context(), u, id)
		if err == nil && s.ai != nil {
			s.ai.StopPerson(u.TenantID, id)
		}
		return err
	})
}

func (s *Server) userRestore(w http.ResponseWriter, r *http.Request) {
	s.changeUser(w, r, "a person was let in again", func(u store.User, id string) error { return s.people.Restore(r.Context(), u, id) })
}

func (s *Server) userSignOut(w http.ResponseWriter, r *http.Request) {
	s.changeUser(w, r, "a person was signed out", func(u store.User, id string) error { return s.people.SignOut(r.Context(), u, id) })
}

func (s *Server) changeUser(w http.ResponseWriter, r *http.Request, done string, change func(u store.User, id string) error) {
	u := s.admin(w, r, askForUsers)
	if u == nil {
		return
	}
	id := r.PathValue("id")
	switch err := change(*u, id); {
	case errors.Is(err, people.ErrLastAdmin):
		s.problemWay(w, r, http.StatusConflict, "This is the only admin", "Nothing was changed. Make somebody else an admin first.", views.Way{URL: "/users", Text: "See the users"})
	case errors.Is(err, people.ErrNotAdmin):
		s.problem(w, r, http.StatusForbidden, "Only an admin can do this", askForUsers)
	case errors.Is(err, people.ErrNoPerson):
		// The same answer for somebody of another organization, so that nobody learns they exist.
		s.problemWay(w, r, http.StatusNotFound, "Not found", "This person is not in your organization, or an admin removed them. Look at the page \"Users\" again.", views.Way{URL: "/users", Text: "See the users"})
	case err != nil:
		s.usersFailed(w, r, err)
	default:
		s.log.InfoContext(r.Context(), done, "tenant", u.TenantID, "user", u.ID, "whom", id)
		next := "/users"
		if id == u.ID { // they may not see that page any more
			next = "/"
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	}
}

func (s *Server) usersFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "reading or changing users failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot read or change the users at the moment. Nothing was changed. Try again in a minute.")
}
