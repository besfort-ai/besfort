package server

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

const clientsPath = "/clients"

// clientList shows the connected AI clients.
func (s *Server) clientList(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	list, err := s.oauth.Connections(r.Context(), *u)
	if err != nil {
		s.clientsFailed(w, r, err)
		return
	}
	shown := make([]views.Connection, len(list))
	for i, c := range list {
		const minute = "2 January 2006, 15:04"
		v := views.Connection{ID: c.ID, Name: c.Name, Client: c.ClientName, Host: c.ClientHost, Since: c.Since.UTC().Format(minute), LastUsed: "Never"}
		if !c.LastUsed.IsZero() {
			v.LastUsed = c.LastUsed.UTC().Format(minute)
		}
		if c.UserID != u.ID {
			v.Person = c.UserName + " (" + c.UserEmail + ")"
		}
		shown[i] = v
	}
	if p, ok := s.userPage(w, r, u, "Connected AI clients", "clients"); ok {
		s.render(w, r, http.StatusOK, views.Clients(p, viewUser(*u), s.oauth.Address(), u.Role == store.Admin, shown))
	}
}

func (s *Server) clientRename(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "renamed", func(u store.User, id string) error {
		return s.oauth.Rename(r.Context(), u, id, r.PostFormValue("name"))
	})
}

func (s *Server) clientRemove(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "removed", func(u store.User, id string) error {
		return s.oauth.Remove(r.Context(), u, id, func(tx pgx.Tx, name, person string) error {
			return s.audit.AppendChange(r.Context(), tx, u.TenantID, audit.Change{
				UserID: u.ID, User: u.DisplayName, Role: u.Role, What: audit.ClientRemoved, TargetID: id, Target: name, Of: person,
			})
		})
	})
}

func (s *Server) clientChange(w http.ResponseWriter, r *http.Request, what string, change func(store.User, string) error) {
	u, err := s.currentUser(r)
	if err != nil {
		s.sessionFailed(w, r, err)
		return
	}
	if u == nil {
		s.problem(w, r, http.StatusUnauthorized, "You are signed out", "Nothing was changed. Sign in and try again.")
		return
	}
	id := r.PathValue("id")
	switch err := change(*u, id); {
	case errors.Is(err, oauth.ErrNoConnection):
		// The same answer for a connection of somebody else, so that nobody learns that it exists.
		s.problem(w, r, http.StatusNotFound, "Not found", "This AI client is not connected, or it is not yours to change.")
	case errors.Is(err, oauth.ErrNoName):
		s.problem(w, r, http.StatusBadRequest, "The name is empty", "Nothing was changed. Go back and type a name.")
	case err != nil:
		s.clientsFailed(w, r, err)
	default:
		s.log.InfoContext(r.Context(), "AI client "+what, "tenant", u.TenantID, "user", u.ID, "connection", id)
		http.Redirect(w, r, clientsPath, http.StatusSeeOther)
	}
}

func (s *Server) clientsFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "the connected AI clients failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot reach the list of AI clients. Try again in a minute.")
}
