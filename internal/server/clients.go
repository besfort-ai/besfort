package server

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/gateway"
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
		v := views.Connection{ID: c.ID, Name: c.Name, Client: c.ClientName, Host: c.ClientHost, Since: c.Since.UTC().Format(minute), LastUsed: "Never",
			PerMinute: cmp.Or(c.Limits.PerMinute, gateway.CallsPerMinute), AtOnce: cmp.Or(c.Limits.AtOnce, gateway.CallsAtOnce),
			Lowered: c.Limits != oauth.Limits{}}
		if !c.LastUsed.IsZero() {
			v.LastUsed = c.LastUsed.UTC().Format(minute)
		}
		if c.UserID != u.ID {
			v.Person = c.UserName + " (" + c.UserEmail + ")"
		}
		shown[i] = v
	}
	if p, ok := s.userPage(w, r, u, "Connected AI clients", "clients"); ok {
		s.render(w, r, http.StatusOK, views.Clients(p, viewUser(*u), s.oauth.Address(), u.Role == store.Admin, gateway.CallsPerMinute, gateway.CallsAtOnce, shown))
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

// clientLimits lowers what one AI client may ask, or takes that back. The highest numbers are those of
// every person, so a connection with them has no limits of its own.
func (s *Server) clientLimits(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "limited", func(u store.User, id string) error {
		var to oauth.Limits
		for field, x := range map[string]struct {
			to   *int
			most int
		}{"minute": {&to.PerMinute, gateway.CallsPerMinute}, "once": {&to.AtOnce, gateway.CallsAtOnce}} {
			n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(field)))
			if err != nil || n < 1 || n > x.most {
				return errLimits
			}
			if n < x.most {
				*x.to = n
			}
		}
		return s.oauth.SetLimits(r.Context(), u, id, to, func(tx pgx.Tx, name, person string, before oauth.Limits, onlyNext bool) error {
			whose := ""
			if onlyNext { // this connection had the new ones already
				whose = ", when it is connected again"
			}
			return s.audit.AppendChange(r.Context(), tx, u.TenantID, audit.Change{
				UserID: u.ID, User: u.DisplayName, Role: u.Role, What: audit.ClientLimits, TargetID: id, Target: name, Of: person,
				From: limitWords(before) + whose, To: limitWords(to) + whose,
			})
		})
	})
}

var errLimits = errors.New("limits out of range")

func limitWords(l oauth.Limits) string {
	return views.Limits(cmp.Or(l.PerMinute, gateway.CallsPerMinute), cmp.Or(l.AtOnce, gateway.CallsAtOnce))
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
		s.problem(w, r, http.StatusNotFound, "Not found", "This AI client is not connected anymore, or it is not yours to change. Look at the page \"AI clients\" again.")
	case errors.Is(err, oauth.ErrNotAdmin):
		s.problem(w, r, http.StatusForbidden, "Only an admin can do this", "Nothing was changed. Ask an admin of your organization.")
	case errors.Is(err, errLimits):
		s.problem(w, r, http.StatusBadRequest, "These limits don't work",
			fmt.Sprintf("Nothing was changed. Go back and type whole numbers: 1 to %d calls in a minute, and 1 to %d at the same time.", gateway.CallsPerMinute, gateway.CallsAtOnce))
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
