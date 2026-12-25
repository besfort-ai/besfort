package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// AIAccess runs calls, stops them and can pause all of an organization. *gateway.Gateway
// implements it.
type AIAccess interface {
	Paused(ctx context.Context, tenantID string) (*gateway.Pause, error)
	Pause(ctx context.Context, by store.User) error
	Resume(ctx context.Context, by store.User) error
	StopRelay(tenantID string)
	StopPerson(tenantID, personID string)
	Offers(tenantID, tool string) bool
	FromPage(ctx context.Context, by store.User, signedIn func(context.Context) (bool, error), tool string, args json.RawMessage, objects bool) link.Result
	StopConnection(tenantID, connectionID string)
	Handler(who func(ctx context.Context) (gateway.Caller, bool), connected gateway.Connected) http.Handler
}

// WithAIAccess adds the switch that pauses all AI access. Call it before Handler.
func (s *Server) WithAIAccess(a AIAccess) *Server {
	s.ai = a
	return s
}

// userPage is a page for a signed-in person. When it returns false, the request is answered.
func (s *Server) userPage(w http.ResponseWriter, r *http.Request, u *store.User, title, section string) (views.Page, bool) {
	p := s.page(title)
	p.Section = section
	p.Undone = s.undone(w, r)
	p.Added = s.extraMenu(viewUser(*u))
	if s.ai == nil {
		return p, true
	}
	pause, err := s.ai.Paused(r.Context(), u.TenantID)
	if err != nil {
		s.pauseFailed(w, r, err)
		return p, false
	}
	if pause != nil {
		p.Pause = &views.Pause{By: pause.By, At: pause.At.UTC(), MayResume: u.Role == store.Admin}
	}
	return p, true
}

func (s *Server) pauseFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "reading or changing the pause failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot find out or change whether AI access is paused. Try again in a minute.")
}

func (s *Server) pauseAI(w http.ResponseWriter, r *http.Request) {
	s.switchAI(w, r, "all AI access was paused", func(u *store.User) error { return s.ai.Pause(r.Context(), *u) })
}

func (s *Server) resumeAI(w http.ResponseWriter, r *http.Request) {
	s.switchAI(w, r, "AI access was resumed", func(u *store.User) error { return s.ai.Resume(r.Context(), *u) })
}

func (s *Server) switchAI(w http.ResponseWriter, r *http.Request, done string, do func(u *store.User) error) {
	u := s.admin(w, r, "Ask an admin of your organization to pause or resume AI access.")
	if u == nil {
		return
	}
	if err := do(u); err != nil {
		s.pauseFailed(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), done, "tenant", u.TenantID, "user", u.ID)
	http.Redirect(w, r, "/relay", http.StatusSeeOther)
}
