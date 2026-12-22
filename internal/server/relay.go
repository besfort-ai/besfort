package server

import (
	"context"
	"net/http"

	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// Relays connects relays and knows them. *relays.Hub implements it.
type Relays interface {
	http.Handler // for the relays themselves
	Status(ctx context.Context, tenantID string) (relays.Status, error)
	NewCode(ctx context.Context, tenantID string) (string, error)
	Disconnect(ctx context.Context, tenantID string) error
}

// WithRelays lets relays connect and adds the page about them. Call it before Handler.
func (s *Server) WithRelays(r Relays) *Server {
	s.relays = r
	return s
}

func (s *Server) relayPage(w http.ResponseWriter, r *http.Request) {
	if u := s.needUser(w, r); u != nil {
		s.showRelay(w, r, u, "")
	}
}

// showRelay shows the page. code is there only right after it was made.
func (s *Server) showRelay(w http.ResponseWriter, r *http.Request, u *store.User, code string) {
	st, err := s.relays.Status(r.Context(), u.TenantID)
	if err != nil {
		s.relayFailed(w, r, err)
		return
	}
	v := views.RelayStatus{MayChange: u.Role == "owner", CodeUntil: st.CodeUntil.UTC()}
	if code != "" {
		v.Command = "besfort connect " + s.cfg.PublicURL.String() + " " + code
	}
	if st.Relay != nil {
		v.Exists, v.Name, v.Version = true, st.Relay.Name, st.Relay.Version
		v.Connected, v.LastSeen = st.Relay.Connected, st.Relay.LastSeen.UTC()
	}
	if r.Header.Get("HX-Request") == "true" && !v.Waiting() {
		// The relay connected or the code expired. The line with the code and the buttons on
		// the page are out of date then, not only the part that asks.
		w.Header().Set("HX-Redirect", "/relay")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	p := s.page("Relay")
	p.Section = "relay"
	s.render(w, r, http.StatusOK, views.Relay(p, viewUser(*u), v))
}

func (s *Server) relayFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "the relay page failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot reach the list of relays at the moment. Try again in a minute.")
}

// relayOwner returns the signed-in owner. For everybody else it answers the request.
func (s *Server) relayOwner(w http.ResponseWriter, r *http.Request) *store.User {
	u := s.needUser(w, r)
	if u != nil && u.Role != "owner" {
		s.problem(w, r, http.StatusForbidden, "Only an owner can do this", "Ask the owner of your organization to connect or disconnect the relay.")
		return nil
	}
	return u
}

func (s *Server) relayCode(w http.ResponseWriter, r *http.Request) {
	u := s.relayOwner(w, r)
	if u == nil {
		return
	}
	code, err := s.relays.NewCode(r.Context(), u.TenantID)
	if err != nil {
		s.relayFailed(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "a code for a relay was made", "tenant", u.TenantID, "user", u.ID)
	s.showRelay(w, r, u, code)
}

func (s *Server) relayDisconnect(w http.ResponseWriter, r *http.Request) {
	u := s.relayOwner(w, r)
	if u == nil {
		return
	}
	if err := s.relays.Disconnect(r.Context(), u.TenantID); err != nil {
		s.relayFailed(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "a relay was disconnected", "tenant", u.TenantID, "user", u.ID)
	http.Redirect(w, r, "/relay", http.StatusSeeOther)
}
