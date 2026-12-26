package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// Relays connects relays and knows them. *relays.Hub implements it.
type Relays interface {
	http.Handler // for the relays themselves
	Status(ctx context.Context, tenantID string) (relays.Status, error)
	NewCode(ctx context.Context, by store.User, token string) (string, error)
	Disconnect(ctx context.Context, by store.User) error
	Devices(tenantID string) (list []link.Device, told time.Time, connected bool)
	Open(tenantID string) *relays.Open
	Tools(tenantID string) []link.Tool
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
	v := views.RelayStatus{MayChange: u.Role == store.Admin, MayPause: u.Role == store.Admin && s.ai != nil, CodeUntil: st.CodeUntil.UTC()}
	if code != "" {
		v.Command = "besfort connect " + s.cfg.PublicURL.String() + " " + code
	}
	if st.Relay != nil {
		v.Exists, v.Name, v.Version, v.Often = true, st.Relay.Name, st.Relay.Version, st.Relay.Often
		v.Old = relays.Old(v.Version)
		list, told, here := s.relays.Devices(u.TenantID)
		v.Connected, v.Comes, v.LastSeen = st.Relay.Connected && here, st.Relay.Connected && !here, st.Relay.LastSeen.UTC()
		if v.Connected {
			v.Devices, v.NoDevices = len(list), len(list) == 0 && !told.IsZero()
			for _, d := range list {
				if !d.Reachable {
					v.Silent++
				}
			}
		}
	}
	if r.Header.Get("HX-Request") == "true" && !v.Waiting() {
		// The relay connected or the code expired. The line with the code and the buttons on
		// the page are out of date then, not only the part that asks.
		w.Header().Set("HX-Redirect", "/relay")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if p, ok := s.userPage(w, r, u, "Relay", "relay"); ok {
		s.render(w, r, http.StatusOK, views.Relay(p, viewUser(*u), v))
	}
}

func (s *Server) relayFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "the relay page failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot reach the list of relays at the moment. Try again in a minute.")
}

const askForRelay = "Ask an admin of your organization to connect or disconnect the relay."

// admin returns the signed-in admin. For everybody else it answers the request, with what they
// can do instead.
func (s *Server) admin(w http.ResponseWriter, r *http.Request, instead string) *store.User {
	u := s.needUser(w, r)
	if u != nil && u.Role != store.Admin {
		s.problem(w, r, http.StatusForbidden, "Only an admin can do this", instead)
		return nil
	}
	return u
}

func (s *Server) relayCode(w http.ResponseWriter, r *http.Request) {
	u := s.admin(w, r, askForRelay)
	if u == nil {
		return
	}
	code, err := s.relays.NewCode(r.Context(), *u, s.sessionToken(r))
	if errors.Is(err, store.ErrNotFound) { // signed out a moment ago, in another browser or by an admin
		s.signInAgain(w, r)
		return
	}
	if err != nil {
		s.relayFailed(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "a code for a relay was made", "tenant", u.TenantID, "user", u.ID)
	s.showRelay(w, r, u, code)
}

func (s *Server) relayDisconnect(w http.ResponseWriter, r *http.Request) {
	u := s.admin(w, r, askForRelay)
	if u == nil {
		return
	}
	if s.ai != nil {
		s.ai.StopRelay(u.TenantID)
	}
	if err := s.relays.Disconnect(r.Context(), *u); err != nil {
		s.relayFailed(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "a relay was disconnected", "tenant", u.TenantID, "user", u.ID)
	http.Redirect(w, r, "/relay", http.StatusSeeOther)
}
