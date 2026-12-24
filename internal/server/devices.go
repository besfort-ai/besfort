package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"

	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

func (s *Server) devicesPage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	list, told, connected := s.relays.Devices(u.TenantID)
	v := views.Devices{MayConnect: u.Role == store.Admin, Connected: connected, Told: !told.IsZero()}
	if !connected {
		st, err := s.relays.Status(r.Context(), u.TenantID)
		if err != nil {
			s.relayFailed(w, r, err)
			return
		}
		if st.Relay != nil {
			v.Away = st.Relay.Name
		}
	}
	var all []views.Device
	for i, d := range list {
		all = append(all, views.Device{Number: i + 1, Name: d.Name, Type: d.Type, Address: d.Address, Version: d.Version, Reachable: d.Reachable, Since: d.Since.UTC(), Problem: d.Problem, Note: d.Note,
			Review: d.Reachable && s.ai != nil && s.ai.Offers(u.TenantID, reviewTool[d.Type])})
	}
	v.Show(all, r.URL.Query().Get("q"))
	v.State = fmt.Sprintf("%.8x", sha256.Sum256(fmt.Append(nil, v)))
	if r.Header.Get("HX-Request") == "true" && r.URL.Query().Get("state") == v.State {
		w.WriteHeader(http.StatusNoContent) // the open page stays as it is, with what somebody marked in it
		return
	}
	if p, ok := s.userPage(w, r, u, "Devices", "devices"); ok {
		s.render(w, r, http.StatusOK, views.DevicesPage(p, viewUser(*u), v))
	}
}
