package server

import (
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
	for _, d := range list {
		v.List = append(v.List, views.Device{Name: d.Name, Type: d.Type, Address: d.Address, Version: d.Version, Reachable: d.Reachable, Since: d.Since.UTC()})
	}
	if p, ok := s.userPage(w, r, u, "Devices", "devices"); ok {
		s.render(w, r, http.StatusOK, views.DevicesPage(p, viewUser(*u), v))
	}
}
