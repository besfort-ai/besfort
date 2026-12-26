package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/pkg/link"
	"github.com/besfort-ai/relay/pkg/secret"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

func (s *Server) devicesPage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	called := s.called(r.Context(), u.TenantID) // first, so that the rest tells about one moment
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
	for _, d := range list {
		one := s.viewDevice(u.TenantID, d)
		one.TellAdmin = !v.MayConnect
		one.Called, one.About = called[d.Name].Name, called[d.Name].Note
		all = append(all, one)
	}
	v.Show(all, r.URL.Query().Get("q"))
	v.Gone, v.MoreGone = s.goneDevices(r.Context(), u.TenantID, list, called) // without the relay all that have some
	if v.Connected && v.Told {
		v.GoneNames, v.MoreNames = namesWithoutDevice(called, list)
	}
	v.State = fmt.Sprintf("%.8x", sha256.Sum256(fmt.Append(nil, v)))
	if r.Header.Get("HX-Request") == "true" && r.URL.Query().Get("state") == v.State {
		w.WriteHeader(http.StatusNoContent) // the open page stays as it is, with what somebody marked in it
		return
	}
	if p, ok := s.userPage(w, r, u, "Devices", "devices"); ok {
		s.render(w, r, http.StatusOK, views.DevicesPage(p, viewUser(*u), v))
	}
}

func (s *Server) viewDevice(tenantID string, d link.Device) views.Device {
	return views.Device{Name: d.Name, Type: d.Type, Address: d.Address, Version: d.Version, Reachable: d.Reachable, Since: d.Since.UTC(), Ahead: d.Since.After(time.Now().Add(5 * time.Minute)), Problem: d.Problem, Note: d.Note,
		Review: d.Reachable && s.canReview(tenantID, d.Type)}
}

// canReview says whether the relay offers a review for a type of device, also while the device doesn't answer.
func (s *Server) canReview(tenantID, device string) bool {
	return s.ai != nil && s.ai.Offers(tenantID, reviewTool[device])
}

// devicePage shows what Besfort knows about one device in one place.
func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	unknown := func() {
		s.problemWay(w, r, http.StatusNotFound, "Besfort does not know this device", "The relay has no device with this name. Maybe it has another name now. The page \"Devices\" has all of them.", views.Way{URL: "/devices", Text: "See the devices"})
	}
	name := r.URL.Query().Get("name")
	if !deviceName(name) {
		unknown()
		return
	}
	st, err := s.relays.Status(r.Context(), u.TenantID)
	if err != nil {
		s.relayFailed(w, r, err)
		return
	}
	calls, more, err := s.audit.List(r.Context(), u.TenantID, audit.Filter{Device: name})
	if err != nil {
		s.auditFailed(w, r, err)
		return
	}
	v := views.DeviceDetails{Device: views.Device{Name: name}, All: u.Role == store.Admin, Hidden: audit.WithoutSecrets(name) != name}
	if st.Relay != nil {
		v.Relay = st.Relay.Name
	}
	// Without the list of the relay, a call for this device or an AI client that may read it shows that there is one.
	// A record has another text in place of a name that the relay didn't know or that looks like a key.
	list, told, connected := s.relays.Devices(u.TenantID)
	mentioned := len(calls) > 0 && name != audit.UnknownDevice && !strings.Contains(name, secret.RemovedByServer)
	if i := slices.IndexFunc(list, func(d link.Device) bool { return d.Name == name }); i >= 0 {
		v.Device, v.Known = s.viewDevice(u.TenantID, list[i]), true
		v.Decide = v.Reachable && s.ai != nil && s.ai.Offers(u.TenantID, decideTool[v.Type])
		v.TellAdmin, v.Accepted = !v.All, s.canReview(u.TenantID, v.Type)
	} else if connected && !told.IsZero() {
		unknown()
		return
	}
	if !v.Accepted && s.findings != nil {
		accepted, err := s.findings.List(r.Context(), u.TenantID, name)
		if err != nil { // the rest of the page is worth more than this link
			s.log.ErrorContext(r.Context(), "reading the accepted findings failed", "tenant", u.TenantID, "err", err)
		}
		v.Accepted = len(accepted) > 0
		mentioned = mentioned || v.Accepted
	}
	called := s.called(r.Context(), u.TenantID)
	if s.oauth != nil {
		clients, err := s.oauth.Connections(r.Context(), *u)
		if err != nil {
			s.clientsFailed(w, r, err)
			return
		}
		for _, c := range clients {
			if c.Devices == nil || slices.Contains(c.Devices, name) {
				v.Clients = append(v.Clients, viewConnection(c, *u, called))
				mentioned = mentioned || c.Devices != nil
			}
		}
	}
	if !v.Known && !mentioned {
		s.problemWay(w, r, http.StatusNotFound, "Besfort can't say whether there is such a device", "The relay tells which devices there are, and it is not connected or has just started. The page \"Relay\" says more.", views.Way{URL: "/relay", Text: "See the relay"})
		return
	}
	const most = 10
	v.More = more || len(calls) > most
	for _, c := range calls[:min(most, len(calls))] {
		v.Calls = append(v.Calls, viewCall(c))
	}
	v.Called, v.About, v.MayName = called[name].Name, called[name].Note, v.Known && s.names != nil && u.Role == store.Admin
	if p, ok := s.userPage(w, r, u, name, "devices"); ok {
		s.render(w, r, http.StatusOK, views.DevicePage(p, viewUser(*u), v))
	}
}
