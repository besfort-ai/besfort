package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/names"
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
	shown, called := make([]views.Connection, len(list)), s.called(r.Context(), u.TenantID)
	for i, c := range list {
		shown[i] = viewConnection(c, *u, called)
	}
	st, err := s.relays.Status(r.Context(), u.TenantID)
	if err != nil {
		s.relayFailed(w, r, err)
		return
	}
	var relay views.RelayNow
	if st.Relay != nil {
		devices, told, here := s.relays.Devices(u.TenantID)
		relay = views.RelayNow{Name: st.Relay.Name, Connected: st.Relay.Connected && here, NoDevices: len(devices) == 0 && !told.IsZero()}
	}
	if p, ok := s.userPage(w, r, u, "Connected AI clients", "clients"); ok {
		s.render(w, r, http.StatusOK, views.Clients(p, viewUser(*u), s.oauth.Address(), u.Role == store.Admin, mostCalls, relay, shown))
	}
}

// viewConnection is a connection as a person sees it: their own without a name.
func viewConnection(c oauth.Listed, u store.User, called map[string]names.Name) views.Connection {
	devices := slices.Clone(c.Devices)
	for i, d := range devices {
		devices[i] = withCalled(d, called)
	}
	v := views.Connection{ID: c.ID, Name: c.Name, Client: c.ClientName, Host: c.ClientHost, Since: c.Since, LastUsed: c.LastUsed,
		Devices:   views.MayRead(devices),
		PerMinute: c.Limits.PerMinute, AtOnce: c.Limits.AtOnce}
	if c.UserID != u.ID {
		v.Person = c.UserName + " (" + c.UserEmail + ")"
	}
	return v
}

func (s *Server) clientRename(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "renamed", func(u store.User, id string) error {
		return s.oauth.Rename(r.Context(), u, id, r.PostFormValue("name"))
	})
}

// deviceChoice is what a person can choose from: the devices that the relay reports, and those that
// were chosen before.
func (s *Server) deviceChoice(ctx context.Context, tenantID string, chosen []string) views.DeviceChoice {
	called := s.called(ctx, tenantID)
	list, _, connected := s.relays.Devices(tenantID)
	c := views.DeviceChoice{Some: chosen != nil, Connected: connected}
	if relay := s.relays.Open(tenantID); relay != nil {
		c.OldRelay = !relay.Limits
	}
	for _, d := range list {
		c.List = append(c.List, views.ChoiceDevice{Name: d.Name, Called: called[d.Name].Name, Type: d.Type, Chosen: slices.Contains(chosen, d.Name)})
	}
	for _, name := range chosen {
		if !slices.ContainsFunc(list, func(d link.Device) bool { return d.Name == name }) {
			c.List = append(c.List, views.ChoiceDevice{Name: name, Called: called[name].Name, Chosen: true, Gone: true})
		}
	}
	return c
}

// chosenDevices reads the choice from a form. Nil means every device. Only names that the page offered
// count: a device that is there, or one that was chosen before. wrong says what is not right.
func (s *Server) chosenDevices(r *http.Request, tenantID string, before []string) (devices []string, wrong string) {
	if err := r.ParseForm(); err != nil {
		return nil, "The form is too large or broke off."
	}
	switch r.PostForm.Get("which") {
	case "all":
		return nil, ""
	case "some":
	default:
		return nil, "Besfort needs to know which devices it may read."
	}
	list, _, _ := s.relays.Devices(tenantID)
	for _, name := range r.PostForm["device"] {
		if !slices.Contains(before, name) && !slices.ContainsFunc(list, func(d link.Device) bool { return d.Name == name }) {
			return nil, "The list of devices has changed since you opened the page."
		}
		if !slices.Contains(devices, name) {
			devices = append(devices, name)
		}
	}
	slices.Sort(devices)
	if len(devices) == 0 {
		return nil, "No device was chosen."
	}
	if len(devices) > link.MaxDevices {
		return nil, fmt.Sprintf("At most %d devices can be chosen one by one.", link.MaxDevices)
	}
	return devices, ""
}

// ownClient finds a connection of the person.
func (s *Server) ownClient(r *http.Request, u store.User) (oauth.Listed, error) {
	list, err := s.oauth.Connections(r.Context(), u)
	for _, c := range list {
		if c.ID == r.PathValue("id") && c.UserID == u.ID {
			return c, err
		}
	}
	return oauth.Listed{}, cmp.Or(err, oauth.ErrNoConnection)
}

func (s *Server) clientDevicesPage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	c, err := s.ownClient(r, *u)
	if errors.Is(err, oauth.ErrNoConnection) {
		s.problemWay(w, r, http.StatusNotFound, "Not found", "This AI client is not connected, or it is not yours to change.", views.Way{URL: "/clients", Text: "See the AI clients"})
		return
	}
	if err != nil {
		s.clientsFailed(w, r, err)
		return
	}
	if p, ok := s.userPage(w, r, u, "Devices of an AI client", "clients"); ok {
		s.render(w, r, http.StatusOK, views.ClientDevices(p, viewUser(*u), c.ID, c.Name, s.deviceChoice(r.Context(), u.TenantID, c.Devices)))
	}
}

func (s *Server) clientDevices(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "may read other devices", func(u store.User, id string) error {
		c, err := s.ownClient(r, u)
		if err != nil {
			return err
		}
		devices, wrong := s.chosenDevices(r, u.TenantID, c.Devices)
		if wrong != "" {
			return wrongChoice(wrong)
		}
		return s.oauth.SetDevices(r.Context(), u, id, devices, func(tx pgx.Tx, name string, before []string) error {
			return s.audit.AppendChange(r.Context(), tx, u.TenantID, audit.Change{
				UserID: u.ID, User: u.DisplayName, Role: u.Role, What: audit.ClientDevices, TargetID: id, Target: name, Of: u.DisplayName,
				DevicesBefore: before, DevicesAfter: devices,
			})
		})
	})
}

// wrongChoice says what is not right with a choice of devices.
type wrongChoice string

func (w wrongChoice) Error() string { return string(w) }

func (s *Server) clientRemove(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "removed", func(u store.User, id string) error {
		return s.oauth.Remove(r.Context(), u, id, func(tx pgx.Tx, name, person string) error {
			return s.audit.AppendChange(r.Context(), tx, u.TenantID, audit.Change{
				UserID: u.ID, User: u.DisplayName, Role: u.Role, What: audit.ClientRemoved, TargetID: id, Target: name, Of: person,
			})
		})
	})
}

// mostCalls are the limits of a person, for the form that lowers them for one AI client.
var mostCalls = views.MostCalls{PerMinute: gateway.CallsPerMinute, PerDevice: gateway.CallsPerDevice, Most: gateway.MostPerMinute, AtOnce: gateway.CallsAtOnce}

// clientLimits lowers what one AI client may ask, or takes that back. An empty field is no limit of its own:
// what a person can ask changes with the number of devices, so no number can stand for that.
func (s *Server) clientLimits(w http.ResponseWriter, r *http.Request) {
	s.clientChange(w, r, "limited", func(u store.User, id string) error {
		var to oauth.Limits
		for field, x := range map[string]struct {
			to   *int
			most int
		}{"minute": {&to.PerMinute, gateway.MostPerMinute}, "once": {&to.AtOnce, gateway.CallsAtOnce}} {
			typed := strings.TrimSpace(r.PostFormValue(field))
			if typed == "" && r.PostForm.Has(field) {
				continue
			}
			n, err := strconv.Atoi(typed)
			if err != nil || n < 1 || n > x.most {
				return errLimits
			}
			*x.to = n
		}
		return s.oauth.SetLimits(r.Context(), u, id, to, func(tx pgx.Tx, name, person string, before oauth.Limits, onlyNext bool) error {
			whose := ""
			if onlyNext { // this connection had the new ones already
				whose = ", when it is connected again"
			}
			return s.audit.AppendChange(r.Context(), tx, u.TenantID, audit.Change{
				UserID: u.ID, User: u.DisplayName, Role: u.Role, What: audit.ClientLimits, TargetID: id, Target: name, Of: person,
				From: views.Limits(before.PerMinute, before.AtOnce) + whose, To: views.Limits(to.PerMinute, to.AtOnce) + whose,
			})
		})
	})
}

var errLimits = errors.New("limits out of range")

func (s *Server) clientChange(w http.ResponseWriter, r *http.Request, what string, change func(store.User, string) error) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	id := r.PathValue("id")
	switch err := change(*u, id); {
	case errors.Is(err, oauth.ErrNoConnection):
		// The same answer for a connection of somebody else, so that nobody learns that it exists.
		s.problemWay(w, r, http.StatusNotFound, "Not found", "This AI client is not connected anymore, or it is not yours to change. Look at the page \"AI clients\" again.", views.Way{URL: "/clients", Text: "See the AI clients"})
	case errors.As(err, new(wrongChoice)):
		s.problemWay(w, r, http.StatusBadRequest, "Nothing was changed", err.Error()+" Go back and choose again.", back(r))
	case errors.Is(err, oauth.ErrNotAdmin):
		s.problem(w, r, http.StatusForbidden, "Only an admin can do this", "Nothing was changed. Ask an admin of your organization.")
	case errors.Is(err, errLimits):
		s.problemWay(w, r, http.StatusBadRequest, "These limits don't work",
			fmt.Sprintf("Nothing was changed. Go back and type whole numbers: 1 to %d calls in a minute, and 1 to %d at the same time. An empty field is no limit of its own.", gateway.MostPerMinute, gateway.CallsAtOnce), back(r))
	case errors.Is(err, oauth.ErrNoName):
		s.problemWay(w, r, http.StatusBadRequest, "The name is empty", "Nothing was changed. Go back and type a name.", back(r))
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
