package server

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

const (
	manyRefused = 5                   // so many refused calls in a day are nothing special
	unusedAfter = 14 * 24 * time.Hour // a connection lasts 30 days at most
)

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	var v views.Start
	if s.relays != nil && s.oauth != nil {
		st, err := s.relays.Status(r.Context(), u.TenantID)
		if err != nil {
			s.relayFailed(w, r, err)
			return
		}
		if st.Relay != nil {
			// Right after an update the database can still call it connected, before it is here.
			_, _, here := s.relays.Devices(u.TenantID)
			v.Relay, v.Connected, v.LastSeen = st.Relay.Name, st.Relay.Connected && here, st.Relay.LastSeen.UTC()
		}
		if !s.looks(w, r, u, &v) {
			return
		}
	}
	if u.Role == store.Admin {
		if l := s.secretLook(time.Now()); l != nil {
			v.Looks = slices.Insert(v.Looks, 0, *l)
		}
		if l := s.certificateLook(time.Now()); l != nil {
			v.Looks = slices.Insert(v.Looks, 0, *l) // without it, nobody gets to this page any more
		}
	}
	if p, ok := s.userPage(w, r, u, "Home", "home"); ok {
		s.render(w, r, http.StatusOK, views.Home(p, viewUser(*u), v))
	}
}

// looks finds what somebody should look at. Each look has one step to take. It returns false when
// it has answered with a problem.
func (s *Server) looks(w http.ResponseWriter, r *http.Request, u *store.User, v *views.Start) bool {
	ask := "" // what somebody can do who can't repair it
	if u.Role != store.Admin {
		ask = " Tell an admin."
	}
	if v.Connected {
		list, told, _ := s.relays.Devices(u.TenantID)
		var silent []string
		for _, d := range list {
			if !d.Reachable {
				silent = append(silent, d.Name)
			}
		}
		v.Devices, v.NoDevices = len(list), len(list) == 0 && !told.IsZero()
		v.Silent = len(silent)
		switch {
		case len(silent) == 1:
			v.Looks = append(v.Looks, views.Look{Text: "The relay can't read the device " + withCalled(silent[0], s.called(r.Context(), u.TenantID)) + "." + ask, Step: "See why", URL: "/devices"})
		case len(silent) > 1 && len(silent) == len(list):
			v.Looks = append(v.Looks, views.Look{Text: fmt.Sprintf("The relay can't read any of its %d devices.", len(list)) + ask, Step: "See why", URL: "/devices"})
		case len(silent) > 1:
			v.Looks = append(v.Looks, views.Look{Text: fmt.Sprintf("The relay can't read %d of its %d devices.", len(silent), len(list)) + ask, Step: "See which ones", URL: "/devices"})
		}
	}

	now := time.Now().UTC()
	clients, err := s.oauth.Connections(r.Context(), *u)
	if err != nil {
		s.clientsFailed(w, r, err)
		return false
	}
	v.Client = len(clients) > 0
	var unused []string
	for _, c := range clients {
		if now.Sub(c.Since) > unusedAfter && now.Sub(c.LastUsed) > unusedAfter {
			unused = append(unused, c.Name)
		}
	}
	switch len(unused) {
	case 0:
	case 1:
		v.Looks = append(v.Looks, views.Look{Text: "Nobody has used the AI client " + unused[0] + " for 14 days.", Step: "Keep or remove it", URL: "/clients"})
	default:
		v.Looks = append(v.Looks, views.Look{Text: fmt.Sprintf("Nobody has used %d AI clients for 14 days.", len(unused)), Step: "Keep or remove them", URL: "/clients"})
	}

	// A client in a loop can stay below the limit for a minute, and then nothing is refused. This is as much
	// as somebody can ask in ten minutes.
	minute := gateway.MostPerMinute // while the relay is away, nobody knows how many devices there are
	if devices, told, connected := s.relays.Devices(u.TenantID); connected && !told.IsZero() {
		minute = gateway.PerMinute(len(devices))
	}
	busy, err := s.audit.Busiest(r.Context(), u.TenantID, now.Add(-time.Hour), 10*minute)
	if err != nil {
		s.auditFailed(w, r, err)
		return false
	}
	for _, b := range busy {
		// Without one that is still connected there is nothing left to do.
		is := func(c oauth.Listed) bool { return c.UserID == b.UserID && audit.ClientName(c.Name) == b.Client }
		i := slices.IndexFunc(clients, is)
		if i < 0 {
			continue
		}
		to := "/clients#client-" + clients[i].ID
		if slices.ContainsFunc(clients[i+1:], is) {
			to = "/clients" // a record has only the name, and more than one has this name
		}
		whose, step := "Your AI client "+b.Client, "Slow it down or remove it"
		if b.UserID != u.ID {
			whose = "The AI client " + b.Client + " of " + cmp.Or(clients[i].UserName, clients[i].UserEmail)
		}
		if u.Role != store.Admin {
			step = "Keep or remove it"
		}
		v.Looks = append(v.Looks, views.Look{Text: fmt.Sprintf("%s made at least %d calls in the last hour. It may be stuck in a loop.", whose, b.Records), Step: step, URL: to})
	}

	day := now.Truncate(24 * time.Hour)
	refused, all, err := s.audit.Refused(r.Context(), u.TenantID, day)
	if err != nil {
		s.auditFailed(w, r, err)
		return false
	}
	q := url.Values{"decision": {audit.Denied}, "day": {day.Format(dayFormat)}}
	if refused > manyRefused {
		v.Looks = append(v.Looks, views.Look{Text: fmt.Sprintf("At least %d calls were refused today (UTC).", refused), Step: "See the reasons", URL: "/audit?" + q.Encode()})
	} else if !all {
		v.Looks = append(v.Looks, views.Look{Text: "There were very many calls today (UTC). This page did not look through all of them for refused ones.", Step: "See the refused ones", URL: "/audit?" + q.Encode()})
	}
	return true
}
