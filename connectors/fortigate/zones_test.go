// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

func TestInterfacesNameTheirZones(t *testing.T) {
	t.Parallel()
	type list = []map[string]any
	zone := func(name string, ports ...string) map[string]any {
		members := list{}
		for _, p := range ports {
			members = append(members, map[string]any{"interface-name": p})
		}
		return map[string]any{"name": name, "interface": members}
	}
	uplinks := map[string]any{"zone": list{{"name": "virtual-wan-link"}, {"name": "Uplinks"}}, "members": list{{"interface": "port1", "zone": "Uplinks"}}}
	without := func(field string) map[string]any {
		return map[string]any{"zone": uplinks["zone"], "members": list{{"interface": "port1", "zone": "Uplinks"}, {"interface": "port3", "zone": "Uplinks", field: ""}}}
	}
	const (
		all       = "port1:Uplinks port2:Inside port3: to_branch:Inside"
		noSDWAN   = "port1: port2:Inside port3: to_branch:Inside"
		onlySDWAN = "port1:Uplinks port2: port3: to_branch:"
		left      = "The FortiGate left out the name of a zone or of an interface in one"
	)
	inside := list{zone("Inside", "port2", "to_branch"), zone("Empty")}
	for name, c := range map[string]struct {
		zones, sdwan any
		hidden       []string
		want         string
		notes        []string // parts of zones_note, none: no note at all
	}{
		"both kinds":           {inside, uplinks, nil, all, nil},
		"in two zones":         {list{zone("Inside", "port1", "port1"), zone("A", "port1")}, uplinks, nil, "port1:A,Inside,Uplinks port2: port3: to_branch:", nil},
		"a port not in here":   {list{zone("Inside", "port2", "to_branch", "port9")}, uplinks, nil, all, nil},
		"zones refused":        {inside, uplinks, []string{fortigate.PathZones}, onlySDWAN, []string{"The zones outside SD-WAN could not be read", "HTTP 403: permission denied"}},
		"SD-WAN refused":       {inside, uplinks, []string{fortigate.PathSDWAN}, noSDWAN, []string{"The SD-WAN zones could not be read", "HTTP 403: permission denied"}},
		"both refused":         {inside, uplinks, []string{fortigate.PathZones, fortigate.PathSDWAN}, "port1: port2: port3: to_branch:", []string{"The zones could not be read", "HTTP 403: permission denied"}},
		"SD-WAN empty":         {inside, map[string]any{"zone": list{}, "members": list{}}, nil, noSDWAN, []string{"The SD-WAN zones could not be read"}},
		"no list in a zone":    {append(slices.Clone(inside), map[string]any{"name": "Half"}), uplinks, nil, all, []string{left}},
		"zone without a name":  {append(slices.Clone(inside), zone("", "port3")), uplinks, nil, all, []string{left}},
		"port without a name":  {append(slices.Clone(inside), zone("Half", "")), uplinks, nil, all, []string{left}},
		"member without zone":  {inside, without("zone"), nil, all, []string{left}},
		"member without port":  {inside, without("interface"), nil, all, []string{left}},
		"refused and left out": {append(slices.Clone(inside), zone("Half", "")), uplinks, []string{fortigate.PathSDWAN}, noSDWAN, []string{"The SD-WAN zones could not be read", left}},
	} {
		conn, m := lab(t, time.Now())
		if err := errors.Join(m.SetResults(fortigate.PathZones, c.zones), m.SetResults(fortigate.PathSDWAN, c.sdwan)); err != nil {
			t.Fatal(err)
		}
		for _, path := range c.hidden {
			m.Hidden[path] = true
		}
		type item struct {
			Name  string
			Zones []string
		}
		type answer struct {
			ZonesNote string `json:"zones_note"`
			Total     int
			More      bool
			Items     []item
		}
		ask := func(args string) (a answer) {
			t.Helper()
			out, err := toolByName(t, conn, "list_interfaces").Call(t.Context(), json.RawMessage(args))
			if err != nil {
				t.Fatal(name, err)
			}
			b, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &a); err != nil {
				t.Fatal(err)
			}
			return a
		}
		shown := func(items []item) string {
			var s []string
			for _, i := range items {
				s = append(s, i.Name+":"+strings.Join(i.Zones, ","))
			}
			return strings.Join(s, " ")
		}
		whole := ask(`{}`)
		if got := shown(whole.Items); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
		if (whole.ZonesNote == "") != (c.notes == nil) {
			t.Errorf("%s: note %q", name, whole.ZonesNote)
		}
		for _, n := range c.notes {
			if !strings.Contains(whole.ZonesNote, n) {
				t.Errorf("%s: note %q, want %q", name, whole.ZonesNote, n)
			}
		}
		// Each page has the zones and the note.
		first, second := ask(`{"limit":2}`), ask(`{"limit":2,"offset":2}`)
		if got := shown(append(first.Items, second.Items...)); got != c.want || first.Total != 4 || !first.More || second.More ||
			first.ZonesNote != whole.ZonesNote || second.ZonesNote != whole.ZonesNote {
			t.Errorf("%s, in pages: %s, %+v, %+v", name, got, first, second)
		}
	}
}

// The interfaces can be those of the whole device, the zones are from one VDOM. Names count with
// their capital letters.
func TestZonesAreFromOneVDOM(t *testing.T) {
	t.Parallel()
	type list = []map[string]any
	const other = "The zones are only from the VDOM that the relay reads."
	for name, c := range map[string]struct {
		vdom   string // of the second interface
		hidden []string
		noted  bool
	}{
		"one VDOM":               {"root", nil, false},
		"not sent":               {"", nil, false},
		"two VDOMs":              {"dmz", nil, true},
		"only the SD-WAN zones":  {"dmz", []string{fortigate.PathZones}, true},
		"only the other zones":   {"dmz", []string{fortigate.PathSDWAN}, true},
		"one VDOM, only SD-WAN":  {"root", []string{fortigate.PathZones}, false},
		"one VDOM, no SD-WAN":    {"root", []string{fortigate.PathSDWAN}, false},
		"no zones at all":        {"dmz", []string{fortigate.PathZones, fortigate.PathSDWAN}, false}, // the other note says it for all
		"another capital letter": {"Root", nil, true},
	} {
		conn, m := lab(t, time.Now())
		if err := errors.Join(
			m.SetResults(fortigate.PathInterfaces, list{{"name": "LAN-Port", "vdom": "root"}, {"name": "lan-port", "vdom": c.vdom}}),
			m.SetResults(fortigate.PathZones, list{{"name": "Inside", "interface": list{{"interface-name": "LAN-Port"}}}})); err != nil {
			t.Fatal(err)
		}
		for _, path := range c.hidden {
			m.Hidden[path] = true
		}
		b := answer(t, conn, "list_interfaces")
		if strings.Contains(b, other) != c.noted {
			t.Errorf("%s: %s", name, b)
		}
		if want := map[bool]int{true: 0, false: 1}[slices.Contains(c.hidden, fortigate.PathZones)]; strings.Count(b, `"zones":["Inside"]`) != want || strings.Contains(b, `"name":"LAN-Port","type":"vlan","role":"undefined","zones":["Inside"]`) != (want == 1) {
			t.Errorf("%s: %s", name, b)
		}
	}
}

// When the FortiGate doesn't answer the question about the zones in time, the relay doesn't wait
// a second time for those of SD-WAN.
func TestSlowZonesAreAskedOnce(t *testing.T) {
	m, _, pin := newLab(t)
	var asked atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fortigate.PathZones || r.URL.Path == fortigate.PathSDWAN {
			asked.Add(1)
			<-r.Context().Done()
			panic(http.ErrAbortHandler) // a return would send an empty answer, and it could still arrive
		}
		m.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, VDOM: "root", Token: token, PinSHA256: pin, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	b := answer(t, conn, "list_interfaces")
	if asked.Load() != 1 || !strings.Contains(b, "The zones could not be read") || !strings.Contains(b, "did not answer in time") || !strings.Contains(b, `"name":"port1"`) {
		t.Errorf("asked %d times: %s", asked.Load(), b)
	}
}

// When the caller stops while the zones are read, the answer doesn't blame the zones.
func TestStopWhileZonesAreRead(t *testing.T) {
	t.Parallel()
	for _, path := range []string{fortigate.PathZones, fortigate.PathSDWAN} {
		m, _, pin := newLab(t) // every test server has the same certificate
		ctx, stop := context.WithCancel(t.Context())
		over := make(chan struct{})
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				stop()
				select {
				case <-r.Context().Done():
				case <-over: // the question goes on after the stop
				}
				panic(http.ErrAbortHandler) // no empty answer
			}
			m.ServeHTTP(w, r)
		}))
		t.Cleanup(ts.Close)
		t.Cleanup(func() { close(over) })
		conn, err := fortigate.New(newClient(t, ts.URL, pin, token))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := toolByName(t, conn, "list_interfaces").Call(ctx, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v, %v", path, err, out)
		}
	}
}
