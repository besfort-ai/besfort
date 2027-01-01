// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
)

func TestInternetInterfaceFromDefaultRoute(t *testing.T) {
	t.Parallel()
	const inferred = "port1 counts as the internet although it does not have the role WAN: the default route leads out of it (inferred)."
	needWAN := []string{"FGT-002", "FGT-003", "FGT-005", "FGT-010", "FGT-011"}
	review := func(role, route string) (*fortigate.Report, []string) {
		conn, m := lab(t, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC))
		ports := []any{}
		for _, p := range []string{
			`{"name":"port1","type":"physical","role":"` + role + `","status":"up","mode":"dhcp","ip":"10.0.0.4 255.255.255.0","allowaccess":"ping https"}`,
			`{"name":"port2","type":"physical","role":"lan","status":"up","mode":"static","ip":"192.168.10.1 255.255.255.0","allowaccess":"ping"}`,
			`{"name":"port3","type":"physical","role":"dmz","status":"up","mode":"static","ip":"172.16.10.1 255.255.255.0","allowaccess":"ping"}`,
		} {
			ports = append(ports, json.RawMessage(p))
		}
		if err := m.SetResults(fortigate.PathInterfaces, ports); err != nil {
			t.Fatal(err)
		}
		if err := m.SetResults(fortigate.PathRoute, json.RawMessage(route)); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		return rep, m.Routes
	}
	const byDefault = `{"success":true,"interface":"port1","network":"0.0.0.0/0"}`
	found := func(r *fortigate.Report) (out []string) {
		for _, f := range r.Findings {
			if slices.Contains(needWAN, f.ID) {
				out = append(out, f.ID+" "+f.Object)
			}
		}
		return out
	}
	gaps := func(r *fortigate.Report) (out []string) {
		for _, g := range r.NotChecked {
			if strings.Contains(g.Reason, "role WAN") {
				out = append(out, g.ID)
			}
		}
		slices.Sort(out)
		return out
	}
	counted := func(r *fortigate.Report) {
		t.Helper()
		want := fmt.Sprintf(", %d checks not run completely.", len(r.NotChecked))
		row := fmt.Sprintf("| %d | %d | %d | %d | %d |", r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"], len(r.NotChecked))
		if !strings.Contains(r.Summary, want) {
			t.Errorf("the summary lacks %q: %s", want, r.Summary)
		}
		if md := r.Markdown(); !strings.Contains(md, "| High | Medium | Low | Info | Checks not run completely |\n") || !strings.Contains(md, row) {
			t.Errorf("the report lacks %q", row)
		}
	}

	explicit, asked := review("wan", byDefault)
	if len(asked) != 0 || len(found(explicit)) == 0 || len(gaps(explicit)) != 0 || strings.Contains(explicit.Markdown(), "inferred") {
		t.Errorf("with the role WAN: asked %q, found %q, gaps %q", asked, found(explicit), gaps(explicit))
	}
	counted(explicit)

	guessed, asked := review("undefined", byDefault)
	if len(asked) != 1 || !slices.Equal(found(guessed), found(explicit)) || len(gaps(guessed)) != 0 {
		t.Errorf("with a default route: asked %q, found %q, want %q, gaps %q", asked, found(guessed), found(explicit), gaps(guessed))
	}
	for _, f := range guessed.Findings {
		if slices.Contains(needWAN, f.ID) != strings.Contains(f.Detail, inferred) {
			t.Errorf("%s %s: %s", f.ID, f.Object, f.Detail)
		}
	}
	if !slices.ContainsFunc(guessed.Notes, func(n string) bool { return strings.Contains(n, inferred) }) || !strings.Contains(guessed.OpenNote, "the default route") {
		t.Errorf("not said: %q, %q", guessed.Notes, guessed.OpenNote)
	}
	counted(guessed)

	for name, route := range map[string]string{
		"no route":          `{"success":false}`,
		"a narrower route":  `{"success":true,"interface":"port1","network":"8.8.8.0/24"}`,
		"no network":        `{"success":true,"interface":"port1"}`,
		"unknown interface": `{"success":true,"interface":"port9","network":"0.0.0.0/0"}`,
	} {
		none, _ := review("undefined", route)
		if got := gaps(none); !slices.Equal(got, needWAN) || strings.Contains(none.Markdown(), "inferred") {
			t.Errorf("%s: gaps %q", name, got)
		}
		counted(none)
	}
}

// What must not count as the internet, although the default route may lead there. The review then says so, and why.
func TestDefaultRouteThatDoesNotCount(t *testing.T) {
	t.Parallel()
	const byDefault = `{"success":true,"interface":"port1","network":"0.0.0.0/0"}`
	const noMembers, member = `{"zone":[{"name":"virtual-wan-link"}],"members":[]}`, `{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"port9","zone":"virtual-wan-link"}]}`
	const other = "leads to an interface that the relay doesn't count as the internet"
	for name, c := range map[string]struct {
		port   string // fields of port1
		sdwan  string
		change func(m *fortios.Server)
		noVDOM bool   // whether the settings of the relay name no VDOM
		asked  int    // how often the FortiGate was asked for its route
		counts bool   // whether port1 counts as the internet
		says   string // in the notes
	}{
		"an ordinary interface": {asked: 1, counts: true, says: "does not have the role WAN: the default route"},
		"the role left out":     {port: `"role":null`, asked: 1, counts: true, says: "The FortiGate left out the role of port1. It counts as the internet because the default route leads out of it (inferred)."},
		"a VLAN":                {port: `"type":"vlan"`, asked: 1, counts: true},
		"a tunnel":              {port: `"type":"tunnel"`, asked: 1, says: other},
		"a loopback":            {port: `"type":"loopback"`, asked: 1, says: other},
		"between two VDOMs":     {port: `"type":"vdom-link"`, asked: 1, says: other},
		"down":                  {port: `"status":"down"`, asked: 1, says: other},
		"the type left out":     {port: `"type":null`, asked: 1, says: other},
		"the status left out":   {port: `"status":null`, asked: 1, says: other},
		"in another VDOM":       {port: `"vdom":"other"`, asked: 1, says: other},
		"about another VDOM":    {change: func(m *fortios.Server) { m.Elsewhere = map[string]bool{fortigate.PathRoute: true} }, asked: 1, says: "did not answer for the VDOM in the settings"},
		"about another VDOM, none in the settings": {change: func(m *fortios.Server) { m.Elsewhere = map[string]bool{fortigate.PathRoute: true} }, noVDOM: true, asked: 1, says: "answered about another VDOM"},
		"the route refused":                        {change: func(m *fortios.Server) { m.Hidden[fortigate.PathRoute] = true }, says: "HTTP 403"},
		"a member of SD-WAN":                       {sdwan: member},
		"SD-WAN refused":                           {change: func(m *fortios.Server) { m.Hidden[fortigate.PathSDWAN] = true }, says: "whether SD-WAN has members"},
		"SD-WAN without any zone":                  {sdwan: `{"zone":[],"members":[]}`, says: "whether SD-WAN has members"},
	} {
		m, ts, pin := newLab(t)
		vdom := "root"
		if c.noVDOM {
			vdom = ""
		}
		d, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, VDOM: vdom, Token: token, PinSHA256: pin})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := fortigate.New(d)
		if err != nil {
			t.Fatal(err)
		}
		port := map[string]any{}
		for _, s := range []string{`{"name":"port1","type":"physical","role":"undefined","status":"up","mode":"dhcp","vdom":"root","ip":"10.0.0.4 255.255.255.0","allowaccess":"ping https"}`, "{" + c.port + "}"} {
			if err := json.Unmarshal([]byte(s), &port); err != nil {
				t.Fatal(name, err)
			}
		}
		lan := json.RawMessage(`{"name":"port2","type":"physical","role":"lan","status":"up","mode":"static","vdom":"root","ip":"192.168.10.1 255.255.255.0","allowaccess":"ping"}`)
		if err := errors.Join(m.SetResults(fortigate.PathInterfaces, []any{port, lan}), m.SetResults(fortigate.PathRoute, json.RawMessage(byDefault)),
			m.SetResults(fortigate.PathSDWAN, json.RawMessage(cmp.Or(c.sdwan, noMembers)))); err != nil {
			t.Fatal(err)
		}
		if c.change != nil {
			c.change(m)
		}
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(name, err)
		}
		notes := strings.Join(rep.Notes, "\n")
		admin := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-010" })
		gap := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-010" })
		if len(m.Routes) != c.asked || admin != c.counts || gap == c.counts || strings.Contains(rep.Markdown(), "(inferred)") != c.counts || !strings.Contains(notes, c.says) {
			t.Errorf("%s: asked %q, FGT-010 found %v, not checked %v, want %q in the notes:\n%s", name, m.Routes, admin, gap, c.says, notes)
		}
		// The sentences about what counts must fit each other.
		if strings.Contains(notes, "Interfaces count as internet-facing when their role is WAN or they are") == c.counts {
			t.Errorf("%s: the rule in the notes doesn't fit:\n%s", name, notes)
		}
		if name == "the role left out" && (strings.Contains(rep.Markdown(), "does not have the role WAN") || strings.Contains(rep.Markdown(), "no interface has the role WAN")) {
			t.Errorf("the report says what nobody knows:\n%s", rep.Markdown())
		}
	}
}
