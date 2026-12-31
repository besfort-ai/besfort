// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
)

const interfacesAt = "interfaces/overview/interfaces_info"

// withGuests has an interface more, which no rule is for.
func withGuests(t *testing.T) *world {
	w := three(t).knowsWays()
	w.dev.interfaces = w.reads.Interfaces
	all := w.fw.Answers[interfacesAt].([]any)
	i := slices.IndexFunc(all, func(r any) bool { return r.(map[string]any)["identifier"] == "opt1" })
	guests := maps.Clone(all[i].(map[string]any))
	maps.Copy(guests, map[string]any{"identifier": "opt7", "description": "Guests", "device": "vlan07", "vlan_tag": "70", "addr4": "10.70.0.1/24", "addr6": "", "ipv6": []any{}, "routes": []any{"10.70.0.0/24"}})
	w.fw.Answers[interfacesAt] = append(slices.Clone(all), any(guests))
	return w
}

func (w *world) guestsGo() {
	all := slices.Clone(w.fw.Answers[interfacesAt].([]any))
	w.fw.Answers[interfacesAt] = slices.DeleteFunc(all, func(r any) bool { return r.(map[string]any)["identifier"] == "opt7" })
}

func on(name string, more ...change.Value) change.Step {
	s := made("For guests", "", more...)
	s.Values[1] = one("interface", strings.Split(name, ",")...)
	s.Values[3] = one("source", "10.70.0.0/24")
	return s
}

const firstRule = "before this change, no rule in the new form names the interface opt7"

func TestARuleForAnyInterface(t *testing.T) {
	for name, c := range map[string]struct {
		step change.Step
		note bool
	}{
		"one that no rule is for": {on("opt7"), true},
		"for the port of the web": {func() change.Step { s := on("opt7"); s.Values[5] = one("port", "443"); return s }(), true},
		"together with another":   {on("lan,opt7"), true},
		"one that has rules":      {on("lan"), false},
	} {
		w := withGuests(t)
		was := w.order()
		p, err := w.steps(c.step)
		if err != nil || strings.Contains(p.Text(), firstRule) != c.note {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
			continue
		}
		s := w.approves(p)
		if s.Where != change.Done {
			t.Errorf("%s: %s %s", name, s.Where, s.Why)
			continue
		}
		if r := w.fw.Rule(s.Got[0].ID); r["interface"] != strings.Join(c.step.Values[1].After, ",") || r["pf_rules"] == nil {
			t.Errorf("%s: %v", name, r)
		}
		back, err := w.relay.TakeBack(t.Context(), s.ID, ann)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if s = w.approves(back); s.Where != change.Done || w.order() != was {
			t.Errorf("%s, back: %s %s", name, s.Where, s.Why)
		}
	}
}

func TestAnInterfaceThatIsNotThere(t *testing.T) {
	w := withGuests(t)
	for _, name := range []string{"opt9", "Guests", "vlan07", ""} {
		if _, err := w.steps(on(name)); err == nil {
			t.Errorf("%q is taken", name)
		}
	}
	w.fw.Refused[interfacesAt] = http.StatusForbidden
	if _, err := w.steps(on("opt7")); err == nil || len(w.fw.Sent()) != 0 {
		t.Errorf("%v %q", err, w.fw.Sent())
	}
}

// The interface goes, or becomes another one, between the preview and the approval.
func TestTheInterfaceIsGoneSinceThePreview(t *testing.T) {
	for name, then := range map[string]func(w *world){
		"gone": (*world).guestsGo,
		"another network behind the name": func(w *world) {
			all := w.fw.Answers[interfacesAt].([]any)
			all[len(all)-1].(map[string]any)["device"] = "vlan08"
		},
	} {
		w := withGuests(t)
		p, err := w.steps(on("opt7"))
		if err != nil {
			t.Fatal(err)
		}
		then(w)
		if s := w.approves(p); s.Where != change.NotDone || !strings.Contains(s.Why, "opt7") || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %s %q %q", name, s.Where, s.Why, w.fw.Sent())
		}
	}
	// It goes right before the relay saves the rule: OPNsense takes it, and it would never work. So it doesn't stay.
	w := withGuests(t)
	was := w.order()
	w.fw.Groups = map[string]string{"opt7": gone}
	_, _, err := w.dev.Do(t.Context(), on("opt7"))
	if !errors.Is(err, change.ErrRefused) || !strings.Contains(err.Error(), "the interface of the new rule is not there any more") || w.order() != was || !strings.HasPrefix(w.fw.Sent()[len(w.fw.Sent())-1], "firewall/filter/del_rule/") {
		t.Errorf("%v %q", err, w.fw.Sent())
	}
}
