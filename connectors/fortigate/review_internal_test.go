// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/rules"
)

func TestCovers(t *testing.T) {
	t.Parallel()
	base := Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"},
		Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, Schedule: "always"}
	narrow := Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"},
		Sources: []string{"LAN"}, Destinations: []string{"all"}, Services: []string{"HTTPS"}, Schedule: "always"}
	if rules.Hides(form(base), form(narrow)) != yes {
		t.Error("all/ALL should cover a narrower policy")
	}
	if rules.Hides(form(narrow), form(base)) == yes {
		t.Error("narrow policy cannot cover a broad one")
	}
	other := narrow
	other.From = []string{"port3"}
	if rules.Hides(form(base), form(other)) == yes {
		t.Error("different interface must not be covered")
	}
	withUser := base
	withUser.Users = []string{"staff"}
	if rules.Hides(form(withUser), form(narrow)) == yes {
		t.Error("a policy limited to users covers nothing for sure")
	}
	disabled := base
	disabled.Enabled = false
	if rules.Hides(form(disabled), form(narrow)) == yes {
		t.Error("disabled policy covers nothing")
	}
	anyIntf := base
	anyIntf.From, anyIntf.To = []string{"any"}, []string{"any"}
	if rules.Hides(form(anyIntf), form(other)) != yes {
		t.Error("any/any interfaces should cover")
	}
	atNight := narrow
	atNight.Schedule = "night"
	if rules.Hides(form(base), form(atNight)) != yes || rules.Hides(form(atNight), form(narrow)) != no {
		t.Error("a policy that always applies covers one with a schedule, and not the other way round")
	}
	v6 := narrow
	v6.Sources, v6.Destinations = nil, nil
	v6.Sources6, v6.Destinations6 = []string{"all"}, []string{"all"}
	if rules.Hides(form(base), form(v6)) == yes {
		t.Error("IPv4-only policy must not cover an IPv6 policy")
	}
}

// What the FortiGate left out never turns into a yes or a no.
func TestWhatIsLeftOutStaysOpen(t *testing.T) {
	t.Parallel()
	all := func(clear func(*Policy), left ...string) *rules.Rule {
		p := Policy{Enabled: true, Action: "accept", From: []string{"any"}, To: []string{"any"}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, Schedule: "always", NotSent: left}
		if clear != nil {
			clear(&p)
		}
		return form(p)
	}
	narrow := form(Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"}, Sources: []string{"LAN"}, Destinations: []string{"DMZ"}, Services: []string{"HTTPS"}, Schedule: "always"})
	service := []rules.Service{{Name: "ALL"}}
	everybody, somebody := all(nil).Open()
	if open, _, _ := all(nil).LetsIn(service); all(nil).On != yes || everybody != yes || somebody != yes || open != yes || rules.Hides(all(nil), narrow) != yes {
		t.Fatal("with every field sent, all answers have to be yes")
	}
	clear := map[string]func(*Policy){ // what the reader makes of a list or a text that is not there
		"srcintf": func(p *Policy) { p.From = nil }, "dstintf": func(p *Policy) { p.To = nil },
		"srcaddr": func(p *Policy) { p.Sources = nil }, "dstaddr": func(p *Policy) { p.Destinations = nil },
		"service": func(p *Policy) { p.Services = nil }, "action": func(p *Policy) { p.Action = "" },
		"schedule": func(p *Policy) { p.Schedule = "" },
	}
	for _, field := range []string{"status", "action", "srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "users", "groups", "fsso-groups",
		"srcaddr-negate", "dstaddr-negate", "service-negate", "srcaddr6-negate", "internet-service", "internet-service-src", "internet-service6-negate", "policy-expiry", "schedule"} {
		r, on, who := all(clear[field], field), yes, cantTell
		switch field {
		case "status":
			on = cantTell
		case "schedule": // it says when, and not who or where
			who = yes
		}
		if r.On != on {
			t.Errorf("without %s: on is %d, want %d", field, r.On, on)
		}
		if got, some := r.Open(); got != who || some != who {
			t.Errorf("without %s: open is %d, for some %d, want %d", field, got, some, who)
		}
		if got, where, unclear := r.LetsIn(service); got != who || unclear != (who == cantTell) || (len(where) > 0) != (who == yes) {
			t.Errorf("without %s: lets in is %d to %v, unclear is %t, want %d", field, got, where, unclear, who)
		}
		if earlier, later := rules.Hides(r, narrow), rules.Hides(all(nil), all(clear[field], field)); earlier != cantTell || later != cantTell {
			t.Errorf("without %s: hides another is %d, is hidden is %d, want can't tell", field, earlier, later)
		}
	}
}

// The same for what the review of one policy needs.
func TestWhatIsLeftOutOfOnePolicy(t *testing.T) {
	t.Parallel()
	type answers struct{ allows, from, inside, to, logs answer }
	for field, want := range map[string]answers{
		"":           {yes, yes, yes, yes, yes},
		"action":     {cantTell, yes, yes, yes, yes},
		"srcintf":    {yes, cantTell, cantTell, yes, yes},
		"dstintf":    {yes, yes, yes, cantTell, yes},
		"logtraffic": {yes, yes, yes, yes, cantTell},
	} {
		p := Policy{Enabled: true, Action: "accept", From: []string{"wan1"}, To: []string{"wan2"}, Schedule: "always", Logging: "all", NotSent: []string{field}}
		switch field { // what the reader makes of it
		case "action":
			p.Action = ""
		case "srcintf":
			p.From = nil
		case "dstintf":
			p.To = nil
		case "logtraffic":
			p.Logging = ""
		}
		f := translator{in: ReviewInput{Policies: []Policy{p}}, services: openedBy{}, inside: func([]string) answer { return yes }, outside: func(names []string) answer {
			if len(names) > 0 {
				return yes
			}
			return no
		}}
		if r := f.rule(0); (answers{r.Allows, r.FromInternet, r.FromInside, r.ToInternet, r.Logs}) != want {
			t.Errorf("without %q: %d %d %d %d %d, want %v", field, r.Allows, r.FromInternet, r.FromInside, r.ToInternet, r.Logs, want)
		}
	}
}

// A reason that the policy itself gives stays, and the counter adds its own only when there is none.
func TestWhyNobodyKnowsWhenItWasUsed(t *testing.T) {
	t.Parallel()
	for _, x := range []struct{ policy, counter, want string }{{"", "", ""}, {"", "last_used", "last_used"}, {"policyid", "", "policyid"}, {"policyid", "last_used", "policyid"}} {
		p := Policy{ID: 1, Enabled: true, Action: "accept", Schedule: "always", NotSent: []string{x.policy}}
		f := translator{in: ReviewInput{Policies: []Policy{p}}, hits: map[int]PolicyHits{1: {NotSent: []string{x.counter}}}, outside: func([]string) answer { return no }, inside: func([]string) answer { return yes }}
		if got := f.rule(0).Unknown[rules.WhenUsed]; got != x.want {
			t.Errorf("without %q of the policy and %q of the counter: %q, want %q", x.policy, x.counter, got, x.want)
		}
	}
}

func TestReadable(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		p    Policy
		want bool
	}{
		"only DNS":                              {Policy{Services: []string{"DNS"}}, true},
		"no service at all":                     {Policy{}, false},
		"to an internet service":                {Policy{Services: []string{"DNS"}, InternetServices: []string{"Mail"}}, false},
		"to an internet service over IPv6":      {Policy{Services: []string{"DNS"}, to6: []string{"Mail"}}, false},
		"everything but DNS":                    {Policy{Services: []string{"DNS"}, Negated: true, negatedLists: []string{"service"}}, false},
		"everything but some addresses":         {Policy{Services: []string{"DNS"}, Negated: true, negatedLists: []string{"srcaddr"}}, true},
		"one of its lists is negated, no names": {Policy{Services: []string{"DNS"}, Negated: true}, false},
	} {
		if got := x.p.readable(); got != x.want {
			t.Errorf("%s: %t, want %t", name, got, x.want)
		}
	}
}

func TestIPMaskToPrefix(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"192.168.1.99 255.255.255.0": "192.168.1.99/24",
		"10.0.0.0 255.0.0.0":         "10.0.0.0/8",
		"0.0.0.0 0.0.0.0":            "0.0.0.0/0",
		"10.0.0.1 255.0.255.0":       "10.0.0.1 255.0.255.0",
		"garbage":                    "garbage",
		"":                           "",
	}
	for in, want := range cases {
		if got := ipMaskToPrefix(in); got != want {
			t.Errorf("ipMaskToPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzIPMaskToPrefix(f *testing.F) {
	f.Add("192.168.1.99 255.255.255.0")
	f.Add("::1 ffff::")
	f.Fuzz(func(t *testing.T, s string) {
		_ = ipMaskToPrefix(s)
	})
}

// An interface without an address has 0.0.0.0/0, and only that one is left out.
func TestInterfaceAddress(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"0.0.0.0 0.0.0.0": "", "10.0.0.0 0.0.0.0": "10.0.0.0/0", "100.0.0.0 0.0.0.0": "100.0.0.0/0", "192.0.2.1 255.255.255.0": "192.0.2.1/24", "": "",
	} {
		if got := interfaceAddress(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Two actions that the relay doesn't know can do different things, although a sentence names them alike.
func TestTwoUnknownActionsAreNotTheSame(t *testing.T) {
	t.Parallel()
	for second, want := range map[string]Severity{"redirect": High, "learn": Medium} {
		in := ReviewInput{Now: time.Now(), Policies: []Policy{
			{ID: 1, Enabled: true, Action: "learn", From: []string{"lan"}, To: []string{"dmz"}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, Schedule: "always"},
			{ID: 2, Enabled: true, Action: second, From: []string{"lan"}, To: []string{"dmz"}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, Schedule: "always"}}}
		var got []Severity
		for _, f := range Review(in).Findings {
			if f.ID == neverApplies.ID {
				got = append(got, f.Severity)
			}
		}
		if !slices.Equal(got, []Severity{want}) {
			t.Errorf("learn, then %s: %v, want %s", second, got, want)
		}
	}
}

// Only a text from an answer stands for another name. A real one stays what it is, also when the device has none
// like it: the answer about one that only looks the same would be about another object.
func TestAsShown(t *testing.T) {
	t.Parallel()
	h := &guard.Hide{StandIns: guard.NewStandIns("abc")}
	names := slices.Values([]string{"LAN", "out-198.51.100.7"})
	shown := h.Text("out-198.51.100.7")
	for asked, want := range map[string]string{"out-198-51-100-7": "out-198-51-100-7", "out-198.51.100.7": "out-198.51.100.7", shown: "out-198.51.100.7", " " + shown + " ": "out-198.51.100.7", shown + "0": shown + "0"} {
		if got, err := asShown(h, asked, names); got != want || err != nil {
			t.Errorf("%q: %q, %v, want %q", asked, got, err, want)
		}
	}
}

// The first of many is not in the tenth, whatever it stands for, and a text is hidden as the device writes it.
func TestSearchForAStandIn(t *testing.T) {
	t.Parallel()
	h := &guard.Hide{StandIns: guard.NewStandIns("abc")}
	for _, kind := range []string{"user", "mail", "public", "hidden"} {
		s, err := newSearch(kind+"-abc-1", h)
		if err != nil || !s.hit("a "+kind+"-abc-1 b") || s.hit("a "+kind+"-abc-10") {
			t.Errorf("%s: %v", kind, err)
		}
	}
	const name = "Office=anna@example.com"
	if s, err := newSearch(name, h); err != nil || !s.hit(h.Text(name)) {
		t.Errorf("%s as %s: %v", name, h.Text(name), err)
	}
}

func TestFewerNumbers(t *testing.T) {
	t.Parallel()
	list := func(n int) string {
		all := make([]string, n)
		for i := range all {
			all[i] = strconv.Itoa(i + 1)
		}
		return strings.Join(all, ", ")
	}
	for text, want := range map[string]string{
		"policies " + list(30) + " are":            "policies " + list(30) + " are",
		"policies " + list(31) + " are":            "policies " + list(20) + " and 11 more are",
		"services " + list(40) + ", 41x and more":  "services " + list(20) + " and 20 more, 41x and more",
		list(31) + " and " + list(5) + ", " + "7a": list(20) + " and 11 more and " + list(5) + ", 7a",
		"x" + list(31): "x1, " + strings.TrimPrefix(list(31), "1, "),
	} {
		if got := fewer(text); got != want {
			t.Errorf("%s\n got %s\nwant %s", text, got, want)
		}
	}
}

// Each virtual domain has rules of its own. The review names those that it didn't read, as far as the interfaces show them.
func TestOtherVDOMs(t *testing.T) {
	t.Parallel()
	seen := []Interface{{Name: "port1", VDOM: "root"}, {Name: "port5", VDOM: "shop"}, {Name: "port6", VDOM: "guests"}, {Name: "port7", VDOM: "shop"}, {Name: "port8"}, {Name: "ha", VDOM: "vsys_ha"}}
	root := &SystemStatus{VDOM: "root"}
	for name, x := range map[string]struct {
		in   ReviewInput
		want string
	}{
		"the one in the config": {ReviewInput{VDOM: "shop", readVDOM: "shop", Status: root, Interfaces: seen}, "read only one of them, and not: guests, root."},
		"the one of the key":    {ReviewInput{readVDOM: "shop", Status: root, Interfaces: seen}, "read only one of them, and not: guests, root."},
		"nobody says which":     {ReviewInput{Status: root, Interfaces: seen}, "read only one of them."},
		"only one":              {ReviewInput{readVDOM: "root", Status: root, Interfaces: seen[:1]}, ""},
		"one, nobody says it":   {ReviewInput{Status: root, Interfaces: seen[:1]}, ""},
		"one of FortiOS itself": {ReviewInput{readVDOM: "root", Status: root, Interfaces: []Interface{seen[0], seen[5]}}, ""},
		"a backup":              {ReviewInput{FromBackup: true, Status: root, Interfaces: seen}, ""},
	} {
		x.in.Now = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
		r, err := review(t.Context(), x.in)
		if err != nil {
			t.Fatal(name, err)
		}
		notes := strings.Join(r.Notes, "\n")
		if x.want == "" && strings.Contains(notes, "more virtual domains") || !strings.Contains(notes, x.want) {
			t.Errorf("%s: %s", name, notes)
		}
	}
}
