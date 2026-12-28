// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/rules"
	"github.com/besfort-ai/relay/mock/fortios"
)

// withObjects is a FortiGate with three rules, and with addresses, services and groups that they use.
func withObjects(t *testing.T) *world {
	t.Helper()
	w := threeRules(t)
	for name, subnet := range map[string]string{"office": "192.0.2.0 255.255.255.128", "lab": "192.0.2.200 255.255.255.255", "spare": "198.51.100.0 255.255.255.0"} {
		w.fgt.SetObject(fortios.Addresses, name, map[string]any{"type": "ipmask", "subnet": subnet})
	}
	w.fgt.SetObject(fortios.AddressGroups, "sites", map[string]any{"type": "default", "exclude": "disable", "member": list("lab")})
	w.fgt.SetObject(fortios.Services, "HTTPS", map[string]any{"protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"})
	w.fgt.SetObject(fortios.Services, "phones", map[string]any{"protocol": "TCP/UDP/SCTP", "tcp-portrange": "5060 5061", "udp-portrange": "16384-32767"})
	w.fgt.SetObject(fortios.ServiceGroups, "talk", map[string]any{"member": list("phones")})
	w.fgt.Edit(6, map[string]any{"srcaddr": list("sites")})
	return w
}

func of(action, object, id string, values ...change.Value) change.Step {
	s := change.Step{Action: action, Object: object, ID: id, Values: values}
	if action == change.Add {
		s.ID, s.Name = "", id
	}
	return s
}

func TestEachObjectAndBack(t *testing.T) {
	names := func(v any) []string { n, _ := namesIn(v); return n }
	for name, c := range map[string]struct {
		step       change.Step
		list, id   string
		field      string
		want, text string
	}{
		"add an address":     {of(change.Add, addressObject, "printers", value("network", "192.0.2.64/28")), fortios.Addresses, "printers", "subnet", "192.0.2.64 255.255.255.240", "No traffic changes until a rule uses it"},
		"add one address":    {of(change.Add, addressObject, "printer 7", value("network", "192.0.2.7")), fortios.Addresses, "printer 7", "subnet", "192.0.2.7 255.255.255.255", `"printer 7"`},
		"edit an address":    {of(change.Edit, addressObject, "lab", value("network", "192.0.2.192/26")), fortios.Addresses, "lab", "subnet", "192.0.2.192 255.255.255.192", "rule 6 uses this address"},
		"delete an address":  {of(change.Delete, addressObject, "spare"), fortios.Addresses, "spare", "", "", "no traffic changes"},
		"add a group":        {of(change.Add, addressGroup, "all sites", value("members", "office", "sites")), fortios.AddressGroups, "all sites", "member", "office,sites", `"office", "sites"`},
		"edit a group":       {of(change.Edit, addressGroup, "sites", value("members", "lab", "spare")), fortios.AddressGroups, "sites", "member", "lab,spare", "THIS CHANGES TRAFFIC"},
		"add a service":      {of(change.Add, serviceObject, "backup", value("tcp_ports", "9419", "10005-10010")), fortios.Services, "backup", "tcp-portrange", "9419 10005-10010", "9419"},
		"edit a service":     {of(change.Edit, serviceObject, "phones", value("udp_ports", "20000-20100")), fortios.Services, "phones", "udp-portrange", "20000-20100", "no rule uses this service now"},
		"no TCP port left":   {of(change.Edit, serviceObject, "phones", value("tcp_ports")), fortios.Services, "phones", "tcp-portrange", "", "phones"},
		"add services":       {of(change.Add, serviceGroup, "work", value("members", "HTTPS", "talk")), fortios.ServiceGroups, "work", "member", "HTTPS,talk", "work"},
		"delete a group":     {of(change.Delete, serviceGroup, "talk"), fortios.ServiceGroups, "talk", "", "", "talk"},
		"comment of a group": {of(change.Edit, serviceGroup, "talk", value(change.Comment, "for the desk")), fortios.ServiceGroups, "talk", "comment", "for the desk", "only the comment"},
	} {
		t.Run(name, func(t *testing.T) {
			w := withObjects(t)
			was := w.fgt.Object(c.list, c.id)
			p, err := w.steps(c.step)
			if !strings.Contains(p.Text(), c.text) {
				t.Errorf("%s is missing in\n%s", c.text, p.Text())
			}
			if len(w.fgt.Changes()) != 0 {
				t.Error("the preview changed something")
			}
			s := w.does(p, err)
			now := w.fgt.Object(c.list, c.id)
			got := fmt.Sprint(now[c.field])
			if _, ok := now[c.field].([]any); ok {
				got = strings.Join(names(now[c.field]), ",")
			}
			if s.Where != change.Done || c.step.Action == change.Delete != (now == nil) || now != nil && got != c.want {
				t.Fatalf("it ended as %q (%s), and the device has %q, want %q: %q", s.Where, s.Why, got, c.want, w.fgt.Changes())
			}
			u, err := w.relay.TakeBack(t.Context(), p.ID, ann)
			if s = w.does(u, err); s.Where != change.Done {
				t.Fatalf("the way back ended as %q (%s)", s.Where, s.Why)
			}
			if back := w.fgt.Object(c.list, c.id); !reflect.DeepEqual(clean(back), clean(was)) {
				t.Errorf("it was\n%v\nand is\n%v", was, back)
			}
		})
	}
}

// clean is an object without what each answer of the device writes anew.
func clean(o map[string]any) string {
	if o == nil {
		return "none"
	}
	members, _ := namesIn(o["member"])
	return fmt.Sprintln(o["name"], o["subnet"], o["tcp-portrange"], o["udp-portrange"], o["type"], o["protocol"], o["comment"], members)
}

// A rule and the address, the group and the service it needs are one change, with one approval and one way back.
func TestRuleWithItsObjects(t *testing.T) {
	w := withObjects(t)
	rule := newRule("7")
	for i, v := range rule.Values {
		switch v.Field {
		case "source":
			rule.Values[i].After = []string{"floor 2"}
		case "service":
			rule.Values[i].After = []string{"print"}
		}
	}
	p, err := w.steps(of(change.Add, addressObject, "printers", value("network", "192.0.2.64/28")), of(change.Add, addressGroup, "floor 2", value("members", "printers")),
		of(change.Add, serviceObject, "print", value("tcp_ports", "9100")), rule)
	if s := w.does(p, err); s.Where != change.Done || !slices.Equal(w.fgt.Numbers(), []int{5, 8, 7, 6}) {
		t.Fatalf("%q %s, %v", s.Where, s.Why, w.fgt.Numbers())
	}
	u, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if s := w.does(u, err); s.Where != change.Done {
		t.Fatalf("%q %s", s.Where, s.Why)
	}
	if !slices.Equal(w.fgt.Numbers(), []int{5, 7, 6}) || w.fgt.Object(fortios.Addresses, "printers") != nil || w.fgt.Object(fortios.AddressGroups, "floor 2") != nil || w.fgt.Object(fortios.Services, "print") != nil {
		t.Errorf("something is left: %v", w.fgt.Numbers())
	}
}

// FortiOS lets an address and a service have the same name. In one change, they stay two things.
func TestSameNameForTwoKinds(t *testing.T) {
	w := withObjects(t)
	p, err := w.steps(of(change.Add, addressObject, "camera", value("network", "192.0.2.80")), of(change.Add, serviceObject, "camera", value("tcp_ports", "8443")))
	if s := w.does(p, err); s.Where != change.Done || s.Got[0] == s.Got[1] {
		t.Fatalf("%q %s, %v", s.Where, s.Why, s.Got)
	}
	u, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if s := w.does(u, err); s.Where != change.Done {
		t.Fatalf("%q %s", s.Where, s.Why)
	}
	if w.fgt.Object(fortios.Addresses, "camera") != nil || w.fgt.Object(fortios.Services, "camera") != nil {
		t.Error("something is left")
	}
}

// What somebody else uses by now stays when the change is taken back, and everything around it, too. The person reads that before.
func TestTakenBackButStillInUse(t *testing.T) {
	add := []change.Step{of(change.Add, addressObject, "printers", value("network", "192.0.2.64/28")), of(change.Add, addressGroup, "floor 2", value("members", "printers")), of(change.Add, serviceObject, "print", value("tcp_ports", "9100"))}
	for name, c := range map[string]struct {
		uses  map[string]any
		stays []string
		goes  int
	}{
		"nothing":     {nil, nil, 3},
		"the group":   {map[string]any{"srcaddr": list("floor 2")}, []string{`the address_group "floor 2", because something else uses it by now: rule 5`, `the address "printers", because something else uses it by now: a group`}, 1},
		"the service": {map[string]any{"service": list("print")}, []string{`the service "print", because something else uses it by now: rule 5`}, 2},
		"both":        {map[string]any{"service": list("print"), "dstaddr": list("floor 2")}, []string{"service", "address_group", "address"}, 0},
	} {
		w := withObjects(t)
		p, err := w.steps(add...)
		w.does(p, err)
		w.fgt.Edit(5, c.uses)
		u, err := w.relay.TakeBack(t.Context(), p.ID, ann)
		if c.goes == 0 {
			if err == nil || !strings.Contains(err.Error(), "nothing of this change can be taken back now") {
				t.Errorf("%s: %v\n%s", name, err, u.Text())
			}
			continue
		}
		for _, one := range c.stays {
			if !strings.Contains(u.Text(), "Stays:    "+one+"\n") {
				t.Errorf("%s: %s is missing in\n%s", name, one, u.Text())
			}
		}
		if s := w.does(u, err); s.Where != change.Done || len(u.Steps) != c.goes || len(u.Stays) != len(c.stays) {
			t.Errorf("%s: %q %s, %d steps, %q", name, s.Where, s.Why, len(u.Steps), u.Stays)
		}
		for _, o := range [][2]string{{fortios.Addresses, "printers"}, {fortios.AddressGroups, "floor 2"}, {fortios.Services, "print"}} {
			if stays := strings.Contains(u.Text(), "Stays:") && strings.Contains(strings.Join(u.Stays, " "), `"`+o[1]+`"`); stays != (w.fgt.Object(o[0], o[1]) != nil) {
				t.Errorf("%s: %s", name, o[1])
			}
		}
	}
}

func TestObjectsNotPrepared(t *testing.T) {
	for name, c := range map[string]struct {
		steps []change.Step
		want  string
	}{
		"in use by a rule":        {[]change.Step{of(change.Delete, addressObject, "office")}, "still in use"},
		"in use by a group":       {[]change.Step{of(change.Delete, addressObject, "lab")}, "a group"},
		"in use by a new rule":    {[]change.Step{of(change.Add, addressObject, "x", value("network", "192.0.2.9")), of(change.Add, addressGroup, "y", value("members", "x")), of(change.Delete, addressObject, "x")}, ""},
		"built in":                {[]change.Step{of(change.Edit, addressObject, "all", value("network", "192.0.2.9"))}, ""},
		"a name that is taken":    {[]change.Step{of(change.Add, addressGroup, "Office", value("members", "lab"))}, "taken"},
		"a name of the device":    {[]change.Step{of(change.Add, addressObject, "all", value("network", "192.0.2.9"))}, "taken"},
		"a slash in the name":     {[]change.Step{of(change.Add, addressObject, "a/b", value("network", "192.0.2.9"))}, "characters"},
		"host bits":               {[]change.Step{of(change.Add, addressObject, "x", value("network", "192.0.2.9/24"))}, ""},
		"IPv6":                    {[]change.Step{of(change.Add, addressObject, "x", value("network", "2001:db8::/32"))}, "IPv4"},
		"two networks":            {[]change.Step{of(change.Add, addressObject, "x", value("network", "192.0.2.0/25", "192.0.2.128/25"))}, ""},
		"no port at all":          {[]change.Step{of(change.Add, serviceObject, "x", value(change.Comment, "c"))}, "needs a TCP or a UDP port"},
		"the last port goes":      {[]change.Step{of(change.Edit, serviceObject, "HTTPS", value("tcp_ports"))}, "needs a TCP or a UDP port"},
		"itself":                  {[]change.Step{of(change.Edit, addressGroup, "sites", value("members", "lab", "sites"))}, "itself"},
		"nobody knows the member": {[]change.Step{of(change.Add, addressGroup, "x", value("members", "nobody"))}, "found no address"},
		"a service as address":    {[]change.Step{of(change.Add, addressGroup, "x", value("members", "phones"))}, "found no address"},
		"moved":                   {[]change.Step{of(change.Move, addressObject, "lab")}, ""},
	} {
		w := withObjects(t)
		if p, err := w.steps(c.steps...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
		if len(w.fgt.Changes()) != 0 {
			t.Errorf("%s: it changed something", name)
		}
	}
}

// An object of a kind that the relay can't write in full stays as it is.
func TestObjectsOfAnotherForm(t *testing.T) {
	for name, c := range map[string]struct {
		list, id string
		fields   map[string]any
		step     change.Step
	}{
		"a range":           {fortios.Addresses, "lab", map[string]any{"type": "iprange", "subnet": nil, "start-ip": "192.0.2.1", "end-ip": "192.0.2.9"}, of(change.Edit, addressObject, "lab", value("network", "192.0.2.9"))},
		"a name in the DNS": {fortios.Addresses, "lab", map[string]any{"type": "fqdn", "fqdn": "www.example.com"}, of(change.Edit, addressObject, "lab", value("network", "192.0.2.9"))},
		"source ports":      {fortios.Services, "phones", map[string]any{"tcp-portrange": "80:1024-65535"}, of(change.Edit, serviceObject, "phones", value("tcp_ports", "80"))},
		"a new field":       {fortios.Addresses, "spare", map[string]any{"from-the-future": "x"}, of(change.Delete, addressObject, "spare")},
	} {
		w := withObjects(t)
		w.fgt.SetObject(c.list, c.id, c.fields)
		if p, err := w.steps(c.step); err == nil {
			t.Errorf("%s: no error\n%s", name, p.Text())
		}
	}
}

// A field that the device leaves out is not known. It doesn't mean that the service has no such ports, not before a change and not after it.
func TestServiceWithoutAField(t *testing.T) {
	w := withObjects(t)
	delete(w.fgt.Objects[fortios.Services]["phones"], "udp-portrange")
	if p, err := w.steps(of(change.Edit, serviceObject, "phones", value("udp_ports", "20000"))); err == nil || !strings.Contains(err.Error(), "udp_ports") || len(w.fgt.Changes()) != 0 {
		t.Errorf("%v\n%s", err, p.Text())
	}

	w = withObjects(t)
	w.fgt.After = func() bool {
		delete(w.fgt.Objects[fortios.Services]["phones"], "tcp-portrange")
		return true
	}
	p, err := w.steps(of(change.Edit, serviceObject, "phones", value("tcp_ports")))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "root"); s.Where == change.Done {
		t.Errorf("done, although the device doesn't say which ports are left: %+v %v", s, err)
	}
}

// FortiOS lets a route use an address or a group only with this mark. The relay never moves a route, so only the comment can change.
func TestObjectsForRoutes(t *testing.T) {
	marked := map[string]any{"allow-routing": "enable"}
	for name, c := range map[string]struct {
		list, id string
		step     change.Step
		ok       bool
	}{
		"an address":          {fortios.Addresses, "lab", of(change.Edit, addressObject, "lab", value("network", "192.0.2.9")), false},
		"its comment":         {fortios.Addresses, "lab", of(change.Edit, addressObject, "lab", value(change.Comment, "x")), true},
		"a group":             {fortios.AddressGroups, "sites", of(change.Edit, addressGroup, "sites", value("members", "spare")), false},
		"in a group":          {fortios.AddressGroups, "sites", of(change.Edit, addressObject, "lab", value("network", "192.0.2.9")), false},
		"beside such a group": {fortios.AddressGroups, "sites", of(change.Edit, addressObject, "spare", value("network", "192.0.2.9")), true},
	} {
		w := withObjects(t)
		w.fgt.SetObject(c.list, c.id, marked)
		if p, err := w.steps(c.step); (err == nil) != c.ok || err != nil && !strings.Contains(err.Error(), "routes may use this") {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
	}
}

// Something that the relay doesn't read can use an object, such as a VPN or the access to the FortiGate itself. FortiOS counts it.
func TestObjectsUsedElsewhere(t *testing.T) {
	const no = "something else than rules may use this"
	for name, c := range map[string]struct {
		used string
		step change.Step
		says string
	}{
		"an address":           {"spare", of(change.Edit, addressObject, "spare", value("network", "192.0.2.9")), no},
		"beside a rule":        {"office", of(change.Edit, addressObject, "office", value("network", "192.0.2.9")), no},
		"the group around it":  {"sites", of(change.Edit, addressObject, "lab", value("network", "192.0.2.9")), no},
		"a group":              {"sites", of(change.Edit, addressGroup, "sites", value("members", "spare")), no},
		"a service":            {"phones", of(change.Edit, serviceObject, "phones", value("tcp_ports", "80")), no},
		"the services around":  {"talk", of(change.Edit, serviceObject, "phones", value("tcp_ports", "80")), no},
		"to delete":            {"spare", of(change.Delete, addressObject, "spare"), "still in use: something else than a rule or a group"},
		"only the comment":     {"spare", of(change.Edit, addressObject, "spare", value(change.Comment, "x")), ""},
		"another one":          {"lab", of(change.Edit, addressObject, "spare", value("network", "192.0.2.9")), ""},
		"delete an unused one": {"lab", of(change.Delete, addressObject, "spare"), ""},
	} {
		w := withObjects(t)
		w.fgt.Elsewhere = map[string]int{c.used: 1}
		p, err := w.steps(c.step)
		if c.says == "" && err != nil || c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says)) {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
	}
}

// Without the count of the device, nobody can tell whether something else uses an object.
func TestNoCountOfTheUses(t *testing.T) {
	all := lists{addressObject: {{"name": "spare", "allow-routing": "disable"}}}
	if err := all.alone(of(change.Edit, addressObject, "spare", value("network", "192.0.2.9"))); err == nil || !strings.Contains(err.Error(), "something else than rules may use this") {
		t.Errorf("the relay changes an address without knowing what uses it: %v", err)
	}
}

// Between the preview and the approval, a VPN can take the address, too.
func TestUsedElsewhereSinceThePreview(t *testing.T) {
	w := withObjects(t)
	p, err := w.steps(of(change.Edit, addressObject, "spare", value("network", "192.0.2.9")))
	if err != nil {
		t.Fatal(err)
	}
	w.fgt.Elsewhere = map[string]int{"spare": 1}
	s, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "terminal:root")
	if err == nil && s.Where == change.Done || len(w.fgt.Changes()) != 0 {
		t.Errorf("%v %q %v", err, s.Where, w.fgt.Changes())
	}
}

// Somebody else can use an object between the preview and the approval, and then it stays.
func TestUsedSinceThePreview(t *testing.T) {
	w := withObjects(t)
	p, err := w.steps(of(change.Delete, addressObject, "spare"))
	if err != nil {
		t.Fatal(err)
	}
	w.fgt.Edit(5, map[string]any{"srcaddr": list("office", "spare")})
	s, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "terminal:root")
	if err == nil && s.Where == change.Done || w.fgt.Object(fortios.Addresses, "spare") == nil || len(w.fgt.Changes()) != 0 {
		t.Errorf("%v %q %v", err, s.Where, w.fgt.Changes())
	}
}

// An address in a rule that lets the relay through can take it the way, too, and so can a group around it.
func TestObjectsOnTheWay(t *testing.T) {
	through := func(_ context.Context, now map[string][]map[string]any, _ string) (rules.Answer, []int) {
		for _, a := range now[addressObject] {
			if a["name"] == "lab" && a["subnet"] != "192.0.2.200 255.255.255.255" {
				return rules.No, nil
			}
		}
		return rules.Yes, []int{5}
	}
	for name, c := range map[string]struct {
		step change.Step
		ways []Way
		ok   bool
		told bool
	}{
		"takes it":           {of(change.Edit, addressObject, "lab", value("network", "192.0.2.9")), []Way{through}, false, false},
		"no rule uses it":    {of(change.Edit, addressObject, "spare", value("network", "192.0.2.9")), []Way{through}, true, false},
		"nobody can tell":    {of(change.Edit, addressObject, "lab", value("network", "192.0.2.9")), nil, true, true},
		"another in the way": {of(change.Edit, addressGroup, "sites", value("members", "spare")), []Way{through}, true, false},
		"only the comment":   {of(change.Edit, addressObject, "lab", value(change.Comment, "x")), nil, true, false},
	} {
		w := withObjects(t)
		w.dev.ways = func(context.Context) []Way { return c.ways }
		p, err := w.steps(c.step)
		if (err == nil) != c.ok || c.ok && strings.Contains(p.Text(), "if the relay reaches its Besfort server") != c.told {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
	}
}

// Without Objects, the relay offers rules alone, and prepares nothing else.
func TestOffersRulesAlone(t *testing.T) {
	w := withObjects(t)
	w.dev.offersObjects = false
	if all := w.dev.Table(); len(all) != 1 || all[change.RuleObject].Fields == nil {
		t.Errorf("it offers %d kinds", len(all))
	}
	for _, s := range []change.Step{of(change.Add, addressObject, "printer 7", value("network", "192.0.2.7")), of(change.Edit, serviceObject, "phones", value("tcp_ports", "5060")), of(change.Delete, addressGroup, "sites")} {
		if _, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", For: ann, Steps: []change.Step{s}}); err == nil || !strings.Contains(err.Error(), "knows no such change") {
			t.Errorf("%s of %s: %v", s.Action, s.Object, err)
		}
	}
	if _, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", For: ann, Steps: []change.Step{of(change.Edit, change.RuleObject, "6", value("source", "office"))}}); err != nil {
		t.Errorf("a rule that takes an address: %v", err)
	}
}
