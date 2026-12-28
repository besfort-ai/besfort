// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/besfort-ai/relay/internal/change"
)

var yesNo = map[string]string{"yes": "enable", "no": "disable"}

// said are the words for the fields that have some. Without them, both write the same.
var said = map[string]map[string]string{"nat": yesNo, "source_inverted": yesNo, "destination_inverted": yesNo, "service_inverted": yesNo}

// lists are the fields in which FortiOS writes a list of names.
var lists = []string{"from_interface", "to_interface", "source", "destination", "service"}

// table is what the relay can change on a FortiGate. The transport lets nothing else through.
var table = change.Table{
	change.RuleObject: {
		Actions: []string{change.Add, change.Edit, change.Delete, change.Move}, Ordered: true, Right: "Firewall: Policy",
		Off:   change.Value{Field: change.Status, After: []string{"disable"}},
		Given: []string{"policyid", "uuid", "uuid-idx", "q_origin_key"},
		Effects: map[string]string{
			change.Add:    "THIS CHANGES TRAFFIC. The new rule decides from its place on, before the rules below it. What isn't named here gets this: the rule is on, at any time, without NAT, without security profiles, and logs only security events",
			change.Delete: "THIS CHANGES TRAFFIC. The rule is gone, and the rules below it decide. Connections can break. Taking it back brings the rule back, but not its counters",
			change.Return: "THIS CHANGES TRAFFIC. The rule comes back as it was, also with what isn't named here, and decides again from its place on",
			change.Move:   "THIS CHANGES TRAFFIC. The first rule that fits decides, so the place says which one that is",
		},
		Fields: map[string]change.Field{
			"name":                 {Name: "name", Is: change.Words, Effect: func(_, _ []string) string { return "only the name. No traffic changes" }},
			"action":               {Name: "action", Is: change.Choice, Of: []string{"accept", "deny"}, Needed: true, Effect: traffic},
			"from_interface":       {Name: "srcintf", Is: change.Names, Of: []string{"interface"}, Needed: true, Effect: traffic},
			"to_interface":         {Name: "dstintf", Is: change.Names, Of: []string{"interface"}, Needed: true, Effect: traffic},
			"source":               {Name: "srcaddr", Is: change.Names, Of: []string{"address"}, Needed: true, Effect: traffic},
			"source_inverted":      {Name: "srcaddr-negate", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			"destination":          {Name: "dstaddr", Is: change.Names, Of: []string{"address"}, Needed: true, Effect: traffic},
			"destination_inverted": {Name: "dstaddr-negate", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			"service":              {Name: "service", Is: change.Names, Of: []string{"service"}, Needed: true, Effect: traffic},
			"service_inverted":     {Name: "service-negate", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			"schedule":             {Name: "schedule", Is: change.Words, Of: []string{"schedule"}, Effect: traffic},
			"nat":                  {Name: "nat", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			change.Comment:         {Name: "comments", Is: change.Words, Effect: func(_, _ []string) string { return noTraffic }},
			change.Logging:         {Name: "logtraffic", Is: change.Choice, Of: []string{"all", "utm", "disable"}, Effect: change.LoggingEffect},
			change.Status:          {Name: "status", Is: change.Choice, Of: []string{"enable", "disable"}, Whole: true, Effect: change.StatusEffect},
		},
	},
}

func traffic(_, _ []string) string {
	return "THIS CHANGES TRAFFIC. The rule fits other traffic than before, or does something else with it. Connections can break"
}

// fresh is what a new rule gets where the step says nothing. The effect of adding one tells the person.
var fresh = map[string]any{"status": "enable", "schedule": "always", "nat": "disable", "logtraffic": "utm"}

// unset is what else FortiOS 7.4 sends for a new rule, as far as it says which traffic the rule fits and what happens to it.
// It is never sent, only used to see what the rules do after a change.
var unset = map[string]any{
	"srcaddr6": none, "dstaddr6": none, "users": none, "groups": none, "fsso-groups": none, "src-vendor-mac": none, "ztna-ems-tag": none,
	"ztna-ems-tag-secondary": none, "ztna-geo-tag": none, "poolname": none, "poolname6": none,
	"srcaddr-negate": off, "dstaddr-negate": off, "service-negate": off, "srcaddr6-negate": off, "dstaddr6-negate": off,
	"internet-service": off, "internet-service-src": off, "internet-service-negate": off, "internet-service-src-negate": off,
	"internet-service6": off, "internet-service6-src": off, "internet-service6-negate": off, "internet-service6-src-negate": off,
	"match-vip": "enable", "match-vip-only": off, "nat46": off, "nat64": off, "sgt-check": off, "ztna-device-ownership": off, "policy-expiry": off,
	"reputation-minimum": 0, "reputation-minimum6": 0, "tos-mask": "0x00", "vlan-filter": "", "ippool": off, "utm-status": off,
	"ssl-ssh-profile": "no-inspection", "inspection-mode": "flow", "av-profile": "", "webfilter-profile": "", "ips-sensor": "", "application-list": "",
	"profile-type": "single", "profile-group": "",
}

const off = "disable"

var none = []any{}

const longestName = 35 // of a rule in FortiOS

// thing has the words of the relay for what FortiOS writes.
func (c *Client) thing(all map[string]any) (change.Thing, error) {
	id := fmt.Sprint(all["policyid"])
	name, ok := all["name"].(string)
	if !ok || !isNumber(id) {
		return change.Thing{}, fmt.Errorf("FortiGate %s: a rule came without its number or its name", c.name)
	}
	t := change.Thing{ID: id, Name: name, Values: map[string][]string{}, Fields: all}
	for word, f := range table[change.RuleObject].Fields {
		if slices.Contains(lists, word) {
			if names, ok := namesIn(all[f.Name]); ok {
				t.Values[word] = names
			}
			continue
		}
		v, ok := all[f.Name].(string)
		if !ok {
			continue
		}
		if said[word] == nil {
			t.Values[word] = []string{v}
		}
		for ours, theirs := range said[word] {
			if v == theirs {
				t.Values[word] = []string{ours}
			}
		}
	}
	return t, nil
}

// namesIn reads a list such as [{"name":"port1"}].
func namesIn(v any) (names []string, ok bool) {
	all, ok := v.([]any)
	if !ok {
		return nil, false
	}
	for _, one := range all {
		m, _ := one.(map[string]any)
		name, ok := m["name"].(string)
		if !ok {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

// written are the new values of a step as FortiOS takes them.
func written(s change.Step) (map[string]any, error) {
	r := map[string]any{}
	for _, v := range s.Values {
		f, ok := table[s.Object].Fields[v.Field]
		if !ok {
			return nil, errOther
		}
		if slices.Contains(lists, v.Field) {
			names := []map[string]string{}
			for _, one := range v.After {
				names = append(names, map[string]string{"name": one})
			}
			r[f.Name] = names
			continue
		}
		if len(v.After) != 1 {
			return nil, errOther
		}
		r[f.Name] = v.After[0]
		if m := said[v.Field]; m != nil {
			if r[f.Name], ok = m[v.After[0]]; !ok {
				return nil, errOther
			}
		}
	}
	return r, nil
}

// again is a rule that was deleted, as FortiOS takes it for a new one. It keeps its number, and in a list only what names
// an entry goes back.
func again(all map[string]any) (map[string]any, error) {
	if err := ruleFields.Check(all); err != nil {
		return nil, err
	}
	r := maps.Clone(all)
	delete(r, "q_origin_key")
	delete(r, "uuid-idx")
	for name, v := range r {
		entries, ok := v.([]any)
		if !ok {
			continue
		}
		clean := make([]any, len(entries))
		for i, one := range entries {
			m, _ := one.(map[string]any)
			m = maps.Clone(m)
			delete(m, "q_origin_key")
			clean[i] = m
		}
		r[name] = clean
	}
	return r, nil
}

// added is a new rule as FortiOS takes it.
func added(s change.Step) (map[string]any, error) {
	if s.All != nil {
		return again(s.All)
	}
	fields, err := written(s)
	if err != nil {
		return nil, err
	}
	for name, v := range fresh {
		if _, ok := fields[name]; !ok {
			fields[name] = v
		}
	}
	fields["name"] = s.Name
	return fields, nil
}

func isNumber(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && strconv.Itoa(n) == s
}

// changed says whether a body has only fields of the table, each with values that it takes.
func changed(ctx context.Context, body []byte) bool {
	var sent map[string]any
	if json.Unmarshal(body, &sent) != nil || len(sent) == 0 {
		return false
	}
	for name, v := range sent {
		ok := false
		for word, f := range table[change.RuleObject].Fields {
			if f.Name == name {
				values, right := theirs(word, v)
				ok = right && f.Takes(ctx, values) == nil
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// theirs turns a value of a body back into the words of the relay.
func theirs(word string, v any) ([]string, bool) {
	if slices.Contains(lists, word) {
		return namesIn(v)
	}
	text, ok := v.(string)
	if !ok || said[word] == nil {
		return []string{text}, ok
	}
	for ours, t := range said[word] {
		if text == t {
			return []string{ours}, true
		}
	}
	return nil, false
}

// isNew says whether a body is a new rule: one with fields of the table and all that a rule needs, or a whole one that was
// there before.
func isNew(ctx context.Context, body []byte) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var sent map[string]any
	if d.Decode(&sent) != nil {
		return false
	}
	if _, ok := sent["policyid"]; ok {
		whole := maps.Clone(sent)
		whole["q_origin_key"], whole["uuid-idx"] = json.Number("0"), json.Number("0")
		return isNumber(fmt.Sprint(sent["policyid"])) && ruleFields.Check(whole) == nil
	}
	for name := range fresh {
		if _, ok := sent[name]; !ok {
			return false
		}
	}
	for _, f := range table[change.RuleObject].Fields {
		if _, ok := sent[f.Name]; f.Needed && !ok {
			return false
		}
	}
	return sent["name"] != nil && changed(ctx, body)
}

// only lets through what this package is for: the rules of one VDOM, read, or changed as the table says.
type only struct{ next http.RoundTripper }

var errOther = errors.New("FortiGate: this request is not one of the changes that the relay knows")

func (o only) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxAnswer+1))
		_ = r.Body.Close()
		if err != nil || len(body) > maxAnswer {
			return nil, errOther
		}
	}
	if !known(r, body) {
		return nil, errOther
	}
	r = r.Clone(r.Context())
	r.Body, r.GetBody = http.NoBody, nil
	if len(body) != 0 {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return o.next.RoundTrip(r)
}

func known(r *http.Request, body []byte) bool {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["vdom"]) != 1 {
		return false
	}
	delete(q, "vdom")
	number, one := strings.CutPrefix(r.URL.Path, policies+"/")
	if one && !isNumber(number) || !one && r.URL.Path != policies {
		return false
	}
	switch {
	case r.Method == http.MethodPut && one && len(q) != 0:
		to := slices.Concat(q["before"], q["after"])
		return len(q) == 2 && len(q["action"]) == 1 && q["action"][0] == "move" && len(to) == 1 && isNumber(to[0]) && to[0] != number && len(body) == 0
	case len(q) != 0:
		return false
	case r.Method == http.MethodGet, r.Method == http.MethodDelete && one:
		return len(body) == 0
	case r.Method == http.MethodPut && one:
		return changed(r.Context(), body)
	case r.Method == http.MethodPost && !one:
		return isNew(r.Context(), body)
	}
	return false
}

// List reads the rules of the VDOM in their order.
func (c *Client) List(ctx context.Context, object string) ([]change.Thing, error) {
	if _, ok := table[object]; !ok {
		return nil, errOther
	}
	rules, _, err := c.rules(ctx, "")
	if err != nil {
		return nil, err
	}
	all := make([]change.Thing, len(rules))
	for i, r := range rules {
		if all[i], err = c.thing(r); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// Do sends one step.
func (c *Client) Do(ctx context.Context, s change.Step) (string, []change.Exchange, error) {
	refuse := func(err error) (string, []change.Exchange, error) {
		return "", nil, fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	if _, ok := table[s.Object]; !ok || s.Action != change.Add && !isNumber(s.ID) {
		return refuse(errOther)
	}
	var went []change.Exchange
	sends := func(method, id string, more url.Values, fields map[string]any) ([]byte, error) {
		var body []byte
		if fields != nil {
			var err error
			if body, err = json.Marshal(fields); err != nil {
				return nil, fmt.Errorf("%w: %w", change.ErrRefused, err)
			}
		}
		var e change.Exchange
		b, refused, err := c.ask(ctx, method, id, more, body, &e)
		went = append(went, e)
		if refused {
			err = fmt.Errorf("%w: %w", change.ErrRefused, err)
		}
		return b, err
	}
	switch s.Action {
	case change.Edit:
		fields, err := written(s)
		if err != nil || len(fields) == 0 {
			return refuse(errOther)
		}
		_, err = sends(http.MethodPut, s.ID, nil, fields)
		return s.ID, went, err
	case change.Delete:
		_, err := sends(http.MethodDelete, s.ID, nil, nil)
		return s.ID, went, err
	case change.Move:
		to, err := c.place(ctx, s)
		if err != nil {
			return refuse(err)
		}
		_, err = sends(http.MethodPut, s.ID, to, nil)
		return s.ID, went, err
	case change.Add:
	default:
		return refuse(errOther)
	}
	fields, err := added(s)
	if err != nil {
		return refuse(err)
	}
	b, err := sends(http.MethodPost, "", nil, fields)
	if err != nil {
		return "", went, err
	}
	var answer struct {
		Key any `json:"mkey"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&answer); err != nil || !isNumber(fmt.Sprint(answer.Key)) {
		return "", went, fmt.Errorf("FortiGate %s: it did not say the number of the new rule", c.name)
	}
	id := fmt.Sprint(answer.Key)
	if s.Next == "" {
		return id, went, nil // a new rule stands at the end
	}
	if _, err = sends(http.MethodPut, id, url.Values{"action": {"move"}, "before": {s.Next}}, nil); !errors.Is(err, change.ErrRefused) {
		return id, went, err
	}
	// It is there, but at the wrong place. So it goes again.
	if _, gone := sends(http.MethodDelete, id, nil, nil); gone != nil {
		return id, went, errors.Join(errors.New("the new rule stands at the end of the list"), gone)
	}
	return "", went, err
}

// place says in the words of FortiOS where a rule goes. It has no word for the end, so that is right after the last one.
func (c *Client) place(ctx context.Context, s change.Step) (url.Values, error) {
	if s.Next != "" {
		return url.Values{"action": {"move"}, "before": {s.Next}}, nil
	}
	all, err := c.List(ctx, s.Object)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 || all[len(all)-1].ID == s.ID {
		return nil, errors.New("the rule is at the end already")
	}
	return url.Values{"action": {"move"}, "after": {all[len(all)-1].ID}}, nil
}

// standard are names that every FortiGate has from the beginning.
var standard = map[string][]string{"interface": {"any"}, "address": {"all", "none"}, "service": {"ALL"}, "schedule": {"always"}}

// fits refuses a step that FortiOS would take in another way than the person reads it, or a name that isn't there.
func (c *Client) fits(ctx context.Context, s change.Step, rule map[string]any, rules []map[string]any) error {
	if s.All != nil || s.Action != change.Add && s.Action != change.Edit {
		return nil // it was like this before
	}
	on := func(name string) bool { v, there := rule[name]; return there && v != "disable" && v != "" }
	after := func(word string) string {
		for _, v := range s.Values {
			if v.Field == word {
				return strings.Join(v.After, ",")
			}
		}
		return ""
	}
	if after("action") == "deny" && rule["action"] != "deny" && (others(rule) != "" || on("ippool") || on("vpntunnel")) {
		return errors.New("this rule has settings that a rule that denies may not keep, such as security profiles, an address pool or a shaper. Switch it off, or put a rule that denies before it")
	}
	name := after("name")
	if s.Action == change.Add {
		if name != "" && name != s.Name {
			return errors.New("the new rule has two names")
		}
		name = s.Name
	}
	if utf8.RuneCountInString(name) > longestName {
		return fmt.Errorf("the name of a rule has at most %d characters on a FortiGate", longestName)
	}
	for _, r := range rules {
		if name != "" && r["name"] == name && fmt.Sprint(r["policyid"]) != s.ID {
			return errors.New("another rule has this name already")
		}
	}
	for _, v := range s.Values {
		f := table[s.Object].Fields[v.Field]
		switch v.Field {
		case "source", "source_inverted":
			if on("internet-service-src") {
				return errors.New("this rule names internet services as its source. Change it on the device")
			}
		case "destination", "destination_inverted", "service", "service_inverted":
			if on("internet-service") {
				return errors.New("this rule names internet services as its destination. Change it on the device")
			}
		}
		if len(f.Of) != 1 {
			continue
		}
		there, err := c.names(ctx, f.Of[0], rules)
		if err != nil {
			return err
		}
		for _, one := range v.After {
			if !slices.Contains(there, one) {
				return fmt.Errorf("the relay found no %s with the name in the field %s on this device", f.Of[0], v.Field)
			}
		}
	}
	return nil
}

// names are those that a rule can use here.
func (c *Client) names(ctx context.Context, kind string, rules []map[string]any) ([]string, error) {
	all := slices.Clone(standard[kind])
	for _, r := range rules {
		for word, f := range table[change.RuleObject].Fields {
			if len(f.Of) != 1 || f.Of[0] != kind {
				continue
			}
			if v, ok := theirs(word, r[f.Name]); ok {
				all = append(all, v...)
			}
		}
	}
	if c.known != nil {
		more, err := c.known(ctx, kind)
		if err != nil {
			return nil, fmt.Errorf("the relay could not read which names there are: %w", err)
		}
		all = append(all, more...)
	}
	return all, nil
}

// notes say what the values of a step don't show.
func notes(s change.Step, rule map[string]any) (all []string) {
	if s.Action == change.Add && s.All == nil {
		return nil
	}
	has := func(name string) bool { entries, _ := rule[name].([]any); return len(entries) != 0 }
	sets := func(word string) bool {
		return slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field == word })
	}
	for _, one := range []struct{ word, name string }{{"source", "srcaddr-negate"}, {"destination", "dstaddr-negate"}, {"service", "service-negate"}} {
		if s.Action == change.Edit && sets(one.word) && !sets(one.word+"_inverted") && rule[one.name] == "enable" {
			all = append(all, fmt.Sprintf("rule %s turns its %s around: it fits everything except what is named", s.ID, one.word))
		}
	}
	if s.Action == change.Delete {
		for _, one := range []struct{ name, says string }{{"groups", "user groups"}, {"users", "users"}, {"srcaddr6", "IPv6 sources"}, {"dstaddr6", "IPv6 destinations"},
			{"internet-service-name", "internet services as destination"}, {"internet-service-src-name", "internet services as source"}} {
			if has(one.name) {
				all = append(all, fmt.Sprintf("rule %s also names %s. They go and come back with it", s.ID, one.says))
			}
		}
		if rule["utm-status"] == "enable" {
			all = append(all, fmt.Sprintf("rule %s has security profiles. They go and come back with it", s.ID))
		}
	}
	return all
}
