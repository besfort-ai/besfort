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
	"unicode"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/change"
)

var yesNo = map[string]string{"yes": "enable", "no": "disable"}

// said are the words for the fields that have some. Without them, both write the same.
var said = map[string]map[string]string{"nat": yesNo, "security_profiles": yesNo, "source_inverted": yesNo, "destination_inverted": yesNo, "service_inverted": yesNo}

// listed are the fields in which FortiOS writes a list of names.
var listed = []string{"from_interface", "to_interface", "source", "destination", "service", "members"}

// table is what the relay can change on a FortiGate. The transport lets nothing else through.
var table = change.Table{
	change.RuleObject: {
		Actions: []string{change.Add, change.Edit, change.Delete, change.Move}, Ordered: true, Right: "Firewall: Policy",
		Off:   change.Value{Field: change.Status, After: []string{"disable"}},
		Given: []string{"policyid", "uuid", "uuid-idx", "q_origin_key"}, Again: true,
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
			"security_profiles":    {Name: "utm-status", Is: change.Choice, Of: []string{"yes", "no"}, Effect: inspects("no")},
			"antivirus":            {Name: "av-profile", Is: change.Words, Of: []string{"antivirus profile"}, Note: aProfile, Effect: inspects(noProfile)},
			"web_filter":           {Name: "webfilter-profile", Is: change.Words, Of: []string{"web filter profile"}, Note: aProfile, Effect: inspects(noProfile)},
			"ips":                  {Name: "ips-sensor", Is: change.Words, Of: []string{"IPS sensor"}, Note: aProfile, Effect: inspects(noProfile)},
			"application_control":  {Name: "application-list", Is: change.Words, Of: []string{"application list"}, Note: aProfile, Effect: inspects(noProfile)},
			"ssl_inspection":       {Name: "ssl-ssh-profile", Is: change.Words, Of: []string{"SSL inspection profile"}, Note: inUse, Effect: opensTLS},
			change.Comment:         {Name: "comments", Is: change.Words, Effect: func(_, _ []string) string { return noTraffic }},
			change.Logging:         {Name: "logtraffic", Is: change.Choice, Of: []string{"all", "utm", "disable"}, Effect: change.LoggingEffect},
			change.Status:          {Name: "status", Is: change.Choice, Of: []string{"enable", "disable"}, Whole: true, Effect: change.StatusEffect},
		},
	},
	addressObject: object("Firewall: Address", map[string]change.Field{"network": {Name: "subnet", Is: change.Network, Needed: true, Effect: reaches}}),
	addressGroup:  object("Firewall: Address", members(addressObject)),
	serviceObject: object("Firewall: Service", map[string]change.Field{
		"tcp_ports": {Name: "tcp-portrange", Is: change.Ports, Effect: reaches},
		"udp_ports": {Name: "udp-portrange", Is: change.Ports, Effect: reaches},
	}),
	serviceGroup: object("Firewall: Service", members(serviceObject)),
}

func traffic(_, _ []string) string {
	return "THIS CHANGES TRAFFIC. The rule fits other traffic than before, or does something else with it. Connections can break"
}

// fresh is what a new object gets where the step says nothing. For a rule, the effect of adding one tells the person.
var fresh = map[string]map[string]any{
	change.RuleObject: {"status": "enable", "schedule": "always", "nat": "disable", "logtraffic": "utm"},
	addressObject:     {"type": "ipmask"},
	serviceObject:     {"protocol": "TCP/UDP/SCTP"},
}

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
func (c *Client) thing(object string, all map[string]any) (change.Thing, error) {
	id := idOf(object, all)
	name, ok := all["name"].(string)
	if !ok || !isID(object, id) {
		return change.Thing{}, fmt.Errorf("FortiGate %s: a %s came without its number or its name", c.name, object)
	}
	if _, ok := all[counted]; ok { // the number of its uses is nothing of the object itself
		all = maps.Clone(all)
		delete(all, counted)
	}
	t := change.Thing{ID: id, Name: name, Values: map[string][]string{}, Fields: all}
	for word, f := range table[object].Fields {
		if v, ok := ours(word, all[f.Name]); ok {
			t.Values[word] = v
		}
	}
	return t, nil
}

// isID says whether an object can have this ID: a rule has a number, everything else its name.
func isID(object, id string) bool {
	if object == change.RuleObject {
		return isNumber(id)
	}
	return id != "" && len(id) <= 4*longestObject && !strings.ContainsFunc(id, unicode.IsControl) && id != "." && id != ".."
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
		if slices.Contains(listed, v.Field) {
			names := []any{} // in the form in which the answers of a FortiGate are read
			for _, one := range v.After {
				names = append(names, map[string]any{"name": one})
			}
			r[f.Name] = names
			continue
		}
		if f.Is == change.Ports {
			r[f.Name] = strings.Join(v.After, " ")
			if len(v.After) == 0 {
				r[f.Name] = nil // a FortiGate says yes to an empty text here and keeps the old ports
			}
			continue
		}
		if len(v.After) != 1 {
			return nil, errOther
		}
		if f.Is == change.Network {
			var err error
			if r[f.Name], err = subnet(v.After); err != nil {
				return nil, err
			}
			continue
		}
		r[f.Name] = v.After[0]
		if v.After[0] == noProfile && slices.Contains(profiles, v.Field) {
			r[f.Name] = ""
		}
		if m := said[v.Field]; m != nil {
			if r[f.Name], ok = m[v.After[0]]; !ok {
				return nil, errOther
			}
		}
	}
	return r, nil
}

// notSent are the numbers that FortiOS gives an object itself.
var notSent = []string{"q_origin_key", "uuid-idx"}

// again is an object that was deleted, as FortiOS takes it for a new one. A rule keeps its number, and in a list only what names
// an entry goes back.
func again(object string, all map[string]any) (map[string]any, error) {
	if _, err := objectFields[object].Check(context.Background(), all, false); err != nil {
		return nil, err
	}
	r := maps.Clone(all)
	for _, name := range notSent {
		delete(r, name)
	}
	for name, v := range r {
		entries, ok := v.([]any)
		if !ok {
			continue
		}
		clean := make([]any, len(entries))
		for i, one := range entries {
			m, ok := one.(map[string]any)
			if !ok { // only in a field that the relay doesn't know
				clean[i] = one
				continue
			}
			m = maps.Clone(m)
			delete(m, "q_origin_key")
			clean[i] = m
		}
		r[name] = clean
	}
	return r, nil
}

// added is a new object as FortiOS takes it.
func added(s change.Step) (map[string]any, error) {
	if s.All != nil {
		return again(s.Object, s.All)
	}
	fields, err := written(s)
	if err != nil {
		return nil, err
	}
	for name, v := range fresh[s.Object] {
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
func changed(ctx context.Context, object string, body []byte, also ...string) bool {
	var sent map[string]any
	if json.Unmarshal(body, &sent) != nil || len(sent) == 0 {
		return false
	}
	for name, v := range sent {
		ok := slices.Contains(also, name) || object != change.RuleObject && fresh[object][name] != nil && fresh[object][name] == v
		for word, f := range table[object].Fields {
			if f.Name == name {
				values, right := ours(word, v)
				if v == nil && f.Is == change.Ports { // no port is left. From a device, it would mean that the field is missing
					values, right = nil, true
				}
				ok = right && f.Takes(ctx, values) == nil
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// ours turns a value of FortiOS into the words of the relay. It says no when they have none for it.
func ours(word string, v any) ([]string, bool) {
	if slices.Contains(listed, word) {
		return namesIn(v)
	}
	text, ok := v.(string)
	switch {
	case !ok:
		return nil, false
	case word == "network":
		return network(text)
	case word == "tcp_ports" || word == "udp_ports":
		return portsIn(text)
	case text == "" && slices.Contains(profiles, word):
		return []string{noProfile}, true
	case said[word] == nil:
		return []string{text}, true
	}
	for our, t := range said[word] {
		if text == t {
			return []string{our}, true
		}
	}
	return nil, false
}

// wholeKey is for the deleted object that a step brings back.
type wholeKey struct{}

// isNew says whether a body is a new object: one with fields of the table and all that it needs, or a whole one that was
// there before.
func isNew(ctx context.Context, object string, body []byte) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var sent map[string]any
	if d.Decode(&sent) != nil {
		return false
	}
	if all, ok := ctx.Value(wholeKey{}).(map[string]any); ok { // only what this object had, and all of it
		was, err := again(object, all)
		b, err2 := json.Marshal(was)
		return err == nil && err2 == nil && isID(object, idOf(object, sent)) && bytes.Equal(b, body)
	}
	if _, ok := sent["uuid"]; ok {
		whole := maps.Clone(sent)
		whole["q_origin_key"], whole["uuid-idx"] = any(idOf(object, sent)), json.Number("0")
		switch object {
		case change.RuleObject:
			whole["q_origin_key"] = json.Number("0")
		case addressObject, addressGroup:
			delete(whole, "uuid-idx")
		}
		unknown, err := objectFields[object].Check(ctx, whole, true)
		return err == nil && len(unknown) == 0 && isID(object, idOf(object, sent))
	}
	for name := range fresh[object] {
		if _, ok := sent[name]; !ok {
			return false
		}
	}
	for _, f := range table[object].Fields {
		if _, ok := sent[f.Name]; f.Needed && !ok {
			return false
		}
	}
	name, ok := sent["name"].(string)
	return ok && name != "" && (object == change.RuleObject || isID(object, name)) && changed(ctx, object, body, "name")
}

// only lets through what this package is for: the objects of one VDOM, read, or changed as the table says.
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
	if one, ok := r.Context().Value(settingKey{}).(request); ok {
		delete(q, "vdom")
		return one.allows(r, q, body)
	}
	delete(q, "vdom")
	object, id := "", ""
	for kind, path := range paths {
		if after, ok := strings.CutPrefix(r.URL.EscapedPath(), path); ok && (after == "" || after[0] == '/') {
			object, id = kind, after
		}
	}
	one := id != ""
	if one {
		if id, err = url.PathUnescape(id[1:]); err != nil || !isID(object, id) || r.URL.EscapedPath() != paths[object]+"/"+url.PathEscape(id) {
			return false
		}
	}
	if object == "" {
		return false
	}
	switch {
	case r.Method == http.MethodPut && one && len(q) != 0:
		to := slices.Concat(q["before"], q["after"])
		return object == change.RuleObject && len(q) == 2 && len(q["action"]) == 1 && q["action"][0] == "move" && len(to) == 1 && isNumber(to[0]) && to[0] != id && len(body) == 0
	case r.Method == http.MethodGet && !one && object != change.RuleObject && len(q) == 1 && slices.Equal(q[withCount], []string{"1"}):
		return len(body) == 0
	case len(q) != 0:
		return false
	case r.Method == http.MethodGet, r.Method == http.MethodDelete && one:
		return len(body) == 0
	case r.Method == http.MethodPut && one:
		return changed(r.Context(), object, body)
	case r.Method == http.MethodPost && !one:
		return isNew(r.Context(), object, body)
	}
	return false
}

// List reads the objects of one kind, the rules in their order.
func (c *Client) List(ctx context.Context, object string) ([]change.Thing, error) {
	if change.IsSetting(object) {
		return c.entries(ctx, object)
	}
	if _, ok := table[object]; !ok {
		return nil, errOther
	}
	are, _, err := c.objects(ctx, object, "")
	if err != nil {
		return nil, err
	}
	all := make([]change.Thing, len(are))
	for i, o := range are {
		if all[i], err = c.thing(object, o); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// RuleNames are the names of all rules. The relay can change each of them.
func (c *Client) RuleNames(ctx context.Context) ([]change.RuleName, error) {
	rules, err := c.List(ctx, change.RuleObject)
	all := make([]change.RuleName, len(rules))
	for i, r := range rules {
		all[i] = change.RuleName{ID: r.ID, Name: r.Name}
	}
	return all, err
}

// Do sends one step.
func (c *Client) Do(ctx context.Context, s change.Step) (string, []change.Exchange, error) {
	refuse := func(err error) (string, []change.Exchange, error) {
		return "", nil, fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	if change.IsSetting(s.Object) {
		return c.sendSetting(ctx, s)
	}
	if _, ok := table[s.Object]; !ok || s.Action != change.Add && !isID(s.Object, s.ID) {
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
		b, refused, err := c.ask(ctx, method, s.Object, id, more, body, &e)
		e.Sent = change.NotKept(e.Sent, objectFields[s.Object].Strange(slices.Collect(maps.Keys(s.All))))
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
	if s.All != nil {
		ctx = context.WithValue(ctx, wholeKey{}, s.All)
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
	if err := d.Decode(&answer); err != nil || !isID(s.Object, fmt.Sprint(answer.Key)) {
		return "", went, fmt.Errorf("FortiGate %s: it did not say the number or name of the new %s", c.name, s.Object)
	}
	id := fmt.Sprint(answer.Key)
	if s.Next == "" || s.Object != change.RuleObject {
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
var standard = map[string][]string{"interface": {"any"}, "address": {"all", "none"}, "service": {"ALL"}, "schedule": {"always"}, address6: {"all", "none"}}

// fits refuses a step that FortiOS would take in another way than the person reads it, or a name that isn't there.
func (c *Client) fits(ctx context.Context, s change.Step, now lists) error {
	if s.Object != change.RuleObject {
		return c.fitsObject(ctx, s, now)
	}
	rule, rules := now.one(s.Object, s.ID), now[change.RuleObject]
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
	if err := fitsProfiles(s, rule); err != nil {
		return err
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
		if len(f.Of) != 1 || s.Back && builtIn[f.Of[0]] != nil { // the rule had this profile, and maybe no other has it
			continue
		}
		there, err := c.names(ctx, f.Of[0], now)
		if err != nil {
			return err
		}
		for _, one := range v.After {
			if !slices.Contains(there, one) && builtIn[f.Of[0]] != nil {
				return fmt.Errorf("no rule on this device has the %s in the field %s, and FortiOS doesn't bring it along. Take one that a rule has already, or choose it on the device", f.Of[0], v.Field)
			}
			if !slices.Contains(there, one) {
				return fmt.Errorf("the relay found no %s with the name in the field %s on this device", f.Of[0], v.Field)
			}
		}
	}
	return nil
}

// names are those that a rule can use here.
func (c *Client) names(ctx context.Context, kind string, now lists) ([]string, error) {
	all := slices.Concat(standard[kind], builtIn[kind])
	for _, r := range now[change.RuleObject] {
		for word, f := range table[change.RuleObject].Fields {
			if len(f.Of) != 1 || f.Of[0] != kind {
				continue
			}
			if v, ok := ours(word, r[f.Name]); ok {
				all = append(all, v...)
			}
		}
	}
	for object, of := range now {
		for _, o := range of {
			if object != change.RuleObject && family(object) == kind {
				all = append(all, idOf(object, o))
			}
		}
	}
	if c.known != nil && builtIn[kind] == nil {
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
