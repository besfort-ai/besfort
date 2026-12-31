// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
)

// words are for each word of the relay what OPNsense writes. Without them, both write the same.
type words map[string]string

var (
	yesNo = words{"yes": "1", "no": "0"}
	onOff = words{"enable": "1", "disable": "0"}
	logs  = words{"all": "1", "disable": "0"}
	ipIs  = words{"IPv4": "inet", "IPv6": "inet6", "both": "inet46"}
)

// said are the words for the fields that have some.
var said = map[string]words{change.Status: onOff, change.Logging: logs, "ip_version": ipIs, "source_inverted": yesNo, "destination_inverted": yesNo, "decides_at_once": yesNo}

// table is what the relay can change on an OPNsense.
var table = change.Table{
	change.RuleObject: {
		Actions: []string{change.Add, change.Edit, change.Delete, change.Move}, Ordered: true, Right: "Firewall: Rules",
		// audit says who saved the rule last.
		Places:  []string{"sequence", "sort_order", "audit"},
		Off:     change.Value{Field: change.Status, After: []string{"disable"}},
		Given:   append([]string{"uuid", "prio_group"}, counters...),
		Private: aliasFields,
		Blind:   []string{change.Delete, change.Move}, // the counters show only which rules are in use, not in which order
		Effects: map[string]string{
			change.Add:    "THIS CHANGES TRAFFIC. The new rule decides from its place on, before the rules below it",
			change.Delete: "THIS CHANGES TRAFFIC. The rule is gone, and the rules below it decide. Taking it back brings the rule back, but not its counters",
			change.Return: "THIS CHANGES TRAFFIC. The rule comes back as it was, also with what isn't named here, and decides again from its place on",
			change.Move:   "THIS CHANGES TRAFFIC. On an OPNsense, the first rule that fits decides, so the place says which one that is",
		},
		Fields: map[string]change.Field{
			"name":                 {Name: "description", Is: change.Words},
			"action":               {Name: "action", Is: change.Choice, Of: []string{"pass", "block", "reject"}, Also: []string{"%action"}, Needed: true, Effect: traffic},
			"interface":            {Name: "interface", Is: change.Names, Of: []string{"interface"}, Also: []string{"%interface"}, Needed: true, New: true, Note: "the id that list_interfaces has, such as lan or opt1"},
			"direction":            {Name: "direction", Is: change.Choice, Of: []string{"in", "out", "any"}, Also: []string{"%direction"}, Effect: traffic},
			"ip_version":           {Name: "ipprotocol", Is: change.Choice, Of: []string{"IPv4", "IPv6", "both"}, Also: []string{"%ipprotocol"}, Effect: traffic},
			"protocol":             {Name: "protocol", Is: change.Choice, Of: []string{"any", "TCP", "UDP", "TCP/UDP", "ICMP"}, Also: []string{"%protocol"}, Needed: true, Effect: traffic},
			"source":               {Name: "source_net", Is: change.Names, Of: []string{"address", "network", "alias"}, Also: []string{"%source_net", "alias_meta_source_net"}, Needed: true, Effect: traffic},
			"source_inverted":      {Name: "source_not", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			"destination":          {Name: "destination_net", Is: change.Names, Of: []string{"address", "network", "alias"}, Also: []string{"%destination_net", "alias_meta_destination_net"}, Needed: true, Effect: traffic},
			"destination_inverted": {Name: "destination_not", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			"port":                 {Name: "destination_port", Is: change.Words, Also: []string{"%destination_port", "alias_meta_destination_port"}, Effect: traffic},
			"decides_at_once":      {Name: "quick", Is: change.Choice, Of: []string{"yes", "no"}, Effect: traffic},
			change.Logging:         {Name: "log", Is: change.Choice, Of: []string{"all", "disable"}, Effect: change.LoggingEffect},
			change.Status:          {Name: "enabled", Is: change.Choice, Of: []string{"enable", "disable"}, Whole: true, Effect: change.StatusEffect},
		},
	},
	aliasObject: aliasTable,
}

func traffic(_, _ []string) string {
	return "THIS CHANGES TRAFFIC. The rule fits other traffic than before, or does something else with it"
}

// several are the fields in which OPNsense writes more than one value, with a comma.
var several = []string{"interface", "source", "destination"}

// Table says what the relay can change here.
func (c *Client) Table() change.Table { return table }

// List reads the rules that a person can change, in their order, or the aliases.
func (c *Client) List(ctx context.Context, object string) ([]change.Thing, error) {
	if _, ok := table[object]; !ok {
		return nil, errOther
	}
	var all []change.Thing
	if object == aliasObject {
		rows, err := c.aliasList(ctx)
		for _, r := range rows {
			all = append(all, aliasThing(r))
		}
		return all, err
	}
	rows, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if !ours(r) {
			continue
		}
		t, err := c.thing(r)
		if err != nil {
			return nil, err
		}
		all = append(all, t)
	}
	return all, nil
}

// RuleNames are the names of all rules, also of those in the old form and of OPNsense's own ones.
func (c *Client) RuleNames(ctx context.Context) ([]change.RuleName, error) {
	rows, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	all := make([]change.RuleName, len(rows))
	for i, r := range rows {
		id, _ := r["uuid"].(string) // ours needs one
		name, ok := r["description"].(string)
		if !ok {
			return nil, fmt.Errorf("OPNsense %s: a rule came without its description", c.name)
		}
		all[i] = change.RuleName{ID: id, Name: name, Fixed: !ours(r)}
	}
	return all, nil
}

// thing has the words of the relay for what OPNsense writes.
func (c *Client) thing(r row) (change.Thing, error) {
	name, ok := r["description"].(string)
	if !ok {
		return change.Thing{}, fmt.Errorf("OPNsense %s: the rule came without its description", c.name)
	}
	waits := is(r, "enabled", "1") != loaded(r) && !is(r, "prio_group", gone)
	r = maps.Clone(r)
	for _, k := range counters {
		delete(r, k)
	}
	t := change.Thing{ID: fmt.Sprint(r["uuid"]), Name: name, Values: map[string][]string{}, Fields: r, Waits: waits}
	for word, f := range table[change.RuleObject].Fields {
		if word != change.Status { // the counters show only that
			t.Blind = append(t.Blind, word)
		}
		v, ok := r[f.Name].(string)
		if !ok {
			continue
		}
		for ours, theirs := range said[word] {
			if v == theirs {
				t.Values[word] = []string{ours}
			}
		}
		switch {
		case said[word] != nil:
		case !slices.Contains(several, word):
			t.Values[word] = []string{v}
		case v == "":
			t.Values[word] = nil
		default:
			t.Values[word] = strings.Split(v, ",")
		}
	}
	// Older relays kept the hash of a rule with these two in words.
	for _, word := range []string{change.Status, change.Logging} {
		if v := t.Values[word]; v != nil {
			r[table[change.RuleObject].Fields[word].Name] = v[0]
		}
	}
	return t, nil
}

// notWritten are the texts of a rule that OPNsense makes itself.
var notWritten = []string{"uuid", "sort_order", "prio_group", "audit"}

const maxRule = 64 << 10

// unlike is how what goes out differs from an object of the versions that the relay is made for: what this device doesn't have, and
// what a deleted object had besides.
type unlike struct{ less, more []string }

type unlikeKey struct{}

func unlikeIn(ctx context.Context) unlike {
	o, _ := ctx.Value(unlikeKey{}).(unlike)
	return o
}

// isWhole says whether this is a whole rule as the relay sends it: only fields of a rule, and all of them that the device has. When
// OPNsense makes a new rule of it, a field that is missing gets the value of a new rule, and that one lets everything through.
func isWhole(ctx context.Context, body []byte) bool {
	var sent map[string]map[string]*string
	if len(body) > maxRule || json.Unmarshal(body, &sent) != nil || len(sent) != 1 {
		return false
	}
	o, all := unlikeIn(ctx), strings.Fields(texts)
	for name, v := range sent["rule"] {
		if v == nil || !goesBack(name) || !slices.Contains(all, name) && !slices.Contains(o.more, name) {
			return false
		}
	}
	for _, name := range all {
		if _, ok := sent["rule"][name]; !ok && goesBack(name) && (!slices.Contains(o.less, name) || slices.Contains(strings.Fields(needed), name)) {
			return false
		}
	}
	return true
}

// differs says how the fields of a rule that goes out differ from all of texts.
func differs(r row) (o unlike) {
	all := strings.Fields(texts)
	for _, name := range all {
		if _, ok := r[name]; !ok {
			o.less = append(o.less, name)
		}
	}
	for name := range r {
		if goesBack(name) && !slices.Contains(all, name) {
			o.more = append(o.more, name)
		}
	}
	return o
}

// fresh is a rule with nothing special in it. Everything that says what it lets through comes from the step.
var fresh = map[string]string{"enabled": "1", "statetype": "keep", "quick": "1", "interfacenot": "0", "received-on-not": "0", "direction": "in", "ipprotocol": "inet",
	"source_not": "0", "destination_not": "0", "disablereplyto": "0", "log": "0", "allowopts": "0", "nosync": "0", "nopfsync": "0", "tcpflags_any": "0"}

// written is the whole rule as this step saves it. now is the rule as it is, and nil for a new one. has are the fields that rules
// have on this device. A field that the relay doesn't know is only in it when a deleted rule comes back: for a rule that is there,
// OPNsense keeps what isn't sent, and a new rule gets what OPNsense sets for one.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Base/FieldTypes/BaseField.php (setNodes)
func written(s change.Step, now row, has []string) (row, error) {
	r := row{}
	from := func(fields map[string]any) error {
		for _, name := range strings.Fields(needed) {
			if _, ok := fields[name].(string); !ok {
				return fmt.Errorf("the relay doesn't know the whole rule: %s is missing", name)
			}
		}
		for name := range fields {
			if v, ok := fields[name].(string); ok && (slices.Contains(strings.Fields(texts), name) || now == nil && goesBack(name)) {
				r[name] = v
			}
		}
		for _, word := range []string{change.Status, change.Logging} { // these two are kept in words
			name := table[change.RuleObject].Fields[word].Name
			if theirs, ok := said[word][fmt.Sprint(r[name])]; ok {
				r[name] = theirs
			}
		}
		return nil
	}
	switch {
	case s.All != nil:
		return r, from(s.All)
	case now != nil:
		if err := from(now); err != nil {
			return nil, err
		}
	default:
		for _, name := range strings.Fields(texts) {
			if len(has) == 0 || slices.Contains(has, name) || slices.Contains(strings.Fields(needed), name) {
				r[name] = fresh[name]
			}
		}
		r["description"] = s.Name
	}
	for _, v := range s.Values {
		f, ok := table[s.Object].Fields[v.Field]
		if !ok || len(v.After) == 0 || slices.ContainsFunc(v.After, func(one string) bool { return len(v.After) > 1 && strings.Contains(one, ",") }) {
			return nil, errOther
		}
		r[f.Name] = strings.Join(v.After, ",")
		if m := said[v.Field]; m != nil {
			if r[f.Name], ok = m[v.After[0]]; !ok {
				return nil, errOther
			}
		}
	}
	return r, nil
}

// known are the names that a rule can use.
type known struct{ interfaces, networks, ports []string }

func namesOf(rules, aliases []row, interfaces []string) (k known) {
	k.interfaces = slices.Clone(interfaces)
	for _, r := range rules {
		if r["legacy"] == true {
			continue // these have the names that people see
		}
		if v, ok := r["interface"].(string); ok && !is(r, "prio_group", gone) {
			k.interfaces = append(k.interfaces, strings.Split(v, ",")...)
		}
		for _, name := range []string{"source_net", "destination_net"} { // also the network of an interface, such as lan
			if v, ok := r[name].(string); ok {
				k.networks = append(k.networks, strings.Split(v, ",")...)
			}
		}
	}
	for _, a := range aliases {
		name, _ := a["name"].(string)
		switch {
		case name == "" || !is(a, "enabled", "1"):
		case strings.HasPrefix(strings.ToLower(fmt.Sprint(a["type"])), "port"):
			k.ports = append(k.ports, name)
		default:
			k.networks = append(k.networks, name)
		}
	}
	return k
}

// check refuses a name that the firewall doesn't have, as far as the lists show it.
func (k known) check(s change.Step, r row) error {
	for _, v := range s.Values {
		if s.All != nil { // it was like this before
			break
		}
		for _, one := range v.After {
			ok := true
			switch v.Field {
			case "interface":
				ok = one != "" && slices.Contains(k.interfaces, one)
			case "source", "destination":
				_, a := netip.ParseAddr(one)
				p, n := netip.ParsePrefix(one)
				ok = one == "any" || a == nil && !strings.Contains(one, "%") || n == nil && p == p.Masked() || slices.Contains(k.networks, one)
			case "port":
				ok = one == "" || change.IsPorts(one) || slices.Contains(k.ports, one)
			}
			if !ok && v.Field == "interface" {
				which := "interface for the new interface"
				if isInterface.MatchString(one) { // others can hold anything
					which = "interface " + one
				}
				return errors.New("the relay found no " + which + " on this device. It takes the id that list_interfaces has, such as lan or opt1, or a name that a rule for a group of interfaces has already")
			}
			if !ok {
				return fmt.Errorf("the relay found no %s for the new %s on this device. It takes a name that a rule or an alias has already, an address or a number", strings.Join(table[s.Object].Fields[v.Field].Of, " or "), v.Field)
			}
		}
	}
	for _, side := range []struct{ word, name, not string }{{"source", "source_net", "source_not"}, {"destination", "destination_net", "destination_not"}} {
		if s.All != nil || !slices.ContainsFunc(s.Values, func(v change.Value) bool { return strings.HasPrefix(v.Field, side.word) || v.Field == "ip_version" }) {
			continue // it was like this before
		}
		all := strings.Split(fmt.Sprint(r[side.name]), ",")
		for _, one := range all {
			a, err := netip.ParseAddr(one)
			if p, err2 := netip.ParsePrefix(one); err2 == nil {
				a, err = p.Addr(), nil
			}
			switch {
			case len(all) > 1 && (err == nil || one == "any"):
				return fmt.Errorf("on an OPNsense, the %s of a rule is one address or network, or one or more aliases", side.word)
			case err == nil && r["ipprotocol"] != map[bool]string{true: "inet", false: "inet6"}[a.Is4()]:
				return fmt.Errorf("the address in the %s needs the ip_version %s", side.word, map[bool]string{true: "IPv4", false: "IPv6"}[a.Is4()])
			}
		}
		if len(all) > 1 && r[side.not] == "1" {
			return fmt.Errorf("an inverted %s has only one entry", side.word)
		}
	}
	about := func(v change.Value) bool { return v.Field == "port" || v.Field == "protocol" }
	if p := fmt.Sprint(r["protocol"]); slices.ContainsFunc(s.Values, about) && r["destination_port"] != "" && p != "TCP" && p != "UDP" && p != "TCP/UDP" {
		return errors.New("a port needs the protocol TCP or UDP")
	}
	return nil
}

// groupOf is the group in which OPNsense puts a rule: first those for no or several interfaces, then those for a group of
// interfaces, then those for one. Inside, the sequence decides.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/FieldTypes/FilterRuleField.php
func groupOf(interfaces string, all []change.Thing) string {
	if interfaces == "" || strings.Contains(interfaces, ",") {
		return "200000"
	}
	for _, t := range all {
		if is(t.Fields, "interface", interfaces) && is(t.Fields, "interfacenot", "0") && (t.Fields["received-on"] == nil || is(t.Fields, "received-on", "")) {
			return fmt.Sprint(t.Fields["prio_group"])
		}
	}
	return "400000" // Do looks whether that is right
}

var errGroup = errors.New("OPNsense sorts its rules in groups: first those for several interfaces, then those for a group of interfaces, then those for one. A rule only moves inside its own group")

// Place puts a rule only where OPNsense can have it. The end is the end of its group.
func (c *Client) Place(s change.Step, all []change.Thing) (string, error) {
	group := ""
	if i := slices.IndexFunc(all, func(t change.Thing) bool { return t.ID == s.ID }); i >= 0 {
		group = fmt.Sprint(all[i].Fields["prio_group"])
	} else if s.All != nil {
		group = fmt.Sprint(s.All["prio_group"])
	} else if i := slices.IndexFunc(s.Values, func(v change.Value) bool { return v.Field == "interface" }); s.Action == change.Add && i >= 0 {
		group = groupOf(strings.Join(s.Values[i].After, ","), all)
	}
	after := "" // the first rule of a later group
	for _, t := range all {
		if fmt.Sprint(t.Fields["prio_group"]) > group {
			after = t.ID
			break
		}
	}
	if s.Next == "" || s.Next == after {
		return after, nil
	}
	i := slices.IndexFunc(all, func(t change.Thing) bool { return t.ID == s.Next })
	if i >= 0 && !is(all[i].Fields, "prio_group", group) {
		return "", errGroup
	}
	return s.Next, nil // the core says when it is not there
}

// refusedFields are the fields that OPNsense names in its answer, as far as the relay knows them.
func refusedFields(validations any) (fields []string) {
	named, _ := validations.(map[string]any)
	for object, as := range map[string]string{change.RuleObject: "rule.", aliasObject: "alias."} {
		for word, f := range table[object].Fields {
			if _, ok := named[as+f.Name]; ok {
				fields = append(fields, word)
			}
		}
	}
	slices.Sort(fields)
	return fields
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // it never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Do saves one step. The rules in use stay as they are until Load.
func (c *Client) Do(ctx context.Context, s change.Step) (string, []change.Exchange, error) {
	refuse := func(err error) (string, []change.Exchange, error) {
		return "", nil, fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	if _, ok := table[s.Object]; !ok {
		return refuse(errOther)
	}
	if s.Object == change.RuleObject && s.Action != change.Add && !isRule.MatchString(s.ID) {
		return refuse(errOther)
	}
	var went []change.Exchange
	// saves sends one request and compares the answer.
	saves := func(ctx context.Context, path, body, field, want string) error {
		e, err := c.send(ctx, http.MethodPost, path, "", body)
		e.Sent = change.NotKept(e.Sent, unlikeIn(ctx).more)
		went = append(went, e)
		if saysNo(e) && strings.HasPrefix(path, delAlias) {
			return errInUse
		}
		if e.Status >= 400 && e.Status < 500 || saysNo(e) { // with 5xx, a script behind the web server can still be saving it
			return fmt.Errorf("%w: %w", change.ErrRefused, err)
		}
		if err != nil {
			return err
		}
		var a map[string]any
		if json.Unmarshal([]byte(e.Answer), &a) != nil || a[field] != want {
			if fields := refusedFields(a["validations"]); len(fields) != 0 {
				return &change.RefusedError{Fields: fields}
			}
			return fmt.Errorf("%w: OPNsense %s did not save it", change.ErrRefused, c.name)
		}
		return nil
	}
	if s.Object == aliasObject {
		id, err := c.doAlias(ctx, s, saves)
		return id, went, err
	}
	set := func(id string, r row) error {
		r = maps.Clone(r)
		for _, name := range notWritten {
			delete(r, name)
		}
		body, err := json.Marshal(map[string]row{"rule": r})
		if err != nil {
			return err
		}
		return saves(context.WithValue(ctx, unlikeKey{}, differs(r)), setPath+id, string(body), "result", "saved")
	}
	switch s.Action {
	case change.Delete:
		err := saves(ctx, delPath+s.ID, nothing, "result", "deleted")
		return s.ID, went, err
	case change.Edit:
		if path, want, ok := toggles(s); ok {
			field := "result"
			if want == "ok" {
				field = "status"
			}
			err := saves(ctx, path, nothing, field, want)
			return s.ID, went, err
		}
		now, _, err := c.find(ctx, s.ID) // for a rule that is gone, OPNsense would make a new one
		if err != nil {
			return refuse(err)
		}
		r, err := written(s, now, nil)
		if err != nil {
			return refuse(err)
		}
		err = set(s.ID, r)
		return s.ID, went, err
	}
	all, err := c.List(ctx, s.Object)
	if err != nil {
		return refuse(err)
	}
	id := s.ID
	if s.Action == change.Add {
		if id = newID(); s.All != nil {
			id = fmt.Sprint(s.All["uuid"]) // it comes back with its old one
		}
		if !isRule.MatchString(id) {
			return refuse(errOther)
		}
		r, err := written(s, nil, fieldsOf(rowsOf(all)))
		if err != nil {
			return refuse(err)
		}
		group := groupOf(fmt.Sprint(r["interface"]), all)
		if s.All != nil {
			group = fmt.Sprint(s.All["prio_group"])
		}
		last := 0
		for _, t := range all {
			if n, err := strconv.Atoi(fmt.Sprint(t.Fields["sequence"])); err == nil && is(t.Fields, "prio_group", group) && t.ID != id {
				last = max(last, n)
			}
		}
		if last >= 999999 {
			return refuse(errors.New("the last rule has the highest number that OPNsense takes"))
		}
		r["sequence"] = strconv.Itoa(last + 1)
		if err := set(id, r); err != nil {
			return id, went, err
		}
		if all, err = c.List(ctx, s.Object); err != nil {
			return id, went, err
		}
		if i := slices.IndexFunc(all, func(t change.Thing) bool { return t.ID == id }); i < 0 || !is(all[i].Fields, "prio_group", group) || !saved(all[i], s) {
			// Nothing is loaded yet, so this rule did nothing.
			if err := saves(ctx, delPath+id, nothing, "result", "deleted"); err != nil && !errors.Is(err, change.ErrRefused) {
				return id, went, err
			}
			why := errGroup
			if i >= 0 && is(all[i].Fields, "prio_group", gone) {
				why = errors.New("the interface of the new rule is not there any more")
			}
			if i >= 0 && is(all[i].Fields, "prio_group", group) {
				why = errors.New("the device did not save the new rule as it was sent")
			}
			return "", went, fmt.Errorf("%w: %w", change.ErrRefused, why)
		}
	}
	i, me := slices.IndexFunc(all, func(t change.Thing) bool { return t.ID == s.Next }), slices.IndexFunc(all, func(t change.Thing) bool { return t.ID == id })
	if me < 0 {
		return id, went, fmt.Errorf("%w: the rule is not there", change.ErrRefused)
	}
	if i >= 0 && is(all[i].Fields, "prio_group", fmt.Sprint(all[me].Fields["prio_group"])) {
		err := saves(ctx, movePath+id+"/"+s.Next, nothing, "status", "ok")
		return id, went, err
	}
	if s.Action == change.Add {
		return id, went, nil // it stands at the end of its group
	}
	// OPNsense only knows "before". So for the end, the rule goes right before the last one, and then the last one right
	// before it.
	last := ""
	for _, t := range all {
		if t.ID != id && is(t.Fields, "prio_group", fmt.Sprint(all[me].Fields["prio_group"])) {
			last = t.ID
		}
	}
	if last == "" {
		return id, went, fmt.Errorf("%w: it is alone in its group", change.ErrRefused)
	}
	if err := saves(ctx, movePath+id+"/"+last, nothing, "status", "ok"); err != nil {
		return id, went, err
	}
	err = saves(ctx, movePath+last+"/"+id, nothing, "status", "ok")
	return id, went, err
}

// saved says whether a new rule has the values of its step.
func saved(t change.Thing, s change.Step) bool {
	return s.All != nil || !slices.ContainsFunc(s.Values, func(v change.Value) bool { return !slices.Equal(t.Values[v.Field], v.After) })
}

func rowsOf(all []change.Thing) (rows []row) {
	for _, t := range all {
		rows = append(rows, t.Fields)
	}
	return rows
}

// toggles says for a step that only switches a rule or its logging which address does that.
func toggles(s change.Step) (path, want string, ok bool) {
	if len(s.Values) != 1 || len(s.Values[0].After) != 1 {
		return "", "", false
	}
	v := s.Values[0]
	to, ok := said[v.Field][v.After[0]]
	switch {
	case ok && v.Field == change.Status:
		return togglePath + s.ID + "/" + to, map[string]string{"0": "Disabled", "1": "Enabled"}[to], true
	case ok && v.Field == change.Logging:
		return logPath + s.ID + "/" + to, "ok", true
	}
	return "", "", false
}
