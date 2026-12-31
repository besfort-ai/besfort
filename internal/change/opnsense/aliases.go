// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
)

// aliasObject is a list of addresses, ports or other aliases that rules use by its name.
const aliasObject = "alias"

// The kinds of aliases that the relay makes. For those in fetched.go, it only changes where the list comes from.
const (
	hosts    = "host"
	networks = "network"
	ports    = "port"
	group    = "networkgroup"
)

var kinds = []string{hosts, networks, ports, group}

var aliasTable = change.Object{
	Actions: []string{change.Add, change.Edit, change.Delete}, Right: "Firewall: Alias: Edit",
	Given: []string{"uuid"},
	Blind: []string{change.Add, change.Delete}, // OPNsense shows how many entries it has loaded, not which ones
	Effects: map[string]string{
		change.Add:    "No traffic changes until a rule uses it",
		change.Delete: "No rule, no other alias and no Source NAT rule uses it, so no traffic changes. When other address translation uses it, OPNsense refuses to delete it",
		change.Return: "It comes back as it was. No traffic changes until a rule uses it",
	},
	Fields: map[string]change.Field{
		"type": {Name: "type", Is: change.Choice, Of: kinds, Also: []string{"%type"}, Needed: true, New: true},
		"content": {Name: "content", Is: change.Names, Of: []string{"address", "network", "port", aliasObject}, Needed: true, Note: fetchedNote, Effect: func(_, _ []string) string {
			return "THIS CHANGES TRAFFIC of every rule that uses it, also through another alias and in address translation. Without such a rule, no traffic changes"
		}},
		change.Comment: {Name: "description", Is: change.Words, Effect: func(_, _ []string) string { return "no traffic changes" }},
	},
}

const (
	setAlias   = "/api/firewall/alias/set_item/"
	delAlias   = "/api/firewall/alias/del_item/"
	loadsAlias = "/api/firewall/alias/reconfigure"
)

// aliasTexts are the fields of an alias in OPNsense 26.7.11, and aliasNow are what it counts. Those come only with an alias in use.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Alias.xml
const (
	aliasTexts = `uuid enabled name type path_expression proto interface counters updatefreq content password username authtype expire categories description categories_uuid`
	// aliasYounger come with a newer OPNsense and are never sent. The first one is the same as updatefreq in another unit, the other one
	// has the colors of the categories for the page.
	aliasYounger = `cachelifetime category_colors`
	aliasNow     = `current_items last_updated eval_nomatch eval_match in_block_p in_block_b in_pass_p in_pass_b out_block_p out_block_b out_pass_p out_pass_b`
)

var aliasKnown = change.NewFields(map[string]string{change.Text: aliasTexts}, func(name string) string {
	field, shown := strings.CutPrefix(name, "%")
	if slices.Contains(strings.Fields(aliasNow+" "+aliasYounger), name) || shown && slices.Contains(strings.Fields(aliasTexts+" "+aliasYounger), field) {
		return change.Known
	}
	return ""
}).Needs(`uuid enabled name type path_expression interface content username password authtype description categories_uuid`)

// aliasSent are the fields that the relay writes. For an alias that is there it only sends the ones that change, and OPNsense
// keeps the others.
var aliasSent = []string{"enabled", "name", "type", "proto", "counters", "updatefreq", "content", "expire", "categories", "description"}

// holdsUnknown is a mark of the relay, like signs_in: something was in a field that the relay doesn't know.
const holdsUnknown = "holds_unknown"

// aliasList reads the aliases. What a kind has that the relay doesn't write stays out: it can be the sign-in of a web page.
func (c *Client) aliasList(ctx context.Context) ([]row, error) {
	all, err := c.list(ctx, aliasesPath, "")
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if _, ok := r["name"].(string); !ok {
			return nil, fmt.Errorf("OPNsense %s: an alias came without its name", c.name)
		}
		if in, ok := r["categories_uuid"].([]any); ok {
			names := make([]string, len(in))
			for i, one := range in {
				names[i] = fmt.Sprint(one)
			}
			r["categories_uuid"] = strings.Join(names, ",")
		}
		if keepsAddress(r) {
			r[fetchedFrom], r["signs_in"] = r["content"], false
			delete(r, "content") // so that nobody takes it for what is in the alias
			continue
		}
		r["signs_in"] = slices.ContainsFunc([]string{"username", "password", "authtype", "path_expression", "interface"}, func(name string) bool { return r[name] != nil && r[name] != "" })
		for _, name := range []string{"username", "password", "authtype", "path_expression"} {
			if _, ok := r[name]; ok {
				r[name] = ""
			}
		}
		if !slices.Contains(kinds, fmt.Sprint(r["type"])) || r["signs_in"] == true {
			delete(r, "content")
			more := holdsMore(withoutMark(r), aliasKnown)
			// Nobody knows what is in a field that the relay doesn't know, and this alias never changes here.
			maps.DeleteFunc(r, func(name string, _ any) bool { return name != "signs_in" && !aliasKnown.Knows(name) })
			if more { // see unclear
				r[holdsUnknown] = true
			}
		}
	}
	return all, nil
}

func aliasThing(r row) change.Thing {
	r = withoutMark(r)
	for _, name := range append(strings.Fields(aliasNow), "signs_in", holdsUnknown) {
		delete(r, name)
		delete(r, "%"+name)
	}
	name := fmt.Sprint(r["name"])
	t := change.Thing{ID: name, Name: name, Values: map[string][]string{}, Fields: r, Blind: []string{"content", change.Comment}}
	if v, ok := r["type"].(string); ok {
		t.Values["type"] = []string{v}
	}
	if v, ok := r["description"].(string); ok {
		t.Values[change.Comment] = []string{v}
	}
	if _, ok := r["content"].(string); ok {
		t.Values["content"] = entriesOf(r)
	}
	return t
}

// entriesOf are the lines of an alias, with ports as the relay writes them.
func entriesOf(r row) (all []string) {
	text, _ := r["content"].(string)
	for one := range strings.SplitSeq(strings.ReplaceAll(text, "\r", ""), "\n") {
		if is(r, "type", ports) {
			if as := strings.Replace(one, ":", "-", 1); change.IsPorts(as) {
				one = as
			}
		}
		if one != "" {
			all = append(all, one)
		}
	}
	return all
}

func aliasAt(all []row, name string) int {
	return slices.IndexFunc(all, func(r row) bool { return is(r, "name", name) })
}

// aliasRow is the alias after this step, whole, and what has to be sent for it. now is nil for a new one.
func aliasRow(s change.Step, now row) (whole, sent row, err error) {
	sent = row{}
	if s.All != nil {
		for _, name := range aliasSent {
			from := name
			if name == "categories" {
				from = "categories_uuid"
			}
			v, ok := s.All[from].(string)
			if ok {
				sent[name] = v
			} else if aliasKnown.Needed(from) {
				return nil, nil, fmt.Errorf("the relay doesn't know the whole alias: %s is missing", name)
			}
		}
		for name := range s.All {
			if v, ok := s.All[name].(string); ok && aliasGoes(name) && !aliasKnown.Knows(name) {
				sent[name] = v
			}
		}
		return maps.Clone(s.All), sent, nil
	}
	whole = maps.Clone(now)
	if now == nil {
		whole = row{}
		for _, name := range strings.Fields(aliasTexts) {
			whole[name] = ""
		}
		sent["name"], sent["enabled"] = s.Name, "1"
	}
	for _, v := range s.Values {
		f, ok := aliasTable.Fields[v.Field]
		if !ok || slices.ContainsFunc(v.After, func(one string) bool { return strings.ContainsAny(one, "\r\n") }) {
			return nil, nil, errOther
		}
		if sent[f.Name] = strings.Join(v.After, "\n"); v.Field == "type" {
			whole["type"] = sent["type"]
		}
	}
	if text, ok := sent["content"].(string); ok && is(whole, "type", ports) {
		sent["content"] = strings.ReplaceAll(text, "-", ":")
	}
	maps.Copy(whole, sent)
	if from, ok := whole["content"]; ok && fetches(whole) {
		whole[fetchedFrom] = from
		delete(whole, "content")
	}
	return whole, sent, nil
}

var (
	aliasName = regexp.MustCompile(`^([a-zA-Z]|([_a-zA-Z][a-zA-Z0-9]|[a-zA-Z][_a-zA-Z0-9])[_a-zA-Z0-9]{0,29})$`)
	// hostName has a point, so that a mistyped alias isn't taken for a computer.
	hostName = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]*[a-zA-Z0-9]$`)
)

// span is what an entry of an alias stands for: the addresses from one to another.
func span(one string) (from, to netip.Addr, ok bool) {
	one = strings.TrimPrefix(one, "!")
	if a, err := netip.ParseAddr(one); err == nil && a.Zone() == "" {
		return a, a, true
	}
	if p, err := netip.ParsePrefix(one); err == nil {
		b := p.Masked().Addr().AsSlice()
		for i := range b {
			switch left := p.Bits() - 8*i; {
			case left <= 0:
				b[i] = 0xff
			case left < 8:
				b[i] |= 0xff >> left
			}
		}
		last, _ := netip.AddrFromSlice(b)
		return p.Masked().Addr(), last, true
	}
	first, second, _ := strings.Cut(one, "-")
	a, err := netip.ParseAddr(first)
	b, err2 := netip.ParseAddr(second)
	return a, b, err == nil && err2 == nil && a.Zone() == "" && b.Zone() == "" && a.Is4() == b.Is4() && a.Compare(b) <= 0
}

// aliasGoes says whether a field of a deleted alias is sent when the alias comes back.
func aliasGoes(name string) bool {
	return !strings.HasPrefix(name, "%") && name != "signs_in" && (!aliasKnown.Knows(name) || slices.Contains(aliasSent, name))
}

// ofAliases refuses when an alias comes without a field that the relay needs. Another alias can hold the one that changes.
func ofAliases(ctx context.Context, all []row, r release) error {
	for _, one := range all {
		if r.made() || !slices.Contains(kinds, fmt.Sprint(one["type"])) || one["signs_in"] == true {
			continue
		}
		if _, err := aliasKnown.Check(ctx, withoutMark(one), false); err != nil {
			return fmt.Errorf("an alias: %w", err)
		}
	}
	return nil
}

// withoutMark is an alias without what the relay itself wrote into it.
func withoutMark(r row) row {
	r = maps.Clone(r)
	delete(r, "signs_in")
	delete(r, holdsUnknown)
	if from, ok := r[fetchedFrom]; ok {
		r["content"] = from
		delete(r, fetchedFrom)
	}
	return r
}

// unknownInAlias names for one step what the relay doesn't know of the alias.
func (n lists) unknownInAlias(ctx context.Context, s change.Step, r release) ([]string, error) {
	var there []row
	for _, one := range n.aliases {
		if slices.Contains(kinds, fmt.Sprint(one["type"])) && one["signs_in"] != true {
			there = append(there, withoutMark(one))
		}
	}
	if s.Action != change.Add {
		one := withoutMark(n.aliases[aliasAt(n.aliases, s.ID)])
		unknown, err := aliasKnown.Check(ctx, one, r.made())
		if err != nil {
			return nil, err
		}
		then := stays
		if s.Action == change.Delete {
			then, err = comesAlong, comesBack(one, unknown)
		}
		return change.UnknownNote(unknown, "this alias", then), err
	}
	if s.All != nil {
		return came(ctx, aliasKnown, s.All, there, aliasGoes, "this alias")
	}
	var names []string
	for _, one := range there {
		names = append(names, slices.Collect(maps.Keys(one))...)
	}
	unknown, err := aliasKnown.Unknown(ctx, names)
	return change.UnknownNote(unknown, "an alias", setByIt), err
}

// fitsAlias refuses what OPNsense would refuse, or take in another way than a person reads it. now is before this step.
func (n lists) fitsAlias(ctx context.Context, s change.Step, has release) error {
	i := aliasAt(n.aliases, s.ID)
	if s.Action == change.Add {
		if s.All == nil && !aliasName.MatchString(s.Name) {
			return errors.New("the name of a new alias begins with a letter and has at most 31 letters, digits and _")
		}
		if slices.ContainsFunc(n.aliases, func(r row) bool { return strings.EqualFold(fmt.Sprint(r["name"]), s.Name) }) {
			return errors.New("this name is taken already")
		}
	} else {
		if i < 0 {
			return errors.New("there is no alias with this name")
		}
		r := n.aliases[i]
		if changes := s.Action == change.Edit && fetches(r); !changes && (r["signs_in"] == true || !slices.Contains(kinds, fmt.Sprint(r["type"]))) || !isRule.MatchString(fmt.Sprint(r["uuid"])) {
			return errors.New("the relay only changes aliases for hosts, networks, ports and groups of networks, and where one gets its list from when nothing there can be a password or a key. It deletes none that fetches its list. Change this one on the device")
		}
		if _, err := aliasKnown.Check(ctx, withoutMark(r), has.made()); err != nil {
			return err
		}
	}
	if s.Action == change.Delete {
		if by := n.usedBy(s.ID); len(by) != 0 {
			return &change.InUseError{Object: aliasObject, ID: s.ID, By: by}
		}
		return nil
	}
	if s.All != nil {
		return nil // it was like this before
	}
	var before row
	if i >= 0 {
		before = n.aliases[i]
	}
	r, _, err := aliasRow(s, before)
	if err != nil {
		return err
	}
	if fetches(r) {
		return fitsFetched(withoutMark(r))
	}
	return n.fitsContent(r, entriesOf(before))
}

// fitsContent looks at the entries that were not there before.
func (n lists) fitsContent(r row, had []string) error {
	kind := fmt.Sprint(r["type"])
	for _, one := range entriesOf(r) {
		if slices.Contains(had, one) {
			continue
		}
		if i := aliasAt(n.aliases, one); i >= 0 {
			switch other := fmt.Sprint(n.aliases[i]["type"]); {
			case one == fmt.Sprint(r["name"]) || slices.Contains(n.inside(one), fmt.Sprint(r["name"])):
				return errors.New("an alias can't be a part of itself")
			case (kind == ports) != (other == ports):
				return errors.New("an alias for ports only takes others for ports, and one for addresses only others for addresses")
			}
			continue
		}
		a, b, ok := span(one)
		_, network := netip.ParsePrefix(one)
		p, _ := netip.ParsePrefix(one)
		switch {
		case kind == ports && change.IsPorts(one):
		case kind == hosts && ok && network != nil && !strings.HasPrefix(one, "!"), kind == hosts && hostName.MatchString(one):
		case kind == networks && ok && network == nil && p == p.Masked(), kind == networks && ok && a == b && !strings.HasPrefix(one, "!"):
		default:
			return fmt.Errorf("the relay doesn't write one of the new entries into an alias of the type %s. It takes %s", kind, map[string]string{
				hosts: "addresses, ranges such as 192.0.2.7-192.0.2.9, names with a point, and other aliases", networks: "networks such as 192.0.2.0/24, addresses, and other aliases",
				ports: "ports, ranges such as 8000-8100, and other aliases for ports", group: "other aliases",
			}[kind])
		}
	}
	return nil
}

// inside are the names of all aliases in this one, also through others.
func (n lists) inside(name string) []string {
	names := []string{name}
	for i := 0; i < len(names); i++ {
		if at := aliasAt(n.aliases, names[i]); at >= 0 {
			for _, one := range entriesOf(n.aliases[at]) {
				if aliasAt(n.aliases, one) >= 0 && !slices.Contains(names, one) {
					names = append(names, one)
				}
			}
		}
	}
	return names[1:]
}

// aliasIn are the fields of a rule that can name an alias.
var aliasIn = []string{"source_net", "source_port", "destination_net", "destination_port"}

func names(r row, alias string) bool {
	return slices.ContainsFunc(aliasIn, func(field string) bool {
		return slices.Contains(strings.Split(fmt.Sprint(r[field]), ","), alias)
	})
}

// overloads says whether a rule puts the addresses with too many connections into this alias. OPNsense has the ID of the alias there,
// and its name only for the page. It doesn't look at this field itself before it deletes an alias.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Filter.xml
func (n lists) overloads(r row, alias string) bool {
	into := []string{text(r, "overload"), text(r, "%overload")}
	i := aliasAt(n.aliases, alias)
	return slices.Contains(into, alias) || i >= 0 && text(n.aliases[i], "uuid") != "" && slices.Contains(into, text(n.aliases[i], "uuid"))
}

// usedBy names the rules and aliases that use an alias, one step up. For address translation, see notTranslated.
func (n lists) usedBy(alias string) (all []string) {
	for _, r := range n.rules {
		if names(r, alias) || n.overloads(r, alias) {
			all = append(all, "rule "+fmt.Sprint(r["uuid"]))
		}
	}
	if slices.ContainsFunc(n.aliases, func(r row) bool { return slices.Contains(entriesOf(r), alias) }) {
		all = append(all, "another alias")
	}
	return all
}

// up are an alias and all aliases that it is in, also through others.
func (n lists) up(alias string) []string {
	up := []string{alias}
	for i := 0; i < len(up); i++ {
		for _, r := range n.aliases {
			if name := fmt.Sprint(r["name"]); slices.Contains(entriesOf(r), up[i]) && !slices.Contains(up, name) {
				up = append(up, name)
			}
		}
	}
	return up
}

// rulesWith are the rules that use an alias, also through others.
func (n lists) rulesWith(alias string) (all []row) {
	up := n.up(alias)
	for _, r := range n.rules {
		if slices.ContainsFunc(up, func(name string) bool { return names(r, name) }) {
			all = append(all, r)
		}
	}
	return all
}

var errAlias = errors.New("this alias could be about the relay's own way to the firewall or to its Besfort server, or the relay can't tell. So it can only be changed on the device")

// tunnels are the ports of wayIn that the other end of a tunnel uses.
var tunnels = []int{500, 1194, 4500, 51820}

// aliasKeepsWay refuses to change an alias when an entry that comes or goes can be an address or a port of the relay. told says
// that the ways are sure before and after the change.
func (c *Client) aliasKeepsWay(ctx context.Context, n lists, before, after row, ways []Way, told bool) error {
	if fetches(before) {
		if before[fetchedFrom] == after[fetchedFrom] {
			return nil
		}
		// Nobody knows what comes or goes. When the ways are sure, they are so whatever is in the list.
		return c.rulesElsewhere(ctx, n, before, ways, told)
	}
	was, will := n.spread(before), n.spread(after)
	var moved []string
	for _, both := range [][2][]string{{was, will}, {will, was}} {
		for _, one := range both[0] {
			if !slices.Contains(both[1], one) {
				moved = append(moved, one)
			}
		}
	}
	if len(moved) == 0 {
		return nil
	}
	if is(before, "type", ports) {
		own := slices.Clone(wayIn)
		if p, err := strconv.Atoi(c.base.Port()); err == nil {
			own = append(own, p)
		}
		for _, w := range ways {
			own = append(own, w.Port)
		}
		for _, one := range moved {
			from, to, more := strings.Cut(one, "-")
			if !more {
				to = from
			}
			a, err := strconv.Atoi(from)
			b, err2 := strconv.Atoi(to)
			if err != nil || err2 != nil || slices.ContainsFunc(own, func(p int) bool { return a <= p && p <= b }) {
				return errAlias
			}
		}
		return nil
	}
	outside := false
	for _, one := range moved {
		from, to, ok := span(one)
		if !ok {
			return errAlias
		}
		for _, w := range ways {
			for _, a := range []netip.Addr{w.From, w.To} {
				if a.Is4() == from.Is4() && from.Compare(a) <= 0 && a.Compare(to) <= 0 {
					return errAlias
				}
			}
		}
		outside = outside || !from.IsPrivate() || !to.IsPrivate()
	}
	if len(ways) != 0 && !outside {
		return nil
	}
	return c.rulesElsewhere(ctx, n, before, ways, len(ways) != 0)
}

// rulesElsewhere refuses when a rule with this alias can be about a port of the relay, or only of a tunnel when its own ways are safe.
func (c *Client) rulesElsewhere(ctx context.Context, n lists, before row, ways []Way, safe bool) error {
	not := append([]int{}, wayIn...)
	if port, err := strconv.Atoi(c.base.Port()); err == nil {
		not = append(not, port)
	}
	for _, w := range ways {
		not = append(not, w.Port)
	}
	if safe {
		not = tunnels // the other end of one has an address that nobody knows here
	}
	for _, r := range n.rulesWith(fmt.Sprint(before["name"])) {
		if is(r, "enabled", "1") && !c.elsewhere(ctx, r, n.aliases, not) {
			return errAlias
		}
	}
	return nil
}

// spread are the entries of an alias, with those of the aliases in it.
func (n lists) spread(r row) (all []string) {
	all = entriesOf(r)
	for _, one := range all {
		for _, name := range append([]string{one}, n.inside(one)...) {
			if i := aliasAt(n.aliases, name); i >= 0 && !is(r, "name", name) {
				if _, ok := n.aliases[i]["content"]; !ok {
					all = append(all, "?") // a list from somewhere else
				}
				all = append(all, entriesOf(n.aliases[i])...)
			}
		}
	}
	return slices.DeleteFunc(all, func(one string) bool { return aliasAt(n.aliases, one) >= 0 })
}

const mostRules = 5 // that a note names

// noteAlias says which rules an edit reaches.
func (n lists) noteAlias(s change.Step) []string {
	if s.Object != aliasObject || s.Action != change.Edit || !slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field != change.Comment }) {
		return nil
	}
	in, about := n.rulesWith(s.ID), []string(nil)
	if i := aliasAt(n.aliases, s.ID); i >= 0 {
		about = noteFetched(n.aliases[i])
	}
	if len(in) == 0 {
		return append(about, "no rule uses this alias now. The relay doesn't see whether address translation does")
	}
	var ids []string
	for _, r := range in[:min(len(in), mostRules)] {
		ids = append(ids, fmt.Sprint(r["uuid"]))
	}
	note := fmt.Sprintf("%d rules use this alias, also through others: %s", len(in), strings.Join(ids, ", "))
	if len(in) == 1 {
		note = "one rule uses this alias: " + ids[0]
	}
	if len(in) > mostRules {
		note += " and more"
	}
	return append(about, note+". The relay doesn't see whether address translation uses it too")
}

// isAlias says whether a body is an alias as the relay sends it: no other field, and nothing that signs in somewhere.
func isAlias(ctx context.Context, body []byte) bool {
	var sent map[string]map[string]*string
	if len(body) > maxRule || json.Unmarshal(body, &sent) != nil || len(sent) != 1 || len(sent["alias"]) == 0 {
		return false
	}
	for name, v := range sent["alias"] {
		if v == nil || !slices.Contains(aliasSent, name) && (!slices.Contains(unlikeIn(ctx).more, name) || aliasKnown.Knows(name)) {
			return false
		}
	}
	// With a name alone, OPNsense would give the alias another one, also in every rule.
	return (sent["alias"]["name"] == nil) == (sent["alias"]["type"] == nil) && (sent["alias"]["type"] == nil || slices.Contains(kinds, *sent["alias"]["type"]))
}

// unused refuses to delete an alias when something uses it, or when nobody can tell. Somebody can have used it since the preview, or
// since the relay made it.
func (c *Client) unused(ctx context.Context, aliases []row, alias string) error {
	rules, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return err
	}
	n := lists{rules: rules, aliases: aliases}
	if by := n.usedBy(alias); len(by) != 0 {
		return &change.InUseError{Object: aliasObject, ID: alias, By: by}
	}
	return c.notTranslated(ctx, n, alias)
}

// doAlias saves one step about an alias. saves sends one request and compares the answer.
func (c *Client) doAlias(ctx context.Context, s change.Step, saves func(ctx context.Context, path, body, field, want string) error) (string, error) {
	all, err := c.aliasList(ctx)
	if err == nil && s.Action == change.Delete {
		err = c.unused(ctx, all, s.ID)
	}
	if err != nil && s.Action == change.Delete {
		return "", &change.KeptError{Err: err}
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	refuse := func(err error) (string, error) { return "", fmt.Errorf("%w: %w", change.ErrRefused, err) }
	name, id, now := s.ID, "", row(nil)
	if s.Action == change.Add {
		if name = s.Name; aliasAt(all, name) >= 0 {
			return refuse(errors.New("this name is taken already"))
		}
		if id = newID(); s.All != nil {
			id = fmt.Sprint(s.All["uuid"]) // it comes back with its old one
		}
	} else {
		i := aliasAt(all, name)
		if i < 0 {
			return refuse(errors.New("there is no alias with this name"))
		}
		now, id = all[i], fmt.Sprint(all[i]["uuid"])
	}
	if !isRule.MatchString(id) {
		return refuse(errOther)
	}
	if s.Action == change.Delete {
		err := saves(ctx, delAlias+id, nothing, "result", "deleted")
		if errors.Is(err, errInUse) {
			err = &change.KeptError{Err: fmt.Errorf("OPNsense refused to delete the alias %s, because %w", name, errInUse)}
		}
		return name, err
	}
	_, sent, err := aliasRow(s, now)
	if err != nil {
		return refuse(err)
	}
	body, err := json.Marshal(map[string]row{"alias": sent})
	if err != nil {
		return refuse(err)
	}
	var more []string // only a deleted alias that comes back has some
	for field := range sent {
		if !aliasKnown.Knows(field) {
			more = append(more, field)
		}
	}
	return name, saves(context.WithValue(ctx, unlikeKey{}, unlike{more: more}), setAlias+id, string(body), "result", "saved")
}

// errInUse is what it means when OPNsense gives a reason why it didn't delete an alias. The reason itself is in the language of the user.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/AliasController.php (delItemAction)
var errInUse = errors.New("something still uses it")

// saysNo says whether OPNsense answered a request about an alias with a reason, and so did not do it: this is how it does that
// for one that is still in use.
func saysNo(e change.Exchange) bool {
	var a struct {
		Message string `json:"errorMessage"`
		Title   string `json:"errorTitle"`
	}
	return e.Status == http.StatusInternalServerError && (strings.HasPrefix(e.Path, setAlias) || strings.HasPrefix(e.Path, delAlias)) &&
		json.Unmarshal([]byte(e.Answer), &a) == nil && a.Message != "" && a.Title != ""
}
