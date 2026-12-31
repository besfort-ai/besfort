// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// UsesArgs asks where an object is used. A FortiGate has the same.
type UsesArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Name   string `json:"name" jsonschema:"The whole name of an address object, a service, a virtual IP or a group, as the lists show it."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many rules. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many rules. Default 100, at most 500."`
}

// ObjectUses are the rules, the port forwards and the aliases that use an alias.
type ObjectUses struct {
	*Page[RuleUse]
	Name          string       `json:"name"`
	Type          string       `json:"type,omitempty"` // of the alias. Without it, OPNsense lists none with this name
	Aliases       []AliasUse   `json:"in_aliases"`
	AliasesTotal  int          `json:"in_aliases_total"`
	Forwards      []ForwardUse `json:"in_port_forwards"`
	ForwardsTotal int          `json:"in_port_forwards_total"`
	Note          string       `json:"uses_note"`
}

// RuleUse is a rule that uses the alias.
type RuleUse struct {
	Place       int    `json:"place"`
	ID          string `json:"id,omitempty"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Automatic   bool   `json:"automatic,omitempty"`
	Action      string `json:"action"`
	Uses        []Use  `json:"uses"`
	UsesTotal   int    `json:"uses_total"`
}

// ForwardUse is a port forward that uses the alias.
type ForwardUse struct {
	Place       int    `json:"place"`
	ID          string `json:"id,omitempty"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Uses        []Use  `json:"uses"`
	UsesTotal   int    `json:"uses_total"`
}

// Use says as what an alias is used.
type Use struct {
	As      string   `json:"as"`                          // such as source or destination port
	Through []string `json:"through,omitempty"`           // the aliases on the way, up to the one that stands there
	Skipped int      `json:"through_not_named,omitempty"` // how many aliases are missing before the last one of through
	LeftOut bool     `json:"left_out,omitempty"`          // it is for everything but this

	end step // the alias that stands there
}

// AliasUse is an alias that names the alias in its content.
type AliasUse struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
	LeftOut bool   `json:"left_out,omitempty"` // the alias leaves it out
}

// How many aliases and port forwards one answer names, how many uses in one field of a rule, and how many aliases on one way.
const (
	maxUses  = 100
	maxField = 3
	maxWay   = 10
)

// noNames are the types of aliases in which a word is something else than the name of an alias: a country, a number of a
// provider, a network card, a group of users. All others can hold aliases.
// https://docs.opnsense.org/manual/aliases.html (26 December 2026)
var noNames = []string{"geoip", "asn", "mac", "dynipv6host", "authgroup"}

// step is an alias that a rule can name in place of the one that somebody asks about. There are two ways to it: one that
// means the alias, and one that means everything but the alias.
type step struct {
	name    string
	leftOut bool
}

// way has the names of the aliases between the one that somebody asks about and a step, with that step: the first ones, and
// how many there are.
type way struct {
	first []string
	all   int
}

// above finds the shortest way from an alias to each one that holds it, also through others.
func above(all []Alias, name string) map[step]way {
	in := map[string][]AliasUse{}
	for i := range all {
		if slices.Contains(noNames, all[i].Type) {
			continue
		}
		for _, entry := range all[i].all {
			member, not := strings.CutPrefix(entry, "!")
			in[member] = append(in[member], AliasUse{Name: all[i].Name, LeftOut: not})
		}
	}
	ways := map[step]way{{name: name}: {}}
	for next := []step{{name: name}}; len(next) > 0; next = next[1:] {
		been := ways[next[0]]
		for _, a := range in[next[0].name] {
			to := step{a.Name, next[0].leftOut || a.LeftOut}
			if _, known := ways[to]; known {
				continue
			}
			w := way{been.first, been.all + 1}
			if been.all < maxWay {
				w.first = append(slices.Clip(been.first), to.name)
			}
			ways[to], next = w, append(next, to)
		}
	}
	return ways
}

// place is one field of a rule or a port forward that can name aliases.
type place struct {
	as    string
	names []string
	not   bool
}

// through names the aliases on the way. Of a very long way it names the first ones and the last one.
func (u *Use) through(ways map[step]way) {
	w := ways[u.end]
	if u.Through = w.first; w.all > maxWay {
		u.Through, u.Skipped = append(slices.Clone(w.first[:maxWay-1]), u.end.name), w.all-maxWay
	}
}

// usesIn finds the uses in these fields and counts them. Of each field it names a few, the alias itself before others that hold it.
func usesIn(places []place, ways map[step]way) (uses []Use, total int) {
	for _, p := range places {
		named := 0
		for _, itself := range []bool{true, false} {
			for _, name := range p.names {
				for _, left := range []bool{false, true} {
					end := step{name, left}
					if w, ok := ways[end]; !ok || itself != (w.all == 0) {
						continue
					}
					if total++; named < maxField {
						named++
						uses = append(uses, Use{As: p.as, LeftOut: left || p.not, end: end})
					}
				}
			}
		}
	}
	return uses, total
}

// Uses finds what uses an alias. It says nothing about places that the relay doesn't read.
func (c *Client) Uses(ctx context.Context, a UsesArgs) (*ObjectUses, error) {
	bad := func(text string) (*ObjectUses, error) { return nil, &sdk.ArgError{Err: errors.New(text)} }
	name := strings.TrimSpace(a.Name)
	switch _, hidden := guard.Text(ctx, name); {
	case a.Offset < 0 || a.Limit < 0:
		return nil, errNegative
	case name == "" || len(name) > 500:
		return bad("name is missing or too long: give the whole name of one alias")
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case hidden != "": // a hit would tell what is in it
		return bad("the relay hides texts like this name, so it can't say anything about it")
	}
	st, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	aliases, err := c.aliases(ctx)
	if err != nil {
		return nil, err
	}
	all, err := c.rules(ctx)
	if err != nil {
		return nil, err
	}
	forwards, err := c.forwards(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	missing := []string(nil)
	if err != nil {
		missing = append(missing, "The relay could not read the port forwards, and one of them can use it.")
	}

	out := &ObjectUses{Name: name, Aliases: []AliasUse{}, Forwards: []ForwardUse{}}
	silent := 0
	for i := range aliases {
		al := &aliases[i]
		if al.Name == name {
			out.Type = al.Type
		}
		if al.silent {
			silent++
		}
		if slices.Contains(noNames, al.Type) {
			continue
		}
		for _, not := range []bool{false, true} {
			entry := name
			if not {
				entry = "!" + name
			}
			if slices.Contains(al.all, entry) {
				if out.AliasesTotal++; len(out.Aliases) < maxUses {
					out.Aliases = append(out.Aliases, AliasUse{al.Name, al.Type, al.Enabled, not})
				}
			}
		}
	}
	if silent > 0 {
		missing = append(missing, fmt.Sprintf("OPNsense did not say what is in %d aliases, and one of them can hold it.", silent))
	}

	ways := above(aliases, name)
	found := []RuleUse{}
	for i := range all {
		r := &all[i]
		if uses, n := usesIn([]place{
			{"source", r.Sources, r.NotSources}, {"source port", ports(r.SourcePort), false},
			{"destination", r.Destinations, r.NotDestinations}, {"destination port", ports(r.DestinationPort), false},
		}, ways); n > 0 {
			found = append(found, RuleUse{r.Place, r.ID, r.Description, r.Enabled, r.Automatic, r.Action, uses, n})
		}
	}
	for i := range forwards {
		f := &forwards[i]
		if uses, n := usesIn([]place{
			{"source", f.Sources, f.NotSources}, {"source port", ports(f.SourcePort), false},
			{"outside", f.Outside, f.NotOutside}, {"outside port", ports(f.OutsidePorts), false},
			{"inside", []string{f.Inside}, false}, {"inside port", ports(f.InsidePorts), false},
		}, ways); n > 0 {
			if out.ForwardsTotal++; len(out.Forwards) < maxUses {
				for i := range uses {
					uses[i].through(ways)
				}
				out.Forwards = append(out.Forwards, ForwardUse{f.Place, f.ID, f.Description, f.Enabled, uses, n})
			}
		}
	}
	if out.Type == "" && len(found)+out.AliasesTotal+out.ForwardsTotal == 0 {
		return bad(strings.Join(append([]string{c.name + " has no alias with this name, and no rule, port forward or alias names it. Names must be whole, with the same upper and lower case: list_address_objects shows them. This tool doesn't know interfaces, gateways and schedules."}, missing...), " "))
	}

	if out.Type == "" {
		missing = append(missing, "OPNsense lists no alias with this name. It can be a network that OPNsense names itself, such as lan, or an alias that is gone.")
	}
	from, to := part(a.Offset, a.Limit, 500, len(found))
	out.Page = &Page[RuleUse]{Device: c.name, Total: len(found), Offset: a.Offset, Items: found[from:to], More: to < len(found), VersionNote: st.VersionNote}
	for _, r := range out.Items {
		for i := range r.Uses {
			r.Uses[i].through(ways)
		}
	}
	first := "items has the rules that use it."
	switch {
	case len(found)+out.AliasesTotal+out.ForwardsTotal == 0:
		first = "The relay found no rule, port forward or alias that uses it. That does not mean that it is unused."
	case len(found) == 0:
		first = "No rule that the relay sees uses it."
	}
	out.Note = strings.Join(slices.Concat([]string{first}, missing, []string{
		"The relay does not look everywhere: one-to-one NAT, the translation of traffic that goes out, and other parts of OPNsense can use an alias too.",
		OldRules, "Rules that are switched off count here as well, and so do ways through an alias that is switched off. This tool only reads: it changes and deletes nothing.",
	}), " ")
	return out, nil
}

// ports are the names and numbers in a list of ports.
func ports(list string) []string { return entries(text(list), ",") }
