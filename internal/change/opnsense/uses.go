// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
)

func hashOf(v any) (string, error) {
	b, err := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), err
}

// loud says whether what a step touches matters for traffic afterwards.
func loud(s change.Step) bool {
	return s.Action == change.Add || s.Action == change.Move || s.Action == change.Edit && slices.ContainsFunc(s.Values, func(v change.Value) bool {
		return v.Field != change.Comment && v.Field != change.Logging
	})
}

// whole are the aliases with all that the firewall says about them, by their names, but without what it counts and without
// what signs in somewhere.
func (c *Client) whole(ctx context.Context) (map[string]row, error) {
	all, err := c.list(ctx, aliasesPath, "")
	if err != nil {
		return nil, err
	}
	by := map[string]row{}
	for _, r := range all {
		is := row{}
		for name, v := range r {
			if !strings.HasPrefix(name, "%") && !slices.Contains(strings.Fields(aliasNow), name) && !slices.Contains([]string{"username", "password", "authtype"}, name) {
				is[name] = v
			}
		}
		by[fmt.Sprint(r["name"])] = is
	}
	return by, nil
}

// inside are an alias and all that are in it, also through others.
func inside(aliases map[string]row, name string) (all []row) {
	within := []string{name}
	for i := 0; i < len(within); i++ {
		r := aliases[within[i]]
		all = append(all, r)
		for _, one := range entriesOf(r) {
			one = strings.TrimPrefix(one, "!")
			if aliases[one] != nil && !slices.Contains(within, one) {
				within = append(within, one)
			}
		}
	}
	return all
}

func text(r row, field string) string {
	s, _ := r[field].(string)
	return s
}

// Uses implements change.Device.
func (c *Client) Uses(ctx context.Context, steps []change.Step) (all []change.Use, err error) {
	if !slices.ContainsFunc(steps, loud) {
		return nil, nil
	}
	list, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	now, err := c.aliasList(ctx)
	if err != nil {
		return nil, err
	}
	aliases, err := c.whole(ctx)
	if err != nil {
		return nil, err
	}
	comes := []string{}
	add := func(kind, name string, v any) error {
		u := change.Use{Kind: kind, Name: name}
		if v != nil {
			if u.Inside, err = hashOf(v); err != nil {
				return err
			}
		}
		if !slices.Contains(all, u) {
			all = append(all, u)
		}
		return nil
	}
	named := func(name string) error {
		switch {
		case slices.Contains(comes, name): // it comes with this change
			return nil
		case aliases[name] != nil:
			return add(aliasObject, name, inside(aliases, name))
		}
		return nil
	}
	networks, ports := map[string]bool{}, map[string]bool{}
	for _, s := range steps {
		if s.Object == aliasObject {
			if s.Action == change.Add {
				comes = append(comes, s.Name)
			}
			if !loud(s) {
				continue
			}
			i := aliasAt(now, s.ID)
			for _, v := range s.Values {
				if v.Field != "content" || i >= 0 && fetches(now[i]) { // a country is not the name of an alias
					continue
				}
				for _, one := range v.After {
					if err := named(strings.TrimPrefix(one, "!")); err != nil {
						return nil, err
					}
				}
			}
			for _, r := range (lists{rules: list, aliases: now}).rulesWith(s.ID) {
				if s.ID == "" {
					break
				}
				is := row{}
				for _, name := range append(strings.Fields(texts+" "+younger), "legacy") {
					is[name] = r[name]
				}
				if err := add(change.RuleObject, fmt.Sprint(r["uuid"]), is); err != nil {
					return nil, err
				}
			}
			continue
		}
		if !loud(s) {
			continue
		}
		r := row{}
		if s.Action != change.Add {
			before, err := c.one(list, s.ID)
			if err != nil {
				return nil, err
			}
			r = maps.Clone(before)
		}
		if s.Action != change.Move {
			var was row
			if s.Action == change.Edit {
				was = r
			}
			fields, err := written(s, was, fieldsOf(list))
			if err != nil {
				return nil, err
			}
			maps.Copy(r, fields)
		}
		for _, field := range []string{"source_net", "destination_net"} {
			for one := range strings.SplitSeq(fmt.Sprint(r[field]), ",") {
				networks[one] = true
			}
		}
		for _, field := range []string{"source_port", "destination_port"} {
			ports[fmt.Sprint(r[field])] = true
		}
		for _, field := range []string{"interface", "received-on"} {
			for one := range strings.SplitSeq(text(r, field), ",") {
				networks[one] = true
			}
		}
		for _, one := range []struct{ field, kind string }{{"gateway", "gateway"}, {"replyto", "gateway"}, {"divert-to", "divert-to"}, {"sched", "schedule"}, {"shaper1", "traffic shaper"}, {"shaper2", "traffic shaper"}} {
			if text(r, one.field) != "" {
				if err := add(one.kind, cmp.Or(text(r, "%"+one.field), text(r, one.field)), nil); err != nil {
					return nil, err
				}
			}
		}
		if name := text(r, "overload"); aliases[name] != nil { // the alias that gets the addresses with too many connections
			err = named(name)
		} else if name != "" {
			err = add(aliasObject, name, nil)
		}
		if err != nil {
			return nil, err
		}
	}
	var into map[string]string
	if c.interfaces != nil {
		if into, err = c.interfaces(ctx, c.name); err != nil {
			return nil, err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(networks)) {
		_, notAddress := netip.ParseAddr(name)
		_, notNetwork := netip.ParsePrefix(name)
		at := name
		if into[at] == "" {
			at = strings.TrimSuffix(name, "ip") // the firewall's own address there
		}
		switch {
		case name == "" || name == "any" || name == "(self)" || notAddress == nil || notNetwork == nil:
		case strings.HasPrefix(name, "__") && strings.HasSuffix(name, "_network"): // an alias of the firewall itself for the network there
			at = strings.TrimSuffix(strings.TrimPrefix(name, "__"), "_network")
			if u := (change.Use{Kind: "interface", Name: at, Inside: into[at]}); !slices.Contains(all, u) {
				all = append(all, u)
			}
		case aliases[name] != nil || slices.Contains(comes, name):
			if err := named(name); err != nil {
				return nil, err
			}
		default:
			u := change.Use{Kind: "interface", Name: at, Inside: into[at]}
			if u.Inside == "" {
				u.Name = name
			}
			if !slices.Contains(all, u) {
				all = append(all, u)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(ports)) {
		if err := named(name); err != nil {
			return nil, err
		}
	}
	return all, nil
}
