// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/rules"
)

// Found are the checks that find something in the rule with this ID now. It is only for a relay that can change rules.
func (c *Connector) Found(ctx context.Context, device, id string) ([]string, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	place := func() (int, error) {
		all, err := cl.rules(ctx)
		if err != nil {
			return 0, err
		}
		i := slices.IndexFunc(all, func(r Rule) bool { return r.ID == id })
		if i < 0 {
			return 0, errors.New("OPNsense: there is no rule with this ID")
		}
		return all[i].Place, nil
	}
	before, err := place()
	if err != nil {
		return nil, err
	}
	report, err := cl.review(ctx)
	if err != nil {
		return nil, err
	}
	if after, err := place(); err != nil || after != before { // a finding names the place, and it has to be this rule
		return nil, errors.New("OPNsense: the rules changed while the relay read them")
	}
	if report.aliasesUnread {
		return nil, errors.New("OPNsense: the aliases could not be read, so the review has gaps")
	}
	found := []string{}
	for _, f := range report.Findings {
		if name := fmt.Sprintf("rule %d", before); f.Object == name || strings.HasPrefix(f.Object, name+" ") {
			found = append(found, f.ID)
		}
	}
	return found, nil
}

// Version is the one that this firewall has now, such as 26.7.11p3.
func (c *Connector) Version(ctx context.Context, device string) (string, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return "", err
	}
	st, err := cl.version(ctx)
	if err != nil {
		return "", err
	}
	if st.unread {
		return "", nil
	}
	return st.Version, nil
}

// Interfaces is for each interface a hash of what says where it leads, by its short name such as lan. An address that the
// firewall gets from somewhere isn't in it. Can the relay not read them all, the answer is empty.
func (c *Connector) Interfaces(ctx context.Context, device string) (map[string]string, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	all, err := cl.networks(ctx)
	if errors.Is(err, ErrIncomplete) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	by := map[string]string{}
	for _, n := range all {
		if n.NotAssigned {
			continue
		}
		is := []any{n.ID, n.Name, n.Device, string(n.VLAN), n.Enabled, slices.Sorted(slices.Values(n.members)), n.links[0], n.links[1]}
		if n.links[0] == "static" {
			is = append(is, n.Address)
		}
		if n.links[1] == "static" {
			is = append(is, n.Address6)
		}
		b, err := json.Marshal(is)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		by[n.ID] = hex.EncodeToString(sum[:])
	}
	return by, nil
}

// Ports are the ranges that the port of a rule stands for, also as one of these aliases. They are in the words of OPNsense. An error
// means that nobody can say it for sure.
func (c *Connector) Ports(ctx context.Context, device, port string, list []map[string]any) ([][2]int, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(map[string]any{"total": len(list), "rows": list})
	if err != nil {
		return nil, err
	}
	aliases, err := cl.aliases(context.WithValue(ctx, insteadKey{}, map[string][]byte{aliasesPath: b}))
	if err != nil {
		return nil, err
	}
	s := portSet{exact: true}
	newTranslator(nil, aliases).collectPorts(port, &s, map[string]bool{})
	if !s.exact || len(s.ranges) == 0 {
		return nil, errors.New("OPNsense: the relay can't tell which ports this rule is for")
	}
	return s.ranges, nil
}

// WouldAllow says whether the firewall would let some traffic through if its rules and aliases were these: yes, no, or
// what nobody can tell. They are in its own words, and the rules in their order. A change that could take the relay its own way depends
// on this answer, so where the route back leads is not enough to know the way in.
func (c *Connector) WouldAllow(ctx context.Context, a TrafficArgs, list, aliases []map[string]any) (rules.Answer, error) {
	cl, err := c.client(ctx, a.Device)
	if err != nil {
		return rules.CantTell, err
	}
	instead := map[string][]byte{}
	for path, rows := range map[string][]map[string]any{rulesPath: list, aliasesPath: aliases} {
		if instead[path], err = json.Marshal(map[string]any{"total": len(rows), "rows": rows}); err != nil {
			return rules.CantTell, err
		}
	}
	d, err := cl.Decide(context.WithValue(ctx, insteadKey{}, instead), a)
	switch {
	case err != nil:
		return rules.CantTell, err
	case d.guessed:
		return rules.CantTell, nil
	case d.Result == "pass":
		return rules.Yes, nil
	case d.Result == "block" || d.Result == "reject":
		return rules.No, nil
	}
	return rules.CantTell, nil
}
