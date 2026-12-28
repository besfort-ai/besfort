// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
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
	return st.Version, nil
}

// Ports are the ranges that the port of a rule stands for, also as an alias. An error means that nobody can say it for sure.
func (c *Connector) Ports(ctx context.Context, device, port string) ([][2]int, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	aliases, err := cl.aliases(ctx)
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
