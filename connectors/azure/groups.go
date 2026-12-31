// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	mostGroups = 10_000 // of one kind in one subscription. Microsoft's limit is 5,000 in a region
	longestID  = 1000
	mostShown  = 200 // entries of one list in a rule
	mostPlaces = 50  // subnets, or network cards, of one group in an answer
)

// RuleArgs say which part of the rules is in the answer.
type RuleArgs struct {
	DeviceArg
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many rules. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many rules. Default 100, at most 500."`
}

// RulePage is a part of all rules, with the groups that they are in.
type RulePage struct {
	Device        string       `json:"device"`
	Subscriptions []RuleSource `json:"subscriptions"`
	Groups        []Group      `json:"groups"`
	Total         int          `json:"total"`
	Offset        int          `json:"offset"`
	More          bool         `json:"more"`
	Items         []Rule       `json:"items"`
	Notes         []string     `json:"notes"`
}

// RuleSource is a subscription, and whether its rules are in the list.
type RuleSource struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Read   bool   `json:"rules_read"`
	Reason string `json:"reason,omitempty"` // why they are not
	Groups int    `json:"groups"`
	Note   string `json:"note,omitempty"`
}

// GroupName says which network security group it is. Only the three together are unique.
type GroupName struct {
	Subscription  string `json:"subscription"`
	ResourceGroup string `json:"resource_group"`
	Group         string `json:"group"`
}

// Group is where a network security group hangs.
type Group struct {
	GroupName
	Subnets []string `json:"subnets"`
	Cards   []string `json:"network_cards"`
	Notes   []string `json:"notes,omitempty"`
}

// Rule is one rule of a network security group.
type Rule struct {
	GroupName
	Name             string   `json:"name,omitempty"`
	Default          bool     `json:"default_rule,omitempty"`
	Direction        string   `json:"direction"`
	Priority         int      `json:"priority"`
	Access           string   `json:"access"`
	Protocol         string   `json:"protocol"`
	Sources          []string `json:"sources"`
	SourcePorts      []string `json:"source_ports"`
	Destinations     []string `json:"destinations"`
	DestinationPorts []string `json:"destination_ports"`
	Notes            []string `json:"notes,omitempty"`
}

// What Microsoft sends.
type (
	resource struct {
		ID string `json:"id"`
	}
	appGroup      struct{ resource }
	securityGroup struct {
		resource
		Properties struct {
			State   string          `json:"provisioningState"`
			GUID    string          `json:"resourceGuid"`
			Own     *[]securityRule `json:"securityRules"`
			Default []securityRule  `json:"defaultSecurityRules"`
			Subnets []resource      `json:"subnets"`
			Cards   []resource      `json:"networkInterfaces"`
		} `json:"properties"`
	}
	securityRule struct {
		Name       string `json:"name"`
		Properties struct {
			State     string     `json:"provisioningState"`
			Direction string     `json:"direction"`
			Priority  *int       `json:"priority"`
			Access    string     `json:"access"`
			Protocol  string     `json:"protocol"`
			From      string     `json:"sourceAddressPrefix"`
			Froms     []string   `json:"sourceAddressPrefixes"`
			FromApps  []resource `json:"sourceApplicationSecurityGroups"`
			FromPort  string     `json:"sourcePortRange"`
			FromPorts []string   `json:"sourcePortRanges"`
			To        string     `json:"destinationAddressPrefix"`
			Tos       []string   `json:"destinationAddressPrefixes"`
			ToApps    []resource `json:"destinationApplicationSecurityGroups"`
			ToPort    string     `json:"destinationPortRange"`
			ToPorts   []string   `json:"destinationPortRanges"`
		} `json:"properties"`
	}
)

var groupRE = regexp.MustCompile(`(?i)^/subscriptions/(` + guid + `)/resourceGroups/([^/]+)/providers/Microsoft\.Network/(networkSecurityGroups|applicationSecurityGroups|publicIPAddresses|networkInterfaces|virtualNetworks|routeTables)/([^/]+)$`)

// parts returns the subscription, the resource group and the name of something of this kind.
func (r resource) parts(kind string) (n GroupName, ok bool) {
	p := groupRE.FindStringSubmatch(r.ID)
	if p == nil || !strings.EqualFold(p[3], kind) || len(r.ID) > longestID {
		return n, false
	}
	return GroupName{strings.ToLower(p[1]), p[2], p[4]}, true
}

func (r resource) known(kind string) string {
	if _, ok := r.parts(kind); ok {
		return r.ID
	}
	return ""
}

func (g securityGroup) id() string { return g.known(securityGroups) }
func (g appGroup) id() string      { return g.known(appGroups) }

// group is a network security group with its rules in the order in which Azure looks at them.
type group struct {
	Group
	rules  []*rule
	idle   bool   // it hangs nowhere, so its rules have no effect
	unsure bool   // Azure doesn't say that its last change has succeeded
	id     string // Azure's own, or empty
	hangs  string // a hash of all the places, or empty when one has no ID
}

// Rules lists the rules of all network security groups in the subscriptions that the relay may use.
func (c *Connector) Rules(ctx context.Context, a RuleArgs) (*RulePage, error) {
	cl, err := c.client(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	if a.Offset < 0 || a.Limit < 0 {
		return nil, &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	}
	q := &question{c: cl}
	subscriptions, token, err := q.subscriptions(ctx)
	if err != nil {
		return nil, err
	}
	out := &RulePage{Device: cl.name, Subscriptions: []RuleSource{}, Groups: []Group{}, Offset: a.Offset, Items: []Rule{}}
	if len(subscriptions) == 0 {
		out.Notes = append(out.Notes, noSubscription)
	}
	out.Notes = append(out.Notes, onlyWithRole)
	end := min(a.Offset, math.MaxInt32) + min(cmp.Or(a.Limit, 100), 500)
	for _, s := range subscriptions {
		from := RuleSource{ID: s.ID, Name: s.Name, Reason: s.Reason, Note: s.Note}
		if s.Used {
			groups, err := q.groups(ctx, token.app, s.ID)
			switch {
			case err == nil:
				from.Read, from.Groups = true, len(groups)
			case q.stays(ctx, err):
				from.Reason = "The relay couldn't read all of the groups there, so it shows no rule of this subscription. " + err.Error()
			default:
				return nil, err
			}
			for _, g := range groups {
				first := max(a.Offset-out.Total, 0)
				if last := min(end-out.Total, len(g.rules)); first < last {
					out.Groups = append(out.Groups, g.Group)
					for _, r := range g.rules[first:last] {
						out.Items = append(out.Items, r.Rule)
					}
				}
				out.Total += len(g.rules)
			}
		}
		out.Subscriptions = append(out.Subscriptions, from)
	}
	out.More = end < out.Total
	return out, nil
}

// groups reads the network security groups of a subscription, by their IDs. One entry that would put the rules in a wrong
// order, or hide some, is an error for all of them.
func (q *question) groups(ctx context.Context, app, subscription string) ([]*group, error) {
	path := subscriptionsPath + "/" + subscription + networkPath
	version := url.Values{versionField: {networkVersion}}
	all, token, err := list[securityGroup](ctx, q, path+securityGroups, version, mostGroups)
	if err != nil {
		return nil, err
	}
	known, err := q.apps(ctx, app, subscription)
	switch {
	case err != nil:
		return nil, err
	case token.app != app: // a new token came in the middle
		return nil, q.incomplete(path+securityGroups, "the token no longer says which app this is")
	}
	slices.SortFunc(all, func(a, b securityGroup) int { return strings.Compare(strings.ToLower(a.ID), strings.ToLower(b.ID)) })
	var out []*group
	for _, one := range all {
		g, wrong := one.read(known)
		if wrong == "" && g.Subscription != subscription {
			wrong = "an entry belongs to another subscription"
		}
		if wrong != "" {
			return nil, q.incomplete(path+securityGroups, "%s", wrong)
		}
		out = append(out, g)
	}
	return out, nil
}

// apps are the application security groups of a subscription, by their IDs in small letters.
func (q *question) apps(ctx context.Context, app, subscription string) (map[string]bool, error) {
	path := subscriptionsPath + "/" + subscription + networkPath + appGroups
	all, token, err := list[appGroup](ctx, q, path, url.Values{versionField: {networkVersion}}, mostGroups)
	switch {
	case err != nil:
		return nil, err
	case token.app != app:
		return nil, q.incomplete(path, "the token no longer says which app this is")
	}
	known := map[string]bool{}
	for _, one := range all {
		if n, _ := one.parts(appGroups); n.Subscription != subscription {
			return nil, q.incomplete(path, "an entry belongs to another subscription")
		}
		known[strings.ToLower(one.ID)] = true
	}
	return known, nil
}

// read brings a group into the relay's form. wrong says why nobody can know its rules or their order.
func (g securityGroup) read(apps map[string]bool) (out *group, wrong string) {
	name, _ := g.parts(securityGroups)
	p := g.Properties
	out = &group{Group: Group{GroupName: name}}
	if p.Own == nil || len(p.Default) == 0 { // Microsoft's guide: each group has default rules, and nobody can remove them
		return nil, "a group comes without its rules"
	}
	out.known(p.GUID, p.Subnets, p.Cards)
	var more [2]int
	out.Subnets, more[0] = places(p.Subnets)
	out.Cards, more[1] = places(p.Cards)
	note := func(text string, args ...any) { out.Notes = append(out.Notes, fmt.Sprintf(text, args...)) }
	switch {
	case len(p.Subnets)+len(p.Cards) == 0:
		out.idle = true
		note("Microsoft names no subnet and no network card for this group. A group that hangs nowhere has no effect.")
	case more[0]+more[1] > 0:
		note("%d more subnets and %d more network cards have this group. They are not shown here, or Microsoft sends no ID that the relay can read.", more[0], more[1])
	}
	if out.unsure = !strings.EqualFold(p.State, "Succeeded"); out.unsure {
		note("Azure doesn't say that the last change of this group has succeeded. So other rules may be in force than these.")
	}
	for i, all := range [][]securityRule{*p.Own, p.Default} {
		for _, one := range all {
			r, ok := one.read(i == 1, apps)
			if !ok {
				return nil, "a rule has no direction or priority that the relay understands, so nobody knows the order"
			}
			r.GroupName = name
			out.rules = append(out.rules, r)
		}
	}
	slices.SortStableFunc(out.rules, func(a, b *rule) int {
		return cmp.Or(strings.Compare(a.Direction, b.Direction), cmp.Compare(a.Priority, b.Priority), strings.Compare(a.Name, b.Name))
	})
	for i, r := range out.rules[1:] {
		if before := out.rules[i]; before.Direction == r.Direction && before.Priority == r.Priority {
			for _, one := range []*rule{before, r} {
				one.tied = true
				one.note("Another rule of this group has the same direction and priority, so nobody knows which one comes first.")
			}
		}
	}
	return out, ""
}

// places are the IDs of subnets or network cards, each once, and how many are left out.
func places(all []resource) (ids []string, more int) {
	ids, seen := []string{}, map[string]bool{}
	for _, one := range all {
		id := strings.ToLower(one.ID)
		switch {
		case seen[id] && id != "":
			continue
		case !strings.HasPrefix(id, "/subscriptions/") || len(id) > longestID || len(ids) == mostPlaces:
			more++
		default:
			ids = append(ids, one.ID)
		}
		seen[id] = true
	}
	return ids, more
}
