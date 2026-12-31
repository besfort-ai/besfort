// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// shownRules is how many rules one sentence names.
const shownRules = 20

// Report is the result of the review. The relay computes it; the model only explains it.
type Report struct {
	Summary     string         `json:"summary,omitempty"` // how bad it is, about the whole review
	Device      string         `json:"device"`
	GeneratedAt time.Time      `json:"generated_at"`
	Groups      int            `json:"groups_reviewed"`
	Rules       int            `json:"rules_reviewed"` // without the default rules of Azure
	Counts      map[string]int `json:"counts"`
	CountsByID  map[string]int `json:"counts_by_id"`
	// NotChecked are checks without an answer, or with one that has gaps.
	NotChecked []checks.Gap     `json:"not_checked"`
	Findings   []checks.Finding `json:"findings"`
	Checks     []*checks.Check  `json:"checks"`
	Notes      []string         `json:"notes"`
	Total      int              `json:"total"`
	Offset     int              `json:"offset"`
	More       bool             `json:"more"`

	open  map[doubt][]string // the rules that nobody can judge, by the reason
	names []string           // of what each finding is about, in the order in which they were found
}

// ReviewArgs are for one part of the findings.
type ReviewArgs struct {
	DeviceArg
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many findings. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many findings. Default 100, at most 200."`
	Check  string `json:"check,omitempty" jsonschema:"Only the findings of this check, by its id, such as FGT-006 on a FortiGate or OPN-004 on an OPNsense, both for rules that never apply. The error for an unknown id names all of them."`
}

// reviewed is the part of the review that somebody asks for.
func (c *Connector) reviewed(ctx context.Context, a ReviewArgs) (*Report, error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	}
	one, err := Checks.Find(a.Check)
	if a.Check != "" && err != nil {
		return nil, err // before Microsoft is asked
	}
	r, err := c.Review(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	if one != nil {
		r.Findings, r.NotChecked, r.Notes = checks.Only(one, r.Findings, r.NotChecked, r.Notes, func(f checks.Finding) string { return f.ID }, func(g checks.Gap) string { return g.ID })
		r.Checks, r.Total = []*checks.Check{one}, len(r.Findings)
	}
	from := min(a.Offset, r.Total)
	to := from + min(cmp.Or(a.Limit, 100), 200, r.Total-from)
	r.Findings, r.Offset, r.More = r.Findings[from:to], a.Offset, to < r.Total
	if fingerprint := sdk.Fingerprint(ctx); fingerprint != nil {
		r.Findings = checks.WithObjects(ctx, r.Device, r.Findings, fingerprint)
	}
	return r, nil
}

// doubt is a reason why a check can't judge a rule.
type doubt struct {
	check  *checks.Check
	reason string // what comes behind the names of the rules
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, checks.Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	heading := fmt.Sprintf("# Firewall review: %s\n\nMicrosoft Azure. Generated %s. Rules: %d. Network security groups: %d.", r.Device, r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Rules, r.Groups)
	return checks.Report{Heading: heading, Counts: r.Counts, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes}.Markdown()
}

// Review runs all checks on the network security groups of all subscriptions that the relay may use.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	q := &question{c: cl}
	subscriptions, token, err := q.subscriptions(ctx)
	if err != nil {
		return nil, err
	}
	r := &Report{Device: cl.name, GeneratedAt: cl.Now().UTC(), Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []checks.Gap{}, Findings: []checks.Finding{}, Notes: []string{}, open: map[doubt][]string{}}
	if len(subscriptions) == 0 {
		r.gap(noSubscription, Checks.Checks...)
	}
	var idle []string
	for _, s := range subscriptions {
		name := "subscription " + s.ID
		if s.Name != "" {
			name += " " + checks.Bracketed(s.Name)
		}
		if !s.Used {
			r.gap("Not looked at: "+name+". "+s.Reason, Checks.Checks...)
			continue
		}
		groups, err := q.groups(ctx, token.app, s.ID)
		switch {
		case err != nil && q.stays(ctx, err):
			r.gap("Not looked at: "+name+". The relay couldn't read all of the groups there. "+err.Error(), Checks.Checks...)
			continue
		case err != nil:
			return nil, err
		}
		if s.Note != "" {
			r.gap("Maybe only in part: "+name+". "+s.Note, Checks.Checks...)
		}
		for _, g := range groups {
			if g.idle {
				idle = append(idle, g.label())
				continue
			}
			if err := r.look(ctx, g); err != nil {
				return nil, err
			}
		}
	}
	r.doubts()
	same := map[string]int{}
	for _, name := range r.names {
		same[name]++
	}
	for i, name := range r.names {
		r.Findings[i].Unclear(same[name] > 1) // two with one name, and a server would keep only the last
	}
	if len(idle) > 0 {
		r.Notes = append(r.Notes, "Not looked at, because Microsoft names no subnet and no network card for them, so their rules have no effect: "+some(idle)+".")
	}
	r.Notes = append(r.Notes, "When the subnet and the network card both have a group, both have to allow the traffic. The relay looks at each group by itself.",
		onlyWithRole,
		"The relay only read what Azure says about itself. No finding does not mean that everything is fine.")

	slices.SortStableFunc(r.Findings, func(a, b checks.Finding) int {
		return cmp.Or(cmp.Compare(slices.Index(checks.Severities, a.Severity), slices.Index(checks.Severities, b.Severity)), cmp.Compare(a.ID, b.ID))
	})
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByID[f.ID]++
	}
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f checks.Finding) string { return f.ID })
	r.Total = len(r.Findings)
	if err := checks.Sentences(ctx, r.Findings, r.NotChecked, r.Notes); err != nil {
		return nil, err
	}
	r.Summary = checks.Summary(r.Checks, checks.GapTitles(r.NotChecked), r.Findings)
	return r, nil
}

// label names the group. Only the three together are unique.
func (g *group) label() string {
	return "group " + checks.Bracketed(g.Group.Group) + " in resource group " + checks.Bracketed(g.ResourceGroup) + " of subscription " + g.Subscription
}

// look runs the checks over one group, for each direction by itself.
func (r *Report) look(ctx context.Context, g *group) error {
	r.Groups++
	if g.unsure {
		r.gap("Maybe about something old: "+g.label()+". Azure doesn't say that the last change of this group has succeeded. So other rules may be in force than those that the review looked at.", Checks.Checks...)
	}
	for _, direction := range []string{"Inbound", "Outbound"} {
		common, cut := g.common(direction)
		of := " of " + g.label()
		// An outbound rule that allows everything does nothing that a default rule of Azure doesn't.
		look, used := rules.Checks{NeverApplies: checkHidden}, []*checks.Check{checkHidden}
		if direction == "Inbound" {
			look.AllowsEverything, look.OpensService, used = checkEverything, checkOpens, Checks.Checks
		}
		for i := range common {
			if !common[i].Given {
				r.Rules++
			}
		}
		word := strings.ToLower(direction) + " rule"
		result, err := rules.Look(ctx, common, rules.Options{Checks: look, Words: rules.Words{Rule: word, Everybody: "the whole internet as the source", Everywhere: "Source any, destination any", EveryService: "every port"}})
		if err != nil {
			return err
		}
		// shut are the rules, by their labels, for which an earlier one keeps the whole internet out. Often a rule is only for the
		// inside like that: the one before it stops the service tag Internet, and it allows everybody.
		shut := map[string]bool{}
		var own []*rule // in the order of common
		for _, one := range g.rules {
			if one.Direction == direction {
				own = append(own, one)
			}
		}
		for i := range common {
			if err := ctx.Err(); err != nil {
				return err
			}
			if direction == "Inbound" && common[i].Allows != rules.No && !g.unsure {
				for k := range common[:i] { // one that may not be in force keeps nobody out
					if common[k].Stops && !own[k].unsure && rules.Hides(onlyOutside(&common[k]), onlyOutside(&common[i])) == rules.Yes {
						shut[common[i].Label] = true
						break
					}
				}
			}
		}
		for _, f := range result.Findings {
			if f.Check != checkHidden && shut[common[f.Place].Label] {
				continue
			}
			f.Object += of
			f.Detail += " The rule belongs to " + g.label() + "."
			var earlier *rule
			if f.HiddenBy > 0 {
				earlier = own[f.HiddenBy-1]
			}
			g.about(&f.Finding, own[f.Place], earlier)
			r.Findings, r.names = append(r.Findings, f.Finding), append(r.names, f.ID+" "+checks.ObjectName(g.accepted(own[f.Place])))
		}
		doubt := func(c *checks.Check, reason string, labels ...string) {
			for _, label := range labels {
				if c == checkHidden || !shut[label] {
					r.doubt(c, reason, word+" "+label+of)
				}
			}
		}
		for i, one := range own {
			if one.unsure {
				for _, c := range used {
					r.doubt(c, "Azure doesn't say that the last change of the rule has succeeded. So it may not be in force like this, and what the review says about it and the rules behind it can be wrong.", word+" "+common[i].Label+of)
				}
			}
		}
		for c, missing := range result.Left {
			for what, labels := range missing {
				doubt(c, "The relay doesn't understand what Azure sends there: "+what+".", labels...)
			}
		}
		for _, c := range []*checks.Check{checkEverything, checkOpens} {
			doubt(c, "How open it is depends on more than the relay knows: on what a service tag such as VirtualNetwork or AzureCloud holds, on a very large network, on ports that it can't read, on the source ports, or on whether 0.0.0.0/0 is meant for IPv6, too.", result.Limited[c]...)
		}
		doubt(checkOpens, "The relay can't read which ports these are.", result.Unresolved...)
		for _, i := range result.MayHide {
			doubt(checkHidden, "It may hide later rules. That depends on what a service tag holds, on the source ports, or on whether a range of ports counts for a protocol without ports.", common[i].Label)
		}
		if cut {
			r.gap("Only in part: "+g.label()+" has too many different networks and ports. Rules that are hidden by a larger network or range can be missing here.", checkHidden)
		}
	}
	return nil
}

func (r *Report) doubt(c *checks.Check, reason, rule string) {
	d := doubt{c, reason}
	r.open[d] = append(r.open[d], rule)
}

// doubts says each reason once, with all rules that it is about.
func (r *Report) doubts() {
	var all []doubt
	for d := range r.open {
		all = append(all, d)
	}
	slices.SortFunc(all, func(a, b doubt) int {
		return cmp.Or(strings.Compare(a.check.ID, b.check.ID), strings.Compare(a.reason, b.reason))
	})
	for _, d := range all {
		r.gap("Not judged: "+some(r.open[d])+". "+d.reason, d.check)
	}
}

// some names the first of them, and how many more there are.
func some(labels []string) string {
	if n := len(labels) - shownRules; n > 0 {
		return strings.Join(labels[:shownRules], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(labels, ", ")
}
