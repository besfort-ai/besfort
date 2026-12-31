// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

var (
	ruleChecks = rules.Checks{AllowsEverything: checkEverything, OpensService: checkOpens, NoLogging: checkNoLog, NeverApplies: checkHidden, SwitchedOff: checkOff}
	words      = rules.Words{Rule: "rule", Everybody: "source any", Everywhere: "Source any, destination any", EveryService: "every port"}
)

// shownRules is how many rules one sentence names.
const shownRules = 20

// Report is the result of the review. The relay computes it; the model only explains it.
type Report struct {
	Summary         string         `json:"summary,omitempty"` // how bad it is, about the whole review
	Device          string         `json:"device"`
	Version         string         `json:"version"`
	Note            string         `json:"version_note,omitempty"`
	GeneratedAt     time.Time      `json:"generated_at"`
	checks.OpenList                // what the rules and port forwards open to the internet
	Rules           int            `json:"rules_reviewed"`
	RulesOn         int            `json:"rules_on"`
	Counts          map[string]int `json:"counts"`
	CountsByID      map[string]int `json:"counts_by_id"`
	// NotChecked are checks without an answer, or with one that has gaps.
	NotChecked []checks.Gap     `json:"not_checked"`
	Findings   []checks.Finding `json:"findings"`
	Checks     []*checks.Check  `json:"checks"`
	Notes      []string         `json:"notes"`
	Total      int              `json:"total"`
	Offset     int              `json:"offset"`
	More       bool             `json:"more"`

	possible      checks.Possible // see Connector.Proposes
	opened        checks.Opened   // for the OpenList
	aliasesUnread bool

	looker *looker                   // nil when nobody asked for fingerprints
	mark   func(any) (string, error) // makes them
}

// Review runs all checks on one firewall and returns every finding.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.review(ctx)
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	heading := fmt.Sprintf("# Firewall review: %s\n\nOPNsense %s. Generated %s. %d rules, %d of them on.", r.Device, r.Version, r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Rules, r.RulesOn)
	if r.Note != "" {
		heading += "\n\n**Read this first:** " + r.Note
	}
	return checks.Report{Heading: heading, Counts: r.Counts, Open: r.OpenList, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes}.Markdown()
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, checks.Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

func (c *Client) review(ctx context.Context) (*Report, error) {
	st, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	all, err := c.rules(ctx)
	if err != nil {
		return nil, err
	}
	networks, err := c.networks(ctx)
	if err != nil {
		return nil, err
	}
	aliases, noAliases := c.aliases(ctx)
	r := &Report{Device: c.name, Version: st.Version, Note: st.VersionNote, GeneratedAt: time.Now().UTC(), Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []checks.Gap{}, Findings: []checks.Finding{}, Notes: []string{}, possible: c.possible}
	if r.aliasesUnread = noAliases != nil; r.aliasesUnread {
		r.gap("The aliases could not be read, so nobody knows here which addresses and ports are in them: "+noAliases.Error(), checkEverything, checkOpens, checkHidden, checkForward)
	}
	if r.mark = sdk.Fingerprint(ctx); r.mark != nil {
		r.looker = newLooker(networks, aliases, noAliases != nil)
	}
	if err := r.look(ctx, all, networks, aliases); err != nil {
		return nil, err
	}
	if forwards, err := c.forwards(ctx); err != nil {
		r.gap("The port forwards could not be read: "+err.Error(), checkForward)
	} else if err := r.forwards(ctx, forwards, all, networks, aliases); err != nil {
		return nil, err
	}
	r.notes(all)
	r.OpenList = r.opened.List(ctx, openWords, checks.GapsOf(r.NotChecked, func(g checks.Gap) string { return g.ID }, checkOpens, checkForward))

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

// look runs the checks over the rules in the common form.
func (r *Report) look(ctx context.Context, all []Rule, networks []Network, aliases []Alias) error {
	common, from, t := translate(all, networks, aliases)
	result, err := rules.Look(ctx, common, rules.Options{Checks: ruleChecks, Words: words})
	if err != nil {
		return err
	}
	type found struct {
		checks.Finding
		place int
	}
	var list []found
	var actions, matching, ending []string
	stopped := map[int]bool{} // rules that let nothing in, because an earlier one stops all of it
	for _, f := range result.Findings {
		if f.HiddenBy > 0 && common[f.HiddenBy-1].Stops {
			stopped[f.Place] = true
		}
	}
	for _, f := range result.Findings {
		rule := common[f.Place]
		if stopped[f.Place] && f.Check != checkHidden {
			continue
		}
		switch f.Check {
		case checkEverything:
			if all[from[f.Place]].Direction == "out" {
				continue // OPNsense lets out everything that it let in, also without this rule
			}
			if rule.FromInternet == rules.Yes {
				f.Severity = checks.High
			}
		case checkNoLog:
			if rule.FromInternet != rules.Yes {
				continue
			}
		}
		var earlier *Rule
		if f.HiddenBy > 0 {
			earlier = &all[from[f.HiddenBy-1]]
		}
		r.repair(ctx, &f.Finding, &all[from[f.Place]], earlier)
		if r.looker != nil {
			r.looker.about(&f.Finding, &all[from[f.Place]], earlier)
		}
		list = append(list, found{f.Finding, from[f.Place]})
	}
	for i, rule := range all {
		switch {
		case !rule.Enabled || rule.NotApplied || knownAction(&all[i]):
		case rule.Action == onlyMatches && rule.Quick:
			ending = append(ending, ruleLabel(&all[i]))
			matching = append(matching, ruleLabel(&all[i]))
		case rule.Action == onlyMatches:
			matching = append(matching, ruleLabel(&all[i]))
		default:
			actions = append(actions, ruleLabel(&all[i])+" with "+checks.Name(rule.Action))
		}
		if rule.Automatic {
			continue
		}
		r.Rules++
		if rule.Enabled {
			r.RulesOn++
		}
		if rule.Enabled && rule.NotApplied {
			label := ruleLabel(&all[i])
			f := checkGone.Found("rule "+label, "The interface of rule "+label+" doesn't exist any more", "The rule still names it by its short name in OPNsense: "+strings.Join(checks.Names(rule.Interfaces), ", ")+".")
			r.repair(ctx, &f, &all[i], nil)
			if r.looker != nil {
				r.looker.about(&f, &all[i], nil)
			}
			list = append(list, found{f, i})
		}
	}
	slices.SortStableFunc(list, func(a, b found) int { return cmp.Compare(a.place, b.place) }) // as the maker's page has them
	named := map[int]bool{}                                                                    // by a finding about a risky service that is open
	for _, f := range list {
		r.Findings, named[f.place] = append(r.Findings, f.Finding), named[f.place] || f.ID == checkOpens.ID
	}

	if !slices.ContainsFunc(networks, func(n Network) bool { return n.DefaultWay && !n.NotAssigned }) {
		r.gap("Not judged: no interface has a default route now, for example because the line is down. So the relay can't tell which one leads to the internet, and a rule that lets it in can be missing here. The same goes for port forwards.", checkOpens, checkNoLog, checkForward)
	}
	if len(actions) > 0 {
		r.gap("Not judged: "+these(actions)+". The relay doesn't know what this action does, so it can't tell either whether other rules still apply.", checkEverything, checkOpens, checkNoLog, checkHidden)
	}
	if len(ending) > 0 {
		r.gap("Not judged: "+these(ending)+". With the action match and quick, OPNsense looks at no rule below for the traffic that fits. So the relay can't tell whether other rules still apply.", checkEverything, checkOpens, checkNoLog, checkHidden)
	}
	if len(matching) > 0 {
		r.Notes = append(r.Notes, "The action match neither lets through nor blocks, so no check counts it as either: "+these(matching)+".")
	}
	var limited [2][]string // what is open there depends on more than is known: everything, and a risky service
	var mayHide []string
	out := map[string]bool{}
	for k := range common {
		out[common[k].Label] = all[from[k]].Direction == "out"
	}
	for i, c := range []*checks.Check{checkEverything, checkOpens} {
		for _, label := range result.Limited[c] {
			if !out[label] {
				limited[i] = append(limited[i], label)
			}
		}
		if len(limited[i]) > 0 {
			r.gap("Not judged: "+these(limited[i])+". How open it is depends on more than the relay knows: on a list from the internet, a very large or negated list, or one of other_limits in the list of rules.", c)
		}
	}
	if len(result.Unresolved) > 0 {
		r.gap("Not judged: which ports are open to the internet in "+these(result.Unresolved)+noPorts, checkOpens)
	}
	taken := map[int]bool{} // an earlier rule blocks all of their traffic, or has let it in itself. That one is in the list, unless OPNsense made it
	for _, f := range result.Findings {
		taken[f.Place] = taken[f.Place] || f.HiddenBy > 0
	}
	at := map[int]int{} // where a rule stands in common
	for k, i := range from {
		at[i] = k
	}
	o := r.opener(t, all)
	for _, i := range inOrder(all) {
		if k, judged := at[i]; judged && taken[k] && named[i] {
			o.opened.Blocked()
		} else if judged && result.Active[k] && !taken[k] {
			o.opens(&all[i], &common[k], "rule", &o.blocks, false, named[i])
		}
		o.next(&all[i])
	}
	side, silent := maybeInternet(common, result, stopped)
	if len(side) > 0 {
		r.gap("Not judged: "+these(side)+noSide, checkOpens)
	}
	if len(silent) > 0 {
		r.gap("Not judged: "+these(silent)+". There is no log, but the relay can't tell whether the interface leads to the internet: "+why, checkNoLog)
	}
	for _, k := range result.MayHide {
		if !common[k].Given {
			mayHide = append(mayHide, common[k].Label)
		}
	}
	if len(mayHide) > 0 {
		r.gap("Not judged: whether "+these(mayHide)+" can hide others. It can depend on a list from the internet, a negated list, the interfaces in a group, a gateway that can be down, packets in the middle of a connection, a tag that the other rule sets, or one of other_limits in the list of rules.", checkHidden)
	}
	if t.cut {
		r.gap(fmt.Sprintf("Only in part: more than %d addresses of other rules lie in one list. Rules that are hidden by a rule with this list can be missing here.", maxNames), checkHidden)
	}
	return nil
}

const (
	why     = "it is a group, or it has a gateway, gets its address from outside or has none, as in a bridge, without being the way to the internet now."
	noSide  = ". As far as the relay knows, everybody may come in there. But it can't tell whether the interface leads to the internet: " + why
	noPorts = ". The relay can't tell which ports these names stand for."
)

// maybeInternet names the rules that let the internet in when their interface leads there: those that open
// a risky service, and those without a log.
func maybeInternet(common []rules.Rule, result *rules.Result, stopped map[int]bool) (open, silent []string) {
	for k := range common {
		rule := &common[k]
		if !result.Active[k] || rule.Allows != rules.Yes || rule.FromInternet != rules.CantTell || stopped[k] {
			continue
		}
		if rule.Logs == rules.No {
			silent = append(silent, rule.Label)
		}
		if some, _, _ := rule.LetsIn(slices.Concat(rule.Risky, rule.Unresolved)); some != rules.No {
			open = append(open, rule.Label)
		}
	}
	return open, silent
}

func (r *Report) notes(all []Rule) {
	var silent, unlogged []string
	for i := range all {
		rule := &all[i]
		if rule.Automatic || !rule.Enabled || rule.NotApplied {
			continue
		}
		if rule.Packets != nil && *rule.Packets == 0 {
			silent = append(silent, ruleLabel(rule))
		}
		if rule.Action == "pass" && !rule.Log {
			unlogged = append(unlogged, ruleLabel(rule))
		}
	}
	if len(silent) > 0 {
		r.Notes = append(r.Notes, "No packet has fitted "+these(silent)+" since the rules were last loaded, or for longer when OPNsense is set to keep the counters. It does not say when that was, so this alone is no reason to delete one.")
	}
	if len(unlogged) > 0 {
		r.Notes = append(r.Notes, "Without a log: "+these(unlogged)+". Only those that surely let the internet in are findings.")
	}
	r.Notes = append(r.Notes, OldRules,
		"Rules in the new form are the saved ones, also with changes that nobody has applied yet. Those in the old form can be as they were when the rules were last loaded.",
		"The relay only read what OPNsense says about itself. No finding does not mean that everything is fine.")
}

// ruleLabel is the place and the description of a rule.
func ruleLabel(r *Rule) string {
	label := fmt.Sprint(r.Place)
	if r.Description != "" {
		label += " " + checks.Bracketed(r.Description)
	}
	return label
}

// these names the rules, and how many more there are.
func these(labels []string) string { return several("rule", labels) }

func several(what string, labels []string) string {
	if what += " "; len(labels) > 1 {
		what = strings.TrimSpace(what) + "s "
	}
	if n := len(labels) - shownRules; n > 0 {
		return what + strings.Join(labels[:shownRules], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return what + strings.Join(labels, ", ")
}
