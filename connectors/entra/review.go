// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Report is the result of the review. The relay computes it; the model only explains it.
type Report struct {
	Summary string `json:"summary,omitempty"` // how bad it is, about the whole review
	About
	GeneratedAt time.Time      `json:"generated_at"`
	Admins      int            `json:"admins_reviewed"` // people with a role, each once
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

	unread []string // what could not be judged and stands only in the notes, for the summary
}

// ReviewArgs are for one part of the findings.
type ReviewArgs struct {
	DeviceArg
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many findings. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many findings. Default 100, at most 200."`
	Check  string `json:"check,omitempty" jsonschema:"Only the findings of this check, by its id, such as ENT-002 for switched-off accounts. The error for an unknown id names all of them."`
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

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, checks.Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

func (r *Report) found(c *checks.Check, severity checks.Severity, object, title, detail string) *checks.Finding {
	f := c.Found(object, title, detail)
	f.Severity = severity
	r.Findings = append(r.Findings, f)
	return &r.Findings[len(r.Findings)-1]
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	heading := fmt.Sprintf("# Directory review: %s\n\nMicrosoft Entra ID. Generated %s. People with an admin role: %d.", r.Device, r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Admins)
	if r.RightsNote != "" {
		heading += "\n\n" + r.RightsNote
	}
	return checks.Report{Heading: heading, Counts: r.Counts, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes}.Markdown()
}

// holder is somebody or something with at least one admin role, and all of them.
type holder struct {
	Member
	roles []Admin
}

// object names a person in a finding. Where names are hidden it is the ID, which stays the same after a restart.
func (c *Client) object(h *holder) string {
	if h.Kind == kindGroup {
		return "group " + cmp.Or(checks.Name(h.Group), h.ID)
	}
	who := cmp.Or(checks.Name(h.Name), checks.Name(h.SignInName))
	if c.hide != nil || who == "" {
		return "account " + h.ID
	}
	if h.Name != "" && h.SignInName != "" {
		who += " " + checks.Bracketed(h.SignInName)
	}
	return "account " + who
}

// given says which roles somebody has, and values are the same for a fingerprint.
func (h *holder) given() (text string, values []string) {
	times := map[string]int{} // the same role for two parts of the directory reads the same
	for _, a := range h.roles {
		one := cmp.Or(checks.Name(a.Role), notKnown)
		if a.Role == notKnown {
			one = "a role whose name is not known (" + a.RoleID + ")"
		}
		if a.RoleID == notKnown {
			one = "a role that is not known"
		}
		if a.Holds == eligible {
			one += ", may switch it on"
		}
		switch a.AppliesTo {
		case wholeDirectory:
		case notKnown:
			one += ", for what it counts is not known"
		default:
			one += ", " + a.AppliesTo
		}
		if len(a.Through) > 0 && a.Through[0] != notKnown {
			one += ", through the group " + checks.Name(a.Through[0])
		}
		times[one]++
		values = append(values, a.scope())
	}
	var all []string
	for _, one := range slices.Sorted(maps.Keys(times)) {
		if n := times[one]; n > 1 {
			one += fmt.Sprintf(" (%d times)", n)
		}
		all = append(all, one)
	}
	slices.Sort(values)
	return strings.Join(checks.FewTexts(all, len(all)), "; "), slices.Compact(values)
}

// Review reads who has an admin role, and runs all checks.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	q := &question{c: cl, inside: newInside()}
	g, err := q.given(ctx)
	if err != nil {
		return nil, err
	}
	all, notes, err := q.everybody(ctx, g.given, g.byID())
	if err != nil {
		return nil, err
	}
	r := &Report{GeneratedAt: cl.Now().UTC(), Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []checks.Gap{}, Findings: []checks.Finding{}, Notes: notes}
	aboutPeople := []*checks.Check{checkGuest, checkOff, checkManyGlobal}
	if g.refused != 0 {
		r.gap(g.eligibleNote(), append(aboutPeople, checkGroup)...)
	} else if note := g.eligibleNote(); note != "" {
		r.Notes = append(r.Notes, note)
	}

	people, groups := map[string]*holder{}, map[string]*holder{}
	other := 0
	for _, a := range all {
		where, id := people, strings.ToLower(a.ID)
		switch a.Kind {
		case "user":
		case kindGroup:
			where = groups
		case "other", notKnown:
			other++
			continue
		default:
			continue
		}
		if where[id] == nil {
			where[id] = &holder{Member: a.Member}
		}
		where[id].roles = append(where[id].roles, a)
	}
	if other > 0 {
		r.gap(fmt.Sprintf("Of a kind that the relay doesn't know: %d with an admin role. One of them can be a person or a new group.", other), Checks.Checks...)
	}
	var members []*Member
	for _, h := range people {
		members = append(members, &h.Member)
	}
	if err := q.complete(ctx, members); err != nil {
		return nil, err
	}
	r.Admins = len(people)
	r.groups(q, groups, people)
	r.people(cl, people)
	r.global(q, g, all, people, other > 0)

	if len(q.inside.unsure) > 0 { // the notes from everybody() say how many
		r.unread = append(r.unread, "whether some groups with an admin role hide members")
	}
	r.About = q.about()
	r.Notes = append(r.Notes, "The relay only read what Microsoft says about the directory. No finding does not mean that everything is fine.")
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
	r.Summary = checks.Summary(r.Checks, append(checks.GapTitles(r.NotChecked), r.unread...), r.Findings)
	return r, nil
}

// groups names the groups with a role, and says of which ones the people are missing.
func (r *Report) groups(q *question, groups, people map[string]*holder) {
	var unread []string
	for _, id := range slices.Sorted(maps.Keys(groups)) {
		h := groups[id]
		name := q.c.object(h)
		if q.inside.closed[id] || !q.inside.read[id] {
			unread = append(unread, name)
		}
		// One that is only inside another group belongs to that one.
		h.roles = slices.DeleteFunc(h.roles, func(a Admin) bool { return len(a.Through) > 0 && a.Through[0] != notKnown })
		if len(h.roles) == 0 {
			continue
		}
		in, whole := q.inside.people(id, people)
		text, values := h.given()
		detail := "It has: " + text + ". "
		switch {
		case !whole:
			detail += fmt.Sprintf("The relay sees %d people in it, also through other groups, and can't see everybody.", len(in))
		case len(in) == 0:
			detail += "The relay sees no people in it."
		default:
			var names []string
			for _, one := range in {
				names = append(names, strings.TrimPrefix(q.c.object(people[one]), "account "))
			}
			detail += fmt.Sprintf("People in it, also through other groups: %d. They are %s.", len(in), strings.Join(checks.FewTexts(names, len(names)), ", "))
		}
		r.found(checkGroup, checkGroup.Severity, name, "A group gives an admin role to everybody in it", detail).About(name, id, values, in).Unclear(!whole)
	}
	if len(unread) > 0 {
		r.gap("The relay can't see who is in these groups with an admin role: "+strings.Join(checks.FewTexts(unread, len(unread)), ", ")+". So people can be missing.", checkGuest, checkOff, checkGroup)
	}
}

// people are the IDs of the people in a group, through any number of others, and whether the relay sees all of them.
func (i *inside) people(group string, known map[string]*holder) (all []string, whole bool) {
	seen, whole := map[string]bool{group: true}, true
	for next := []string{group}; len(next) > 0; next = next[1:] {
		id := next[0]
		whole = whole && i.read[id] && !i.closed[id] && !i.odd[id]
		for _, one := range i.members[id] {
			if who := strings.ToLower(one.ID); known[who] != nil && !seen[who] {
				seen[who] = true
				all = append(all, who)
			}
		}
		for _, one := range i.groups[id] {
			if !seen[one] {
				seen[one] = true
				next = append(next, one)
			}
		}
	}
	slices.Sort(all)
	return all, whole
}

// people looks at each person with a role.
func (r *Report) people(c *Client, people map[string]*holder) {
	noGuest, noState := 0, 0
	for _, id := range slices.Sorted(maps.Keys(people)) {
		h := people[id]
		object := c.object(h)
		text, values := h.given()
		if h.Enabled == notKnown {
			noState++
		}
		if h.Enabled == "no" {
			r.found(checkOff, checkOff.Severity, object, "A switched-off account still has an admin role", "It has: "+text+".").About(object, id, values)
			continue
		}
		switch h.Guest {
		case notKnown:
			noGuest++
		case "yes":
			severity := checkGuest.Severity
			if slices.ContainsFunc(h.roles, func(a Admin) bool { return a.Privileged == "yes" && a.AppliesTo == wholeDirectory }) {
				severity = checks.High
			}
			r.found(checkGuest, severity, object, "A guest has an admin role", "It has: "+text+".").About(object, id, values)
		}
	}
	if noGuest > 0 {
		r.gap(fmt.Sprintf("People with an admin role of whom Microsoft doesn't say whether they are guests: %d.", noGuest), checkGuest)
	}
	if noState > 0 {
		r.gap(fmt.Sprintf("People with an admin role of whom Microsoft doesn't say whether the account is switched on: %d.", noState), checkOff)
	}
}

// global counts the people who are global administrators, or may become one for a time.
func (r *Report) global(q *question, g *roleLists, all []Admin, people map[string]*holder, unsure bool) {
	here, state, open := map[string]bool{}, 0, false
	maybe := map[string]bool{} // people and groups with an assignment that can be this role for the whole directory
	var quiet []string         // groups with the role that look empty, and it isn't known whether they hide somebody
	for _, a := range all {
		isRole, whole := strings.EqualFold(a.RoleID, globalAdmin), a.AppliesTo == wholeDirectory
		id := strings.ToLower(a.ID)
		if !isRole && a.RoleID != notKnown || !whole && a.AppliesTo != notKnown {
			continue
		}
		if !isRole || !whole {
			if h := people[id]; a.Kind == kindGroup || a.Kind == "user" && h != nil && h.Enabled != "no" {
				maybe[id] = true
			}
			continue
		}
		if a.Kind == kindGroup && q.inside.unsure[id] && len(q.inside.members[id])+len(q.inside.groups[id]) == 0 {
			quiet = append(quiet, cmp.Or(checks.Name(a.Group), a.ID))
		}
		if a.Kind == kindGroup && a.Members != inThisList {
			open = true
		}
		if h := people[id]; a.Kind == "user" && h != nil && h.Enabled != "no" && !here[id] {
			here[id] = true
			if h.Enabled == notKnown {
				state++
			}
		}
	}
	maps.DeleteFunc(maybe, func(id string, _ bool) bool { return here[id] })
	ids := slices.Sorted(maps.Keys(here))
	var names []string
	for _, id := range ids {
		names = append(names, strings.TrimPrefix(q.c.object(people[id]), "account "))
	}
	const object = "role Global Administrator"
	if n := len(ids); n > 1 && n-state <= 1 {
		r.gap(fmt.Sprintf("The relay found %d global administrators, and Microsoft doesn't say of %d of them whether the account is switched on. So there can be fewer than two.", n, state), checkOneGlobal)
	}
	if n := len(ids); len(maybe) > 0 && n <= mostGlobal {
		about := []*checks.Check{checkManyGlobal}
		if n-state < 2 {
			about = []*checks.Check{checkOneGlobal, checkManyGlobal}
		}
		r.gap(fmt.Sprintf("The relay found %d global administrators. For %d more people or groups it is not known which role they have, or for what it counts, so they can be global administrators too.", n, len(maybe)), about...)
	}
	switch n := len(ids); {
	case n == 0:
		r.gap("The relay found no person who is global administrator and switched on. A directory normally has one, so something is missing in what the relay sees.", checkOneGlobal, checkManyGlobal)
	case n == 1 && (open || unsure || state > 0):
		r.gap("The relay found one global administrator, "+names[0]+", and doesn't see everybody with this role, or not whether the account is switched on.", checkOneGlobal, checkManyGlobal)
	case n == 1 && len(maybe) > 0: // the gap above says it
	case n == 1:
		detail := "It is " + names[0] + "."
		if len(quiet) > 0 {
			detail += " The relay sees nobody in these groups with the role, and it is not known whether they hide their members: " + strings.Join(checks.FewTexts(quiet, len(quiet)), ", ") + ". So there can be somebody else."
		}
		if g.refused != 0 {
			detail += " Microsoft refused the list of who may switch the role on for a time, so there can be somebody else."
		}
		r.found(checkOneGlobal, checkOneGlobal.Severity, object, "Only one person is global administrator", detail).About(object, globalAdmin, ids).Unclear(g.refused != 0 || len(quiet) > 0)
	case n <= mostGlobal:
		if open {
			r.gap(fmt.Sprintf("The relay found %d global administrators, and doesn't see everybody with this role.", n), checkManyGlobal)
		}
	default:
		detail := strings.Join(checks.FewTexts(names, n), ", ") + "."
		if open || unsure || len(maybe) > 0 || g.refused != 0 {
			detail += " There can be more, because the relay doesn't see everybody."
		}
		fewer := n-state <= mostGlobal
		if fewer {
			detail += fmt.Sprintf(" Microsoft doesn't say of %d of them whether the account is switched on, so there can be fewer.", state)
		}
		r.found(checkManyGlobal, checkManyGlobal.Severity, object, fmt.Sprintf("%d people are global administrators, or may become one for a time", n), detail).About(object, globalAdmin, ids).Unclear(open || unsure || len(maybe) > 0 || fewer || g.refused != 0)
	}
}

func (c *Connector) review() *sdk.Tool {
	return sdk.MustTool("review_entra", "Review Microsoft Entra admins",
		forEntra+"Reviews who has an admin role in the directory behind Microsoft 365: guests with a role, switched-off accounts that still have one, only one global administrator or more than four, and who gets a role through a group. "+
			"Findings come worst first; why each matters and how to fix it stands once for each check. When there are many, ask for one check at a time with check: total, findings, checks and not_checked are only about that one then, and the counts still about all. not_checked names what could not be judged: tell the user. "+
			"This tool doesn't know who has a second factor or when somebody signed in last, so never say anything about that from it. For the whole list of admins ask list_entra_admins. An account that is switched off in the office's own domain can still be on here. So when a domain is in list_devices, look for each admin in list_directory_users, too.",
		sdk.Read, func(ctx context.Context, a ReviewArgs) (any, error) { return c.reviewed(ctx, a) })
}
