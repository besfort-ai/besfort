// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// Proposes lets the review put the change that repairs a finding into it, when possible says yes to it. Call it before the
// first question. Without it, no finding has one.
func (c *Connector) Proposes(possible checks.Possible) { c.possible = possible }

// proposesKey is for a review that proposes changes: it needs more of each policy.
type proposesKey struct{}

// handling is what a proposal has to know of a policy besides what everybody sees.
type handling struct {
	does     string // all that it does with its traffic, to compare two policies
	profiles map[string]string
	on       bool // security profiles are switched on
	others   bool // it has a profile that the relay can't choose, such as a web application firewall, or a group of them
}

// chosen are the fields with a profile that the relay can choose, by their names in prepare_change.
var chosen = map[string]string{"antivirus": "av-profile", "web_filter": "webfilter-profile", "ips": "ips-sensor", "application_control": "application-list"}

const (
	noInspection    = "no-inspection"
	onlyCertificate = "certificate-inspection"
)

// saysWhich are the fields that name a policy or say which traffic it is for. A policy that is hidden can have others there.
var saysWhich = []string{"policyid", "q_origin_key", "uuid", "uuid-idx", "name", "comments", "label", "global-label", "status", "schedule",
	"srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "users", "groups", "fsso-groups"}

func handlingIn(all map[string]any) *handling {
	text := func(field string) string { s, _ := all[field].(string); return s }
	group := text("profile-type") == "group" // the policy's own profiles don't count then, also when the FortiGate still sends them
	s := &handling{profiles: map[string]string{}, on: text("utm-status") == "enable", others: group}
	for word, field := range chosen {
		if name := text(field); name != "" && !group {
			s.profiles[word] = name
		}
	}
	for _, field := range profileFields[4:] {
		s.others = s.others || len(values(all[field])) != 0
	}
	does := maps.Clone(all)
	maps.DeleteFunc(does, func(field string, v any) bool {
		list, isList := v.([]any)
		return slices.Contains(saysWhich, field) || v == nil || v == "" || isList && len(list) == 0
	})
	if b, err := json.Marshal(does); err == nil { // sorts the fields
		s.does = string(b)
	}
	return s
}

// opensTLS says whether a profile looks into encrypted traffic, or can do so.
func opensTLS(profile string) bool {
	return !slices.Contains([]string{"", noInspection, onlyCertificate}, profile)
}

// inspection is the SSL inspection of a policy, also when it has none.
func inspection(p Policy) string { return cmp.Or(p.SSLInspection, noInspection) }

// repairs puts into each finding about a policy the change that repairs it, or the question that somebody has to answer first.
func (in ReviewInput) repairs(ctx context.Context, found []Finding, all []rules.Rule, active []bool, inside func([]string) answer) error {
	if in.possible == nil || in.FromBackup {
		return nil
	}
	for i := range found {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := &found[i]
		n := slices.IndexFunc(Checks.Checks, func(c *checks.Check) bool { return c.ID == f.ID })
		if n < 0 || slices.Contains(ofDevice, Checks.Checks[n]) {
			continue
		}
		check, id := Checks.Checks[n], f.PolicyID
		if id == 0 && len(f.Policies) != 0 {
			id = f.Policies[0]
		}
		if id == 0 { // the FortiGate left it out, or it is the one that nobody can change
			continue
		}
		number := strconv.Itoa(id)
		var change *checks.Change
		like := checks.DeleteRule(in.Device, number)
		switch check {
		case noLogging:
			change = checks.EditRule(in.Device, number, map[string][]string{"logging": {"all"}})
		case switchedOff:
			change = like
		case neverApplies:
			if in.alike(f.place, f.hiddenBy-1) {
				change = like
			}
		case unprotected, notInspected:
			like = checks.EditRule(in.Device, number, map[string][]string{"ips": {"default"}})
			if fields := in.protection(check, f.place, all, active, inside); fields != nil {
				change = checks.EditRule(in.Device, number, fields)
			}
		}
		in.possible.Repair(ctx, &f.Finding, check, change, like)
	}
	return nil
}

// alike says whether two policies do the same with their traffic. It says no when the FortiGate left something out.
func (in ReviewInput) alike(i, j int) bool {
	a, b := in.Policies[i], in.Policies[j]
	return a.handling != nil && b.handling != nil && a.handling.does != "" && a.handling.does == b.handling.does && len(a.NotSent)+len(b.NotSent) == 0
}

// protection are the fields that give a policy the profiles that all protected ones for the same kind of traffic share. It is nil
// when there is no such policy, when they don't agree or the relay can't compare them, and when a person has to know more, such as
// which computers have a certificate. What the policy has already stays. A server keeps its SSL inspection, so the others need the same.
func (in ReviewInput) protection(check *checks.Check, place int, all []rules.Rule, active []bool, inside func([]string) answer) map[string][]string {
	p := in.Policies[place]
	own, needed := p.handling, append([]string{"ssl-ssh-profile"}, utmFields...)
	if own == nil || own.others || p.Action != "accept" || p.missing(needed) || p.missing([]string{"inspection-mode"}) ||
		!own.on && len(own.profiles) != 0 || !p.inspected() && opensTLS(p.SSLInspection) { // these would begin to work, too
		return nil
	}
	var want map[string]string // none yet
	encrypted := false         // one of the others has an SSL inspection
	for i, o := range in.Policies {
		if i == place || !active[i] || all[i].Allows != yes || o.handling == nil || all[i].Services.Covers(all[place].Services) != yes {
			continue
		}
		unsure := o.missing(needed) // it can have a protection that the FortiGate didn't send
		sameTraffic, protected := all[i].ToInternet == yes && all[i].FromInternet == no, o.inspected()
		if check == unprotected { // for a server, only a protection against attacks counts
			sameTraffic, protected = all[i].FromInternet == yes && inside(o.To) == yes, o.ProfileGroup != "" || o.againstAttacks
		}
		if !sameTraffic || !unsure && !protected {
			continue
		}
		if unsure || o.handling.others { // before a look at its SSL inspection, which is in the group
			return nil
		}
		looks := inspection(o) != noInspection
		if check == notInspected && !looks && p.inspected() { // it lacks the same as this one
			continue
		}
		if o.InspectionMode != p.InspectionMode || opensTLS(o.SSLInspection) || check == unprotected && inspection(o) != inspection(p) {
			return nil
		}
		encrypted = encrypted || looks
		has := map[string]string{}
		if check == unprotected || !p.inspected() {
			has = o.handling.profiles
		}
		if want != nil && !maps.Equal(want, has) {
			return nil
		}
		want = has
	}
	if want == nil || check == notInspected && !encrypted {
		return nil
	}
	fields := map[string][]string{}
	for word, name := range want {
		switch own.profiles[word] {
		case name: // it has this one already
		case "":
			fields[word] = []string{name}
		default: // somebody chose another one for this policy
			return nil
		}
	}
	if !own.on {
		fields["security_profiles"] = []string{"yes"}
	}
	if check == notInspected && p.SSLInspection != onlyCertificate { // a change to what is there already is none
		fields["ssl_inspection"] = []string{onlyCertificate}
	}
	return fields
}
