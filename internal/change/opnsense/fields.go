// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
)

// versionText also takes a hotfix, as in 26.7.11p3, and a version before its release, as in 27.1.b_317.
var versionText = regexp.MustCompile(`^([0-9]{2})\.([0-9]{1,2})(?:\.([0-9]{1,3})|\.(?:a|b|rc?)[0-9]*)?(?:[p_][0-9]+)?$`)

const madeFor, firstPatch = "OPNsense 26.7", 11

// release is a version as far as the changes look at it.
type release struct {
	text  string
	line  [2]int // 26.7
	patch int    // -1 before the release
}

// releaseOf reads a version.
func releaseOf(version string) (release, error) {
	m := versionText.FindStringSubmatch(version)
	if m == nil {
		return release{}, change.ErrVersion
	}
	r := release{text: version}
	r.line[0], _ = strconv.Atoi(m[1])
	r.line[1], _ = strconv.Atoi(m[2])
	switch rest := version[len(m[1])+len(m[2])+1:]; {
	case m[3] != "":
		r.patch, _ = strconv.Atoi(m[3])
	case strings.HasPrefix(rest, "."):
		r.patch = -1
	}
	return r, nil
}

// before says whether this is a 26.7 older than this patch.
func (r release) before(patch int) bool { return r.line == [2]int{26, 7} && r.patch < patch }

// made says whether the relay is made for changes on this version: 26.7 from 26.7.11 on.
func (r release) made() bool { return r.line == [2]int{26, 7} && r.patch >= firstPatch }

// notes tell the person who approves that the relay is made for another version.
func (r release) notes() []string {
	switch {
	case r.made():
		return nil
	case r.before(firstPatch):
		return []string{change.VersionNote(fmt.Sprintf("%s from 26.7.%d on", madeFor, firstPatch), r.text)}
	}
	return []string{change.VersionNote(madeFor, r.text)}
}

// texts are the fields of a rule in OPNsense 26.7.11.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Filter.xml
const texts = `
uuid enabled statetype state-policy sequence sort_order prio_group action quick interfacenot interface received-on-not received-on direction
ipprotocol protocol icmptype icmp6type source_net source_not source_port destination_net destination_not destination_port divert-to gateway replyto
disablereplyto log allowopts nosync nopfsync statetimeout udp-first udp-multiple udp-single max-src-nodes max-src-states max-src-conn max
max-src-conn-rate max-src-conn-rates max-pkt-rate-number max-pkt-rate-seconds overload adaptivestart adaptiveend prio set-prio set-prio-low tag tagged
tcpflags1 tcpflags2 tcpflags_any categories sched tos shaper1 shaper2 description audit`

// aliasFields have the beginning of what is in an alias, and that can be the sign-in of a web page.
var aliasFields = []string{"alias_meta_source_net", "alias_meta_source_port", "alias_meta_destination_net", "alias_meta_destination_port"}

// younger are the fields of a rule that OPNsense 27.1 has as well. They say what the firewall changes in the packets that fit.
// https://github.com/opnsense/core/blob/27.1.b/src/opnsense/mvc/app/models/OPNsense/Firewall/Filter.xml
const younger = `scrub_no_df scrub_random_id scrub_max_mss scrub_min_ttl scrub_set_tos`

// needed are the fields without which nobody can tell what a rule does, where it stands or whether it is in use. The part of the
// relay that reads rules needs the same ones.
const needed = `
uuid enabled sequence sort_order prio_group action quick interfacenot interface direction ipprotocol protocol icmptype icmp6type
source_net source_not source_port destination_net destination_not destination_port divert-to gateway replyto disablereplyto log description
statetype state-policy tag tagged tos prio tcpflags1 tcpflags2 tcpflags_any sched overload allowopts
max max-src-nodes max-src-states max-src-conn max-src-conn-rate max-src-conn-rates`

// limits are more of them, each with the first 26.7 that has it.
var limits = map[string]int{"received-on": 3, "received-on-not": 3, "max-pkt-rate-number": 2, "max-pkt-rate-seconds": 2}

// neededIn is what a rule of this version has to have.
func neededIn(r release) string {
	all := needed
	for name, patch := range limits {
		if !r.before(patch) {
			all += " " + name
		}
	}
	return all
}

var ruleFields = change.NewFields(map[string]string{change.Text: texts, change.List: "category_colors"}, func(name string) string {
	field, shown := strings.CutPrefix(name, "%")
	switch {
	case shown && slices.Contains(strings.Fields(texts+" "+younger), field), slices.Contains(strings.Fields(younger), name): // with %, what the page of OPNsense shows for a value
		return change.Text
	case slices.Contains(counters, name): // only in a rule that is in use
		return change.Number
	case slices.Contains(aliasFields, name):
		return change.List
	}
	return ""
})

// ofRules looks at the rules before a change. It refuses when a field is missing that the relay needs in any rule: each one can
// be the one that lets the relay itself in. On a version that the relay is made for, only the rules of the steps count.
func ofRules(ctx context.Context, rules []row, r release) error {
	for _, one := range rules {
		for _, name := range []string{"legacy", "is_automatic"} {
			if _, ok := one[name].(bool); one[name] != nil && !ok {
				return fmt.Errorf("the device sent the field %q in a form that the relay doesn't know, so the relay changes nothing", name)
			}
		}
		if r.made() || !ours(one) {
			continue
		}
		if _, err := ruleFields.Needs(neededIn(r)).Check(ctx, one, false); err != nil {
			return fmt.Errorf("rule %v: %w", one["uuid"], err)
		}
		if v := one["pf_rules"]; v != nil {
			if _, ok := v.(json.Number); !ok {
				return errors.New("the device sent the field \"pf_rules\" in a form that the relay doesn't know, so the relay changes nothing")
			}
		}
	}
	return nil
}

// unclear says whether a rule that is on, or an alias in one, has something in a field that the relay doesn't know. The rule can fit
// less than it seems then, and the alias can hold less.
func (n lists) unclear(ctx context.Context) bool {
	return slices.ContainsFunc(n.rules, func(r row) bool {
		if !ours(r) || !is(r, "enabled", "1") {
			return false
		}
		_, err := ruleFields.Check(ctx, r, false)
		return err != nil || holdsMore(r, ruleFields)
	}) || slices.ContainsFunc(n.aliases, func(r row) bool {
		return (r[holdsUnknown] == true || holdsMore(withoutMark(r), aliasKnown)) &&
			slices.ContainsFunc(n.rulesWith(fmt.Sprint(r["name"])), func(r row) bool { return !is(r, "enabled", "0") })
	})
}

// holdsMore says whether something is in a field that the relay doesn't know.
func holdsMore(r row, known change.Fields) bool {
	for name, v := range r {
		if !strings.HasPrefix(name, "%") && !known.Knows(name) && v != nil && !slices.Contains([]string{"", "0", "false", "[]", "map[]"}, fmt.Sprint(v)) {
			return true
		}
	}
	return false
}

// fieldsOf are the fields that rules have on this device, without those for its page. None means that there is no rule to look at.
func fieldsOf(rules []row) (names []string) {
	for _, r := range rules {
		if !ours(r) {
			continue
		}
		for name := range r {
			if !strings.HasPrefix(name, "%") && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

// goesBack says whether a field of a deleted rule is sent when the rule comes back. The others OPNsense makes itself.
func goesBack(name string) bool {
	return !strings.HasPrefix(name, "%") && name != "category_colors" && !slices.Contains(notWritten, name) && !slices.Contains(counters, name) && !slices.Contains(aliasFields, name)
}

// comesBack refuses to delete an object that could not come back whole: OPNsense takes only texts.
func comesBack(r row, unknown []string) error {
	for _, name := range unknown {
		if _, ok := r[name].(string); !ok && !strings.HasPrefix(name, "%") {
			return fmt.Errorf("the device sent the field %q in a form that the relay can't put back, so the relay changes nothing", name)
		}
	}
	return nil
}

const stays, comesAlong, comesWhole, setByIt = "It stays as it is", "It goes and comes back with it", "It comes back as it was", "OPNsense sets it by itself"

// unknownInRule names for one step what the relay doesn't know of the rule, and refuses a rule that it can't read for sure.
func unknownInRule(ctx context.Context, s change.Step, before row, all []row, r release) ([]string, error) {
	fields := ruleFields.Needs(neededIn(r))
	if s.Action != change.Add {
		unknown, err := fields.Check(ctx, before, r.made())
		if err != nil {
			return nil, err
		}
		then := stays
		if s.Action == change.Delete {
			then, err = comesAlong, comesBack(before, unknown)
		}
		return change.UnknownNote(unknown, "rule "+s.ID, then), err
	}
	names := fieldsOf(all)
	// What rules of this device have and the relay doesn't know.
	unknown, err := fields.Unknown(ctx, names)
	if err != nil {
		return nil, err
	}
	if s.All == nil {
		if missing := fields.Lacks(names); r.made() && len(names) != 0 && missing != "" {
			return nil, fmt.Errorf("the device sent its rules without the field %q, so the relay changes nothing", missing)
		}
		return change.UnknownNote(unknown, "a rule", setByIt), nil
	}
	var there []row
	for _, one := range all {
		if ours(one) {
			there = append(there, one)
		}
	}
	return came(ctx, fields, s.All, there, goesBack, "this rule")
}

// came looks at a deleted object before it comes back. there are the objects of its kind that are there now.
func came(ctx context.Context, f change.Fields, was row, there []row, goes func(name string) bool, of string) ([]string, error) {
	unknown, notes, err := f.CameBack(ctx, was, there, goes, of, setByIt)
	if err != nil {
		return nil, err
	}
	return append(change.UnknownNote(unknown, of, comesWhole), notes...), comesBack(was, unknown)
}
