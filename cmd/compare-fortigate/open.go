// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
)

// openEntry is one entry of the list of what is open to the internet.
type openEntry struct {
	Machine  string
	Address  string
	Members  []string
	About    string `json:"name_note"`
	Services []string
	OpenedBy string `json:"opened_by"`
}

// What the relay says about a name.
const (
	virtualIP  = "the name of a virtual IP, not the address inside. The virtual IP itself can be off or let in only some sources and ports. The relay didn't look at that here: list_nat_rules has it"
	notRead    = "the relay could not read what this name stands for"
	withoutAll = "a group that leaves some of its members out again"
	onlyThere  = "the service is only for this destination"
)

// limits are what else a note about a name can end with, and whether that is about an earlier policy.
var limits = map[string]bool{"an earlier policy blocks a part of this": true, "an earlier policy may block a part of this": true, "over IPv4": false, "over IPv6": false}

var andMore = regexp.MustCompile(`^and [1-9][0-9]* more$`)

// open checks that each entry of the list fits a policy of the FortiGate, and that the note names only policies that are
// there. Whether an entry is missing is known only to the person who made the rules.
func (r *report) open(ctx context.Context, before map[string]*reading, pages []string) {
	said := func(s string) string { out, _ := cleaned(checks.Sentence(ctx, s)).(string); return out }
	name := func(s any) string { return said(checks.Name(fmt.Sprint(s))) }
	policies, blocks := map[string]entry{}, false
	for i, p := range before["cmdb/firewall/policy"].entries {
		e := entry{raw: p, used: map[string]bool{}}
		if e.or("status", "enable") == "disable" {
			continue
		}
		if blocks = blocks || e.text("action") != "accept"; e.text("action") == "deny" {
			continue
		}
		label := "policy " + cmp.Or(e.text("policyid"), fmt.Sprintf("at place %d of the list", i+1))
		if n := e.text("name"); n != "" {
			label += " " + checks.Bracketed(n)
		}
		policies[said(label)] = e
	}
	noneWAN := "no interface has the role WAN"
	if slices.ContainsFunc(before["cmdb/system/interface"].entries, func(o object) bool { return o["role"] == nil }) {
		noneWAN = "no interface is known to have the role WAN"
	}
	for _, page := range pages {
		var got struct {
			Offset int
			List   *[]openEntry `json:"open_to_internet"`
			More   int          `json:"open_to_internet_more"`
			Note   string       `json:"open_to_internet_note"`
		}
		if err := json.Unmarshal([]byte(page), &got); err != nil {
			r.differ("%s: %v", review, err)
			continue
		}
		r.fields++
		if got.Offset > 0 || got.List == nil {
			if (got.List == nil) != (got.Offset > 0) || got.More != 0 || got.Note != "" {
				r.differ("%s: what is open to the internet has to be on the first page, and only there", review)
			}
			continue
		}
		for i, one := range *got.List {
			r.fields++
			where := fmt.Sprintf("%s, open to the internet %d", review, i+1)
			p, there := policies[one.OpenedBy]
			if !there {
				r.differ("%s: the FortiGate has no policy that lets something through with the name %s", where, one.OpenedBy)
				continue
			}
			if !servicesOf(p, one.Services, name) {
				r.differ("%s: %s has other services than %s", where, one.OpenedBy, quote(one.Services))
			}
			whole := true
			for again := true; again; {
				again = false
				for limit, earlier := range limits {
					if rest, ok := strings.CutSuffix(one.About, limit); ok {
						one.About, again, whole = strings.TrimSuffix(rest, "; "), true, whole && !earlier
					}
				}
			}
			if !whole && !blocks {
				r.differ("%s: no policy of the FortiGate blocks a part of %s", where, quote(one))
			}
			switch fits, sure := leads(before, p, one, whole, name); {
			case !fits:
				r.differ("%s: %s doesn't lead to %s", where, one.OpenedBy, quote(one))
			case !sure:
				r.unclear++
				fmt.Fprintf(r.out, "  can't tell: %s: whether %s leads to everything\n", where, one.OpenedBy)
			}
		}
		// With long names, the list has less room.
		if got.More != 0 && (got.More < 0 || len(*got.List) != 20 && len(quote(*got.List)) < 8<<10) {
			r.differ("%s: %d more are open to the internet, but the list has %d", review, got.More, len(*got.List))
		}
		if !noteFits(got.Note, len(*got.List)+got.More > 0, policies, defaultWay(before), noneWAN) {
			r.differ("%s: the note about what is open to the internet is %s", review, quote(got.Note))
		}
		fmt.Fprintf(r.out, "%s: %d open to the internet, and %d more. Nothing says whether one is missing\n", review, len(*got.List), got.More)
	}
}

// servicesOf reports whether these are services of the policy. One with a port that is attacked a lot has it in brackets.
func servicesOf(p entry, shown []string, name func(any) string) bool {
	for i, s := range shown {
		if i == 10 && i == len(shown)-1 && andMore.MatchString(s) {
			continue
		}
		if !slices.ContainsFunc(p.names("service"), func(n any) bool {
			return s == name(n) || strings.HasPrefix(s, name(n)+" (") && strings.HasSuffix(s, ")")
		}) {
			return false
		}
	}
	return len(shown) > 0
}

// few is how the relay shows a list of names.
func few(all []any, name func(any) string) (out []string) {
	size := 0
	for _, n := range all[:min(len(all), 10)] {
		if size += len(checks.Name(fmt.Sprint(n))); len(out) > 0 && size > 1000 {
			break
		}
		out = append(out, name(n))
	}
	if more := len(all) - len(out); more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return out
}

// leads reports whether the policy leads to what the entry says. Without sure, nobody can tell here. Without whole, some
// members of a group can be missing.
func leads(before map[string]*reading, p entry, one openEntry, whole bool, name func(any) string) (fits, sure bool) {
	behind := "everything behind " + strings.Join(few(p.names("dstintf"), name), ", ")
	if slices.Contains(p.names("dstintf"), any("any")) {
		behind = "everything behind any interface"
	}
	plain := one.Address == "" && one.Members == nil && one.About == ""
	if one.About == onlyThere { // a service names the destination, and the policy is for all of them
		return slices.ContainsFunc(before["cmdb/firewall.service/custom"].entries, func(s object) bool {
			text := strings.Replace(one.Address, " to ", "-", 1)
			return one.Members == nil && (one.Machine == "" && text != "" && s["iprange"] == text || one.Machine != "" && one.Address == "" && slices.Contains([]string{name(s["fqdn"]), name(s["iprange"])}, one.Machine))
		}), slices.Contains(p.names("dstaddr"), any("all"))
	}
	for _, ip := range []string{"", "6"} {
		to := p.names("dstaddr" + ip)
		switch {
		case p.on("dstaddr" + ip + "-negate"):
			if plain && one.Machine == behind+" but "+strings.Join(few(to, name), ", ") {
				return true, true
			}
			continue
		case plain && one.Machine == behind && len(to) > 0:
			return true, slices.Contains(to, any("all")) // else the objects together can hold every address
		}
		for _, n := range to {
			if name(n) == one.Machine && means(before, ip, n, one, whole, name) {
				return true, true
			}
		}
	}
	return false, true
}

// means reports whether the entry says about the name what the FortiGate has under it.
func means(before map[string]*reading, ip string, n any, one openEntry, whole bool, name func(any) string) bool {
	addresses, groups := "cmdb/firewall/address"+ip, "cmdb/firewall/addrgrp"+ip
	unread := one.Address == "" && one.Members == nil && one.About == notRead
	if refusedList(before, addresses) || refusedList(before, groups) {
		return unread
	}
	for _, o := range before[groups].entries {
		if o["name"] == n {
			g := entry{raw: o, used: map[string]bool{}}
			about := ""
			if g.on("exclude") {
				about = withoutAll
			}
			all := few(g.names("member"), name)
			return o["member"] == nil && unread || one.Address == "" && (slices.Equal(one.Members, all) || !whole && isPart(one.Members, g.names("member"), name)) &&
				(one.About == about || o["exclude"] == nil && one.About == withoutAll)
		}
	}
	nameless := false
	for _, o := range before[addresses].entries {
		nameless = nameless || o["name"] == nil
		if o["name"] == n {
			want, known := addressOf(entry{raw: o, used: map[string]bool{}})
			return !known && unread || one.Members == nil && one.About == "" && one.Address == want
		}
	}
	return nameless && unread || one.Address == "" && one.Members == nil && one.About == virtualIP
}

// isPart reports whether these are members of a group, but not all of them.
func isPart(shown []string, all []any, name func(any) string) bool {
	for i, s := range shown {
		if !slices.ContainsFunc(all, func(n any) bool { return s == name(n) }) && (i == 0 || i < len(shown)-1 || !andMore.MatchString(s)) {
			return false
		}
	}
	return len(shown) > 0
}

// addressOf is the address or the range of an object, or nothing for one that has none, such as a DNS name. It is not known
// when the FortiGate left it out.
func addressOf(e entry) (text string, known bool) {
	var from, to netip.Addr
	switch e.text("type") {
	case "ipmask", "ipprefix":
		p, err := netip.ParsePrefix(cmp.Or(e.prefix("subnet"), e.text("ip6")))
		if err != nil {
			return "", false
		}
		last := p.Masked().Addr().AsSlice()
		for bit := p.Bits(); bit < len(last)*8; bit++ {
			last[bit/8] |= 0x80 >> (bit % 8)
		}
		from = p.Masked().Addr()
		to, _ = netip.AddrFromSlice(last)
	case "iprange":
		var err1, err2 error
		from, err1 = netip.ParseAddr(e.text("start-ip"))
		to, err2 = netip.ParseAddr(e.text("end-ip"))
		if err1 != nil || err2 != nil {
			return "", false
		}
	case "wildcard":
		p, err := netip.ParsePrefix(e.prefix("wildcard"))
		if err != nil {
			return "", true
		}
		return addressOf(entry{raw: object{"type": "ipmask", "subnet": p.String()}, used: map[string]bool{}})
	case "fqdn", "wildcard-fqdn", "mac", "interface-subnet", "dynamic", "geography", "sdn", "route-tag", "template":
		return "", true
	default:
		return "", false
	}
	if from == to {
		return from.String(), true
	}
	return from.String() + " to " + to.String(), true
}

// noteFits reports whether the note has only the sentences that belong there, about policies that are there.
func noteFits(note string, some bool, policies map[string]entry, byRoute, noneWAN string) bool {
	const (
		open = "The policies let everybody on the internet through to these. That doesn't say whether anything answers there. The relay didn't look at what a virtual IP limits itself, and an earlier policy can still block some sources, such as a country. " +
			"This is no list of open work: it stays the same when somebody accepted a finding in Besfort. Before you say what to fix first, look at what these machines are, for example their system in the domain: an old one comes before everything else."
		nothing  = "The relay found nothing behind the firewall that the policies surely open to everybody on the internet."
		unnamed  = "The relay can't name anything behind the firewall that the policies surely open to everybody on the internet."
		scope    = " Only interfaces with the role WAN and SD-WAN count, and the firewall itself is not in the list, so not its admin access and not its VPN."
		blocked  = " FGT-003 also names a policy when earlier ones block all of its traffic. Such a policy is not in the list."
		inferred = " Only %[1]s and SD-WAN count, because %[2]s and the default route leads out of %[1]s (inferred). The firewall itself is not in the list, so not its admin access and not its VPN."
		partly   = " This list is not complete."
		doubt    = " The relay can't tell for sure what these open, because that depends on something like a schedule, users, an earlier one that can block them, what is behind another line to the internet or a list that it could not read: "
		unasked  = " See also what was not checked for FGT-003."
	)
	counted := scope
	if byRoute != "" {
		counted = fmt.Sprintf(inferred, cleaned(byRoute), noneWAN)
	}
	left, ok := strings.CutPrefix(note, map[bool]string{true: open, false: nothing}[some]+counted)
	if !some && ok && strings.Contains(left, doubt) {
		return false // it has a policy to name
	}
	if !some && !ok {
		if left, ok = strings.CutPrefix(note, unnamed+counted); ok {
			var named bool
			if left, named = strings.CutPrefix(left, blocked); !named && !strings.Contains(left, doubt) {
				return false
			}
		}
	}
	if note = left; !ok || note == "" {
		return ok
	}
	note, ok = strings.CutPrefix(note, partly)
	if !ok || note == "" {
		return false // it has to say why
	}
	note, gap := strings.CutSuffix(note, unasked)
	note, named := strings.CutPrefix(note, doubt)
	if !named {
		return gap && note == ""
	}
	for n := 0; ; n++ {
		longest := ""
		for label := range policies {
			if strings.HasPrefix(note, label) && len(label) > len(longest) {
				longest = label
			}
		}
		switch note = strings.TrimPrefix(note, longest); {
		case longest == "":
			text, ends := strings.CutSuffix(note, ".")
			return n > 0 && ends && andMore.MatchString(text)
		case note == ".":
			return true
		}
		if note, ok = strings.CutPrefix(note, ", "); !ok {
			return false
		}
	}
}
