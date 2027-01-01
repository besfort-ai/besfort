// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// Severity of a review finding.
type Severity = checks.Severity

const (
	High   = checks.High
	Medium = checks.Medium
	Low    = checks.Low
	Info   = checks.Info
)

// Finding is one result of the firewall review.
type Finding struct {
	checks.Finding
	Rule           string `json:"rule"` // the name of the check from before it had an ID
	PolicyID       int    `json:"policy_id,omitempty"`
	Policies       []int  `json:"policies,omitempty"` // when it is about several policies: the number of each
	Interface      string `json:"interface,omitempty"`
	Recommendation string `json:"recommendation"`

	partly   bool // Policies lacks some, because the FortiGate left out their numbers
	hiddenBy int  // the place of the earlier policy, from 1 on
	place    int  // of the policy in the list, for the order of the report
}

// Report is the result of review_firewall. The relay computes it; the model
// only explains it, so small and local models give the same answer.
type Report struct {
	Summary          string         `json:"summary,omitempty"` // how bad it is, about the whole review
	VersionNote      string         `json:"version_note,omitempty"`
	Device           string         `json:"device"`
	Hostname         string         `json:"hostname,omitempty"`
	Firmware         string         `json:"firmware,omitempty"`
	GeneratedAt      time.Time      `json:"generated_at"`
	checks.OpenList                 // what the policies open to the internet
	PoliciesReviewed int            `json:"policies_reviewed"`
	PoliciesEnabled  *int           `json:"policies_enabled,omitempty"` // nil when the FortiGate left out the status of one
	HitCountersRead  bool           `json:"hit_counters_read"`          // for every policy that needs one
	Counts           map[string]int `json:"counts"`
	CountsByRule     map[string]int `json:"counts_by_rule"`
	// NotChecked are the checks that could not be done, or not completely.
	NotChecked []Gap     `json:"not_checked"`
	Findings   []Finding `json:"findings"`
	Admins     *Admins   `json:"admins,omitempty"` // only of a backup file
	// Checks says once for every kind of finding why it matters and how to fix it.
	Checks []*checks.Check `json:"checks"`
	Notes  []string        `json:"notes"`

	objects func(Finding) map[string]string // nil when nobody asked for them
}

// Gap says what a check could not look at, and why.
type Gap struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		if slices.ContainsFunc(r.NotChecked, func(g Gap) bool { return g.ID == c.ID }) {
			continue // one reason is enough
		}
		r.NotChecked = append(r.NotChecked, Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

// alsoGap adds a reason to the one a check already has.
func (r *Report) alsoGap(reason string, c *checks.Check) {
	if i := slices.IndexFunc(r.NotChecked, func(g Gap) bool { return g.ID == c.ID }); i >= 0 {
		r.NotChecked[i].Reason += " " + reason
		return
	}
	r.gap(reason, c)
}

// needInternet are the checks that depend on which interfaces lead to the internet.
var needInternet = []string{allowsAllOutbound.ID, opensService.ID, notInspected.ID, unprotected.ID, adminFromInternet.ID}

// forAdmins are the services for admins that should not be open to the internet.
var forAdmins = []string{"http", "https", "snmp", "ssh", "telnet"}

// knownAccess has the other words for access to an interface as well. A new one could be another way for admins.
var knownAccess = append([]string{"capwap", "fabric", "fgfm", "ftm", "ping", "probe-response", "radius-acct", "speed-test"}, forAdmins...)

// ReviewPage is a part of a report. Findings holds only this page. Everything else is about the whole report, but when
// somebody asked for one check, only the counts are.
type ReviewPage struct {
	*Report
	Total  int  `json:"total"`
	Offset int  `json:"offset"`
	More   bool `json:"more"`
}

// Page returns some of the findings. Limit 0 means 100, and 200 is the most.
func (r *Report) Page(offset, limit int, check string) (*ReviewPage, error) {
	part := *r
	if offset != 0 || check != "" { // once is enough, and it is about all policies
		part.OpenList = checks.OpenList{}
	}
	part.Notes = slices.Clone(r.Notes)
	for i, n := range part.Notes {
		if short := fewer(n); short != n {
			part.Notes[i] = short + allNumbers + "."
		}
	}
	if check == "" {
		part.NotChecked = slices.Clone(r.NotChecked)
		for i := range part.NotChecked {
			if g := &part.NotChecked[i]; fewer(g.Reason) != g.Reason {
				g.Reason = fewer(g.Reason) + allNumbers + ", and so does this review with check " + g.ID + "."
			}
		}
	} else {
		one, err := Checks.Find(check)
		if err != nil {
			return nil, err
		}
		part.Checks = []*checks.Check{one}
		part.Findings, part.NotChecked, part.Notes = checks.Only(one, r.Findings, r.NotChecked, part.Notes, func(f Finding) string { return f.ID }, func(g Gap) string { return g.ID })
	}
	p, err := page(r.Device, part.Findings, offset, min(limit, 200))
	if err != nil {
		return nil, err
	}
	part.Findings = p.Items
	if r.objects != nil {
		part.Findings = slices.Clone(p.Items)
		for i, f := range part.Findings {
			part.Findings[i].Objects = r.objects(f)
		}
	}
	return &ReviewPage{Report: &part, Total: p.Total, Offset: p.Offset, More: p.More}, nil
}

// manyNumbers is a long list of policies in a note or in the reason of a gap, see these.
var manyNumbers = regexp.MustCompile(`\b(?:[0-9]+, ){30,}[0-9]+\b`)

const allNumbers = " The command besfort review names all of them"

// fewer leaves only the first numbers of each long list. With thousands of policies, the numbers would fill every page.
func fewer(text string) string {
	return manyNumbers.ReplaceAllStringFunc(text, func(list string) string {
		numbers := strings.Split(list, ", ")
		return fmt.Sprintf("%s and %d more", strings.Join(numbers[:20], ", "), len(numbers)-20)
	})
}

// ReviewInput is everything the review looks at.
type ReviewInput struct {
	VDOM       string  // the one that is read, empty on a FortiGate without them
	readVDOM   string  // the one that the policies are from, as the FortiGate says it
	FromBackup bool    // the input is from a backup file, not from the device
	Admins     *Admins // only in a backup file
	Device     string
	Status     *SystemStatus
	Policies   []Policy
	Services   []Service    // nil when they could not be read
	Hits       []PolicyHits // nil when the counters could not be read
	// Addresses are the address objects by name, for IPv4 and for IPv6. AddressesUnread and Addresses6Unread say why
	// some are missing.
	Addresses, Addresses6             map[string]AddressObject
	AddressesUnread, Addresses6Unread error
	Interfaces                        []Interface
	// InterfacesUnread is true when the key may not read them.
	InterfacesUnread bool
	Zones            map[string][]string // the interfaces in each zone
	// DefaultRoute is the interface that the default route leads out of. It counts as the internet when no interface
	// has the role WAN. Empty when it is not known.
	DefaultRoute string
	// DefaultRouteUnused says why it shows no way to the internet, when the review needed it.
	DefaultRouteUnused error
	// ZonesUnread, SDWANUnread, HitsUnread and ServicesUnread say why the zones, those of SD-WAN,
	// the hit counters or the services could not be read.
	ZonesUnread, SDWANUnread, HitsUnread, ServicesUnread error
	// Forwards are the virtual IPs and their groups, for IPv4 and IPv6, and ForwardsUnread says why they could not be read.
	// The review itself doesn't need them, only a server that wants to know what a finding is about.
	Forwards       [2][]NATRule
	ForwardsUnread error
	// ScheduleEnds is what the client's ScheduleEnds returns, and SchedulesUnread why that is not
	// complete.
	ScheduleEnds    map[string]time.Time
	SchedulesUnread error
	scheduleTimes   map[string][]string // see schedules
	// PasswordPolicy has the rules for passwords, and PasswordsUnread says why it could not be read.
	PasswordPolicy  *PasswordPolicy
	PasswordsUnread error
	Now             time.Time
	// StaleAfter: a policy unused for longer than this is reported. Zero means 90 days.
	StaleAfter time.Duration

	maxSteps int // see addressBook, zero means the usual limit

	possible checks.Possible // nil when the review proposes no changes
}

// Review runs the read-only firewall review. It never talks to the device.
func Review(in ReviewInput) *Report {
	r, _ := review(context.Background(), in) // nothing stops this one
	return r
}

// review stops when somebody ends the command or the AI client takes its question back. Each policy
// is compared with all before it, so many of them take a while.
func review(ctx context.Context, in ReviewInput) (*Report, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	stale := in.StaleAfter
	if stale == 0 {
		stale = 90 * 24 * time.Hour
	}
	r := &Report{
		Device:           in.Device,
		GeneratedAt:      now,
		PoliciesReviewed: len(in.Policies),
		HitCountersRead:  in.Hits != nil,
		Counts:           map[string]int{},
		CountsByRule:     map[string]int{},
		NotChecked:       []Gap{},
		Findings:         []Finding{},
	}
	if in.Status != nil {
		r.Hostname = checks.Field(in.Status.Hostname)
		r.Firmware = in.Status.Firmware
		r.VersionNote = in.Status.VersionNote
	}

	inferred := "" // the interface that counts as one with the role WAN because of the default route
	noneWAN, roleLeftOut := "no interface has the role WAN", false
	if slices.ContainsFunc(in.Interfaces, func(i Interface) bool { return slices.Contains(i.NotSent, "role") }) {
		noneWAN = "no interface is known to have the role WAN"
	}
	if in.DefaultRoute != "" && !slices.ContainsFunc(in.Interfaces, func(i Interface) bool { return i.Role == "wan" }) {
		if at := slices.IndexFunc(in.Interfaces, func(i Interface) bool { return i.Name == in.DefaultRoute }); at >= 0 {
			inferred, roleLeftOut = in.DefaultRoute, slices.Contains(in.Interfaces[at].NotSent, "role")
			in.Interfaces = slices.Clone(in.Interfaces)
			in.Interfaces[at].Role = "wan"
			in.Interfaces[at].NotSent = slices.DeleteFunc(slices.Clone(in.Interfaces[at].NotSent), func(f string) bool { return f == "role" })
		}
	}

	// Without its role an interface can be one to the internet. Without its name, every name that
	// no other interface has can be this one.
	wan, maybe, others, nameless := map[string]bool{"virtual-wan-link": true}, map[string]bool{}, map[string]bool{}, false
	own := map[string]bool{} // by their role, also when no interface has the role WAN
	for _, ifc := range in.Interfaces {
		noRole := slices.Contains(ifc.NotSent, "role")
		switch {
		case slices.Contains(ifc.NotSent, "name"):
			nameless = nameless || noRole || ifc.Role == "wan"
		case noRole:
			maybe[ifc.Name] = true
		case ifc.Role == "wan":
			wan[ifc.Name] = true
		default:
			others[ifc.Name] = true
			own[ifc.Name] = ifc.Role == "lan" || ifc.Role == "dmz"
		}
	}
	noRole := len(wan) == 1 // only the SD-WAN zone is known
	unsure := len(maybe) > 0 || nameless
	// outside says whether one of the interfaces or zones faces the internet.
	outside := func(names []string) answer {
		result := no
		for _, n := range names {
			switch {
			case n == "": // the FortiGate left out which one it is
				if len(wan) > 1 || unsure {
					result = cantTell
				}
			case wan[n] || n == "any" && len(wan) > 1:
				return yes
			case maybe[n] || n == "any" && len(maybe) > 0 || nameless && !others[n]:
				result = cantTell
			}
		}
		return result
	}
	// inside reports whether traffic of your own can come in through one of these. "any" is all of
	// them, and of several, one is enough, also of those in a zone.
	inside := func(names []string) answer {
		result := no
		for _, n := range names {
			member := func(is answer) bool {
				return slices.ContainsFunc(in.Zones[n], func(m string) bool { return outside([]string{m}) == is })
			}
			switch leads := outside([]string{n}); {
			case n == "any" || leads == no || member(no) && !noRole || slices.ContainsFunc(in.Zones[n], func(m string) bool { return own[m] }): // without the role WAN, a member without a role can lead anywhere
				return yes
			case leads == cantTell || member(cantTell):
				result = cantTell
			}
		}
		if len(names) == 0 {
			return yes
		}
		return result
	}
	var zones []string                                        // those with an interface to the internet
	for _, zone := range slices.Sorted(maps.Keys(in.Zones)) { // one without a name comes first, because the others depend on it
		switch leads := outside(in.Zones[zone]); {
		case zone == "":
			nameless = nameless || leads != no
		case wan[zone]: // known already
		case leads == cantTell:
			maybe[zone] = true
		case leads == no:
			others[zone] = true
		default:
			zones = append(zones, zone)
		}
	}
	for _, zone := range zones {
		wan[zone] = true
	}

	hits, numberless := map[int]PolicyHits{}, 0
	for _, h := range in.Hits {
		if slices.Contains(h.NotSent, "policyid") {
			numberless++
		} else {
			hits[h.ID] = h
		}
	}

	add := func(c *checks.Check, f checks.Finding, place, policy int, ifc string) {
		r.Findings = append(r.Findings, Finding{Finding: f, Rule: ruleNames[c.ID], PolicyID: policy, Interface: ifc, Recommendation: c.Fix, place: place})
	}
	services := openedBy{map[string]Service{}, map[string]opened{}}
	for _, s := range in.Services {
		services.services[s.Name] = s
	}
	in.Policies = slices.Clone(in.Policies)
	v4, v6 := newAddressBook(in.Addresses, false, in.maxSteps), newAddressBook(in.Addresses6, true, in.maxSteps)
	var decidedElsewhere elsewhere
	for i, p := range in.Policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.Enabled {
			var others elsewhere
			in.Policies[i], others = p.lookInside(ctx, v4, v6)
			if over, _, _ := in.ending(p, now); p.Action == "accept" && over == "" && !in.unscheduled(p) {
				decidedElsewhere.add(others.names...)
				decidedElsewhere.more = decidedElsewhere.more || others.more
			}
		}
	}
	translate := translator{in, now, outside, inside, services, hits, in.Status == nil || countsOneWay(in.Status.Firmware)}
	all := make([]rules.Rule, len(in.Policies))
	for i := range all {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		all[i] = translate.rule(i)
	}
	look, err := rules.Look(ctx, all, rules.Options{Checks: ruleChecks, Words: words, Now: now, Stale: stale, Counters: in.Hits != nil})
	if err != nil {
		return nil, err
	}
	if look.OnKnown {
		r.PoliciesEnabled = &look.On
	}
	if look.NoNumber {
		r.HitCountersRead = false
	}
	worse := map[int]bool{} // policies with a finding that is worse than unprotected, and about the same opening
	for _, f := range look.Findings {
		add(f.Check, f.Finding, f.Place, in.Policies[f.Place].ID, "")
		last := &r.Findings[len(r.Findings)-1]
		last.hiddenBy = f.HiddenBy
		worse[f.Place] = worse[f.Place] || f.Check == allowsEverything || f.Check == opensService
	}
	var outbound []wayOut // policies for certain sources only, by the interfaces they lead to
	wayTo := map[string]int{}
	for _, k := range look.SomeOut {
		out := slices.Sorted(slices.Values(in.Policies[k].To))
		key := strings.Join(out, "\x00")
		i, there := wayTo[key]
		if !there {
			i = len(outbound)
			wayTo[key], outbound = i, append(outbound, wayOut{to: out})
		}
		outbound[i].add(in.Policies[k], all[k].Label, all[k].More)
	}
	var oneWayUnused []string // VPN policies without hits, when nobody can tell whether they are used
	var onlyBytes []string    // policies without hits, but with traffic of a session from before the counters started
	for _, k := range look.MayBeUsed {
		if in.Policies[k].Action == "ipsec" && translate.oneWay {
			oneWayUnused = append(oneWayUnused, all[k].Label)
		} else {
			onlyBytes = append(onlyBytes, all[k].Label)
		}
	}

	lacks, limited := look.Lacks, look.Limited
	var otherAction []string               // policies that neither allow nor block
	var serverOnly, unread []string        // policies whose encrypted traffic is not decrypted, and those where the profile isn't read
	var newWord []string                   // policies whose logging has a word that the relay doesn't know
	groups := map[*checks.Check][]string{} // policies with a profile group, which the relay doesn't look into
	carries := map[bool]map[string]answer{true: {}, false: {}}
	var unclearIn, unknownIn []string // policies to a server, when nobody can tell whether from the internet, or on which ports
	for i, p := range in.Policies {
		rule, label := &all[i], all[i].Label
		if rule.Unknown[rules.WhetherOn] != "" {
			for _, c := range []*checks.Check{notInspected, unprotected} {
				lacks(c, "status of policy", label)
			}
		}
		if look.Active[i] && rule.Allows == no && p.Action != "deny" {
			otherAction = append(otherAction, label)
		}
		// A policy that blocks can't be one of these findings, whatever is missing.
		if !look.Active[i] || rule.Allows == no {
			continue
		}
		for _, c := range []*checks.Check{notInspected, unprotected} {
			if missing := p.firstMissing(neededFields[c]); missing != "" {
				lacks(c, missing+" of policy", label)
			}
		}
		if _, unclear := slices.BinarySearch(look.Unclear[noLogging], i); !unclear || p.Logging == "" {
			// It is clear, or the logging itself is missing.
		} else if !p.knownLogging() {
			newWord = append(newWord, label)
		} else if p.ProfileGroup != "" {
			groups[noLogging] = append(groups[noLogging], label+" with "+checks.Name(p.ProfileGroup))
		} else {
			lacks(noLogging, "security profiles of policy", label)
		}
		if rule.Allows != yes {
			continue
		}
		object, when, to, from := "policy "+label, rule.More, rule.ToInternet, rule.FromInternet

		if way := min(from, inside(p.To)); rule.Unknown[rules.WhoGoesWhere] == "" && way != no && !p.againstAttacks && !worse[i] {
			everywhere := toEverywhere(rule)
			var sure, some, every []rules.Service
			for _, name := range p.Services {
				s := rules.Service{Name: name, Shown: checks.Name(name)}
				every = append(every, s)
				switch services.carries(name, everywhere, carries[everywhere]) {
				case yes:
					sure = append(sure, s)
				case cantTell:
					some = append(some, s)
				}
			}
			open, where, partly := rule.LetsIn(sure)
			maybe, _, _ := rule.LetsIn(append(some, sure...))
			anyway, _, half := rule.LetsIn(every) // without a look at what the services open
			group := p.ProfileGroup != ""
			left := p.missing([]string{"profile-type", "profile-group", "ips-sensor"}) && (len(p.SecurityProfiles) > 0 || p.NoProfileChosen)
			switch {
			case maybe == no: // nobody reaches a port of a server
			case way == yes && open == yes && !rule.Limited && !group && !left && !p.missing(utmFields[:1]):
				if partly { // sure for IPv4, and nobody knows about IPv6, or the other way round
					limited[unprotected] = append(limited[unprotected], label)
				}
				add(unprotected, unprotected.Found(object,
					"Policy "+label+" lets the whole internet reach "+rules.Places(where)+" without IPS",
					fmt.Sprintf("Traffic from %s with source all is allowed to %s on %s. Neither IPS nor a web application firewall looks at it.%s%s",
						strings.Join(checks.Names(p.From), ", "), rules.Places(where), strings.Join(checks.Names(p.Services), ", "), in.addressesOf(rule, sure), when)), i, p.ID, "")
			default: // each reason that there is, and a missing utm-status is named above already
				if group {
					groups[unprotected] = append(groups[unprotected], label+" with "+checks.Name(p.ProfileGroup))
				}
				if left {
					lacks(unprotected, "security profiles of policy", label)
				}
				if way != yes {
					unclearIn = append(unclearIn, label)
				}
				if rule.Limited || open == cantTell || anyway == cantTell || half {
					limited[unprotected] = append(limited[unprotected], label)
				}
				if open == no {
					unknownIn = append(unknownIn, label+" with "+rules.Texts(some))
				}
			}
		}

		if p.missing(neededFields[notInspected]) || to != yes || from != no {
			continue
		}
		switch {
		case !p.inspected() && p.profilesUnsent():
			lacks(notInspected, "security profiles of policy", label)
		case !p.inspected():
			detail := "No antivirus, web filter, IPS or application control profile is applied"
			if p.NoProfileChosen {
				detail += ": " + p.noProfile()
			}
			add(notInspected, notInspected.Found(object, "Internet traffic in policy "+label+" is not inspected", detail+"."+when), i, p.ID, "")
		case p.ProfileGroup != "":
			groups[notInspected] = append(groups[notInspected], label+" with "+checks.Name(p.ProfileGroup))
		case p.readable():
			// Nothing to decrypt.
		case slices.Contains(p.NotSent, "ssl-ssh-profile"):
			lacks(notInspected, "ssl-ssh-profile of policy", label)
		case p.SSLInspection == "" || p.SSLInspection == "no-inspection":
			add(notInspected, notInspected.Found(object,
				"Encrypted internet traffic in policy "+label+" is not inspected",
				"It has security profiles, but no SSL inspection. So they see nothing of encrypted traffic, such as HTTPS."+when), i, p.ID, "")
		case p.SSLInspection == "certificate-inspection":
			serverOnly = append(serverOnly, label)
		case p.SSLInspection != "deep-inspection": // the only one with this name that nobody can change
			unread = append(unread, label+" with "+checks.Name(p.SSLInspection))
		}
	}

	for _, zone := range slices.Sorted(maps.Keys(in.Zones)) {
		members := in.Zones[zone]
		for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
			if zone == "" && nameless {
				lacks(c, "name of zone", "with "+strings.Join(checks.Names(members), ", "))
			} else if slices.Contains(members, "") && maybe[zone] {
				lacks(c, "name of a member of zone", checks.Name(zone))
			}
		}
	}
	var seemOutside, membersOutside []string // interfaces that look like a line to the internet, but have another role
	var newAccess []string                   // interfaces whose admin access has a word that the relay doesn't know
	var accessUnread []string                // interfaces whose admin access the relay could not split into names
	for i, ifc := range in.Interfaces {
		label, unsent := checks.Name(ifc.Name), ""
		if slices.Contains(ifc.NotSent, "name") {
			label, unsent = fmt.Sprintf("at place %d of the list", i+1), "name of interface"
		} else if checks.TooLong(ifc.Name) { // so that two of them are not the same
			label += fmt.Sprintf(" at place %d of the list", i+1)
		}
		if sign := ifc.looksOutside(); sign != "" {
			if slices.Contains(in.Zones["virtual-wan-link"], ifc.Name) {
				membersOutside = append(membersOutside, label+" with "+sign)
			} else {
				seemOutside = append(seemOutside, label+" with "+sign)
			}
		}
		noRole := slices.Contains(ifc.NotSent, "role")
		if noRole {
			unsent = "role of interface"
			lacks(adminFromInternet, unsent, label)
		}
		if unsent != "" && (noRole || ifc.Role == "wan") { // it may be the one to the internet
			for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
				lacks(c, unsent, label)
			}
		}
		if ifc.Role != "wan" { // without the role it is named already
			continue
		}
		if ifc.accessUnread {
			accessUnread = append(accessUnread, label)
		}
		for _, f := range []string{"allowaccess", "ip6-allowaccess", "secondaryip"} {
			if slices.Contains(ifc.NotSent, f) { // the others still count
				lacks(adminFromInternet, f+" of interface", label)
			}
		}
		var second []string
		for _, a := range ifc.SecondAddresses {
			second = append(second, a.AdminAccess...)
		}
		if !ifc.accessUnread && slices.ContainsFunc(slices.Concat(ifc.AdminAccess, ifc.AdminAccess6, second), func(a string) bool { return !slices.Contains(knownAccess, a) }) {
			newAccess = append(newAccess, label)
		}
		const overIPv6 = "over IPv6: "
		var bad []string
		sev := adminFromInternet.Severity
		for _, list := range []struct {
			where  string
			access []string
		}{{"", ifc.AdminAccess}, {overIPv6, ifc.AdminAccess6}, {"on a second address: ", second}} {
			var open []string
			for _, a := range list.access {
				if !slices.Contains(forAdmins, a) {
					continue
				}
				if a == "http" || a == "telnet" {
					sev = High
				}
				if !slices.Contains(open, a) {
					open = append(open, a)
				}
			}
			if open != nil {
				bad = append(bad, list.where+strings.Join(open, ", "))
			}
		}
		if len(bad) > 0 {
			detail := "The firewall's own management can be reached from the internet on this interface."
			six := slices.ContainsFunc(bad, func(b string) bool { return strings.HasPrefix(b, overIPv6) })
			if six && len(bad) == 1 {
				detail = "The firewall's own management can be reached from the internet as soon as this interface has an IPv6 address."
			} else if six {
				detail += " Over IPv6 that is so as soon as it has an IPv6 address."
			}
			f := adminFromInternet.Found("interface "+label, "Admin access on internet interface "+label+": "+strings.Join(bad, "; "), detail)
			f.Severity = sev
			add(adminFromInternet, f, len(in.Policies), 0, checks.Field(ifc.Name))
		}
	}

	for _, w := range outbound {
		f := w.finding()
		f.place = len(in.Policies) + 1
		r.Findings = append(r.Findings, f)
	}
	if f, found := r.passwords(in.PasswordPolicy, in.PasswordsUnread); found {
		add(noPasswordRules, f, len(in.Policies)+2, 0, "")
	}

	place := func(id string) int {
		return slices.IndexFunc(reportOrder, func(c *checks.Check) bool { return c.ID == id })
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(slices.Index(checks.Severities, a.Severity)-slices.Index(checks.Severities, b.Severity), a.place-b.place, place(a.ID)-place(b.ID))
	})
	if err := in.repairs(ctx, r.Findings, all, look.Active, inside); err != nil {
		return nil, err
	}
	for _, s := range checks.Severities {
		r.Counts[string(s)] = 0
	}
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByRule[f.Rule]++
	}
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f Finding) string { return f.ID })
	what := "Read-only review: nothing on the FortiGate was changed."
	if in.FromBackup {
		what = "Review of a backup file: it shows the settings when the backup was saved, and not how they are used. The FortiGate itself was not asked."
	}
	counts := "Interfaces count as internet-facing when their role is WAN or they are the SD-WAN zone virtual-wan-link."
	if inferred != "" {
		counts = "Interfaces count as internet-facing when their role is WAN, they are the SD-WAN zone virtual-wan-link, or, as here, when " + noneWAN + " and the default route leads out of them."
	}
	r.Notes = append([]string{
		what,
		"Shadow checks compare object names, \"all\" and \"ALL\"; overlaps between different address objects are not checked.",
		counts,
	}, r.Notes...)
	if r.Admins = in.Admins; in.FromBackup && r.Admins == nil {
		r.Notes = append(r.Notes, "The backup says nothing about the admins of the FortiGate. That is normal for the backup of a single VDOM, because they belong to the whole FortiGate.")
	}
	listed := openWords
	if inferred != "" {
		name := checks.Name(inferred)
		says := "The interface " + name + " counts as the internet although it does not have the role WAN: the default route leads out of it (inferred)."
		if roleLeftOut {
			says = "The FortiGate left out the role of " + name + ". It counts as the internet because the default route leads out of it (inferred)."
		}
		r.Notes = append(r.Notes, says+" Another line to the internet is not found this way. Give each one the role WAN on the FortiGate.")
		listed.Scope = "Only " + name + " and SD-WAN count, because " + noneWAN + " and the default route leads out of " + name + " (inferred). The firewall itself is not in the list, so not its admin access and not its VPN."
		for i, f := range r.Findings {
			if slices.Contains(needInternet, f.ID) {
				r.Findings[i].Detail += " " + says
			}
		}
	}
	if note := in.otherVDOMs(); note != "" {
		r.Notes = append(r.Notes, note)
	}
	if len(zones) > 0 {
		slices.Sort(zones)
		r.Notes = append(r.Notes, "Zones with such an interface count too: "+strings.Join(checks.Names(zones), ", ")+".")
	}
	noPolicies := "The FortiGate sent no policies at all"
	if in.FromBackup {
		noPolicies = "The backup holds no policies"
	}
	if len(in.Policies) == 0 {
		r.gap(noPolicies+".", slices.DeleteFunc(slices.Clone(Checks.Checks), func(c *checks.Check) bool { return slices.Contains(ofDevice, c) })...)
	}
	if in.ZonesUnread != nil || in.SDWANUnread != nil {
		which := unreadZones(in.ZonesUnread, in.SDWANUnread)
		if !noRole { // then these checks are not done at all, which is said below
			r.gap("The "+which+" could not be read. Policies that name one are not covered.", allowsAllOutbound, opensService, notInspected, unprotected)
		}
		r.Notes = append(r.Notes, "The "+which+" could not be read. If a policy names one with an interface to the internet, findings about it can be missing, "+
			"and an outbound policy that allows everything can be rated too high. The reason: "+zonesReason(in.ZonesUnread, in.SDWANUnread)+".")
	}
	if in.AddressesUnread != nil || in.Addresses6Unread != nil {
		which, reason := unreadAddresses(in.AddressesUnread, in.Addresses6Unread)
		gap := "The " + which + " could not be read. Not judged: whether one with another name than \"all\" holds the whole internet."
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected} {
			r.alsoGap(gap, c)
		}
		if len(in.Policies) > 1 {
			r.alsoGap(gap+" A policy that names such a one can hide later ones.", neverApplies)
		}
		r.Notes = append(r.Notes, "The "+which+" could not be read. The reason: "+reason+".")
	}
	if v4.stopped || v6.stopped {
		const why = "There are too many names in the address groups to look at all of them. Not judged: whether every group holds the whole internet."
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected} {
			r.alsoGap(why, c)
		}
		if len(in.Policies) > 1 {
			r.alsoGap(why+" A policy that names such a one can hide later ones.", neverApplies)
		}
		r.Notes = append(r.Notes, "There are too many names in the address groups to look at all of them. The review did not look into all of them, and the list of what was not checked names the policies that it can't judge because of that.")
	}
	if others := decidedElsewhere; others.names != nil {
		some := checks.Names(others.names)
		if others.more {
			some = append(some, "and others")
		}
		r.Notes = append(r.Notes, "Policies let these sources in: "+strings.Join(some, ", ")+". Which addresses they hold is decided outside of the address objects, such as in a list from the internet or of a country. The review took each for a few addresses.")
	}
	if in.ServicesUnread != nil {
		r.Notes = append(r.Notes, "The services could not be read, so of those open to the internet the review recognizes only some of FortiOS's own risky ones by name, such as RDP and SSH. The reason: "+in.ServicesUnread.Error()+".")
	}
	if in.SchedulesUnread != nil {
		r.Notes = append(r.Notes, "The schedules could not be read completely. A policy with a schedule that the relay doesn't know can be over, so the review doesn't judge it. The reason: "+in.SchedulesUnread.Error()+".")
	}
	if len(look.Endless) > 0 {
		r.alsoGap("Not judged: whether "+these("policy", look.Endless)+" ran out. The relay could not read clearly when the schedule or the policy ends.", switchedOff)
	}
	switch {
	case in.FromBackup:
		r.gap("A backup file has no hit counters.", neverUsed, longUnused)
	case in.Hits == nil:
		r.gap("The hit counters could not be read.", neverUsed, longUnused)
		note := "Hit counters could not be read completely, so unused policies were not checked."
		if in.HitsUnread != nil {
			note += " The reason: " + in.HitsUnread.Error() + "."
		}
		r.Notes = append(r.Notes, note)
	case look.NoCounter != nil:
		r.HitCountersRead = false
		which := these("policy", look.NoCounter)
		if len(look.NoCounter) > 5 {
			which = fmt.Sprintf("%d policies", len(look.NoCounter))
		}
		why := "The FortiGate sent no hit counter for " + which
		if numberless > 0 {
			why = fmt.Sprintf("The FortiGate sent hit counters without policyid: %d. So there is none for %s", numberless, which)
		}
		r.gap(why+".", neverUsed, longUnused)
		r.Notes = append(r.Notes, why+", so these were not checked for use.")
	}
	if look.TimesUnread != nil {
		for _, c := range Checks.Checks {
			if !slices.Contains(ofDevice, c) {
				r.alsoGap("Not judged: "+these("policy", look.TimesUnread)+". The relay could not read the schedule, so nobody can tell whether it is over.", c)
			}
		}
	}
	if len(otherAction) > 0 {
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, noLogging, notInspected, unprotected} {
			r.alsoGap("Not judged: "+these("policy", otherAction)+" with another action than accept and deny, such as ipsec, which sends traffic into a VPN.", c)
		}
	}
	if len(oneWayUnused) > 0 {
		for _, c := range []*checks.Check{neverUsed, longUnused} {
			r.alsoGap("Not judged: whether "+these("policy", oneWayUnused)+" with the action IPsec is still used. Before FortiOS 7.2.9, 7.4.5 and 7.6.1, the FortiGate does not count traffic that comes in through such a VPN.", c)
		}
	}
	if len(onlyBytes) > 0 {
		for _, c := range []*checks.Check{neverUsed, longUnused} {
			r.alsoGap("Not judged: whether "+these("policy", onlyBytes)+" is still used. The FortiGate counted traffic, but no new connection.", c)
		}
	}
	var timeless []string // policies with hits, but no time of the last one
	for _, i := range look.Unclear[longUnused] {
		if all[i].Hits != nil {
			timeless = append(timeless, all[i].Label)
		}
	}
	if timeless != nil {
		r.alsoGap("Not judged: "+these("policy", timeless)+". The hit counter there has hits, but no time of the last one.", longUnused)
	}
	if len(in.Policies) == 0 {
		note := noPolicies + ", so there was nothing to review."
		if !in.FromBackup {
			note += " If it has some, check what the API profile may read."
		}
		r.Notes = append(r.Notes, note)
	}
	if noRole {
		why, admin, step := "No interface has the role WAN", "It did not check admin access from the internet. ", "Set the role of the interfaces that face the internet to WAN on the FortiGate and run the review again."
		switch {
		case in.InterfacesUnread:
			why, step = "The API admin's profile may not read the interfaces", "Give it read access to Network under System > Admin Profiles and run the review again."
		case len(in.Interfaces) == 0:
			why, step = "The FortiGate sent no interfaces at all", "Check what the API profile may read and run the review again."
		case unsure:
			why, admin, step = "The FortiGate left out roles or names of interfaces, and no other one has the role WAN", "", "Look the roles up on the FortiGate."
		}
		for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
			r.alsoGap(why+".", c)
		}
		if admin != "" { // else each interface without a role is named below
			r.gap(why+".", adminFromInternet)
		}
		r.Notes = append(r.Notes, why+", so the review doesn't know which ones face the internet. "+admin+
			"Findings about services open to the internet and about internet traffic that is not inspected can be missing, "+
			"and an outbound policy that allows everything can be rated too high. "+step)
		if in.DefaultRouteUnused != nil {
			r.Notes = append(r.Notes, "The default route doesn't show which interface faces the internet either. The reason: "+in.DefaultRouteUnused.Error()+".")
		}
	}
	if look.PortsUnread { // after the reasons why a check was not done at all
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound} {
			r.alsoGap("Not judged: whether services with other names than ALL open every port in a policy. The services could not be read.", c)
		}
	}
	for _, c := range Checks.Checks {
		var all []string
		for _, what := range slices.Sorted(maps.Keys(look.Left[c])) {
			all = append(all, these(what, look.Left[c][what]))
		}
		if all != nil {
			r.alsoGap("The FortiGate left out: "+strings.Join(all, "; ")+". Without it this can't be checked there.", c)
		}
	}
	const ask = ". A public address or PPPoE often means a line to the internet, but the role WAN is missing. If it is one, give the interface this role on the FortiGate and run the review again."
	if seemOutside != nil {
		for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
			r.alsoGap("Not judged: "+these("interface", seemOutside)+ask, c)
		}
	}
	if all := append(seemOutside, membersOutside...); all != nil { // for this check the SD-WAN zone doesn't count
		r.alsoGap("Not judged: "+these("interface", all)+ask, adminFromInternet)
	}
	if len(newWord) > 0 {
		r.alsoGap("Not judged: whether anything is logged in "+these("policy", newWord)+". The FortiGate gives the logging there with a word that the relay doesn't know. Look at it on the FortiGate.", noLogging)
	}
	if len(newAccess) > 0 {
		r.alsoGap("Not judged: a part of the admin access of "+these("interface", newAccess)+". The relay doesn't know one of the words there. Look at it on the FortiGate.", adminFromInternet)
	}
	if len(accessUnread) > 0 {
		r.alsoGap("Not judged: "+these("interface", accessUnread)+". The list of admin access there is too long to read, or doesn't look like one. Look at it on the FortiGate.", adminFromInternet)
	}
	if look.NoSide != nil {
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound} {
			r.alsoGap("Not judged: "+these("policy", look.NoSide)+". Each allows everything, but the FortiGate left out the role of an interface, or the name of an interface or a zone. So nobody can tell whether it leads to the internet (FGT-002) or not (FGT-001).", c)
		}
	}
	if look.SomeNoSide != nil {
		r.alsoGap("Not judged: "+these("policy", look.SomeNoSide)+". Each allows every port to every destination, but the FortiGate left out the role of an interface, or the name of an interface or a zone. So nobody can tell whether it leads to the internet.", allowsAllOutbound)
	}
	for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected} {
		if l := limited[c]; l != nil {
			r.alsoGap("Not judged: "+these("policy", l)+". How open it is depends on more than the names in its lists: see users, negated, internet services and other_limits in the list of policies, and the address objects.", c)
		}
	}
	if len(look.MayHide) > 0 {
		var l []string
		for _, k := range look.MayHide {
			l = append(l, all[k].Label)
		}
		hide := " hides"
		if len(l) > 1 {
			hide = " hide"
		}
		r.alsoGap("Not judged: whether "+these("policy", l)+hide+" later ones. The names don't tell, or it may apply only under a further condition or until a date: see users, negated, internet services, other_limits and expires in the list of policies, and the address objects.", neverApplies)
	}
	if in.Hits != nil {
		r.Notes = append(r.Notes, "Hit counters start again after a reboot, so \"no hits\" is only meaningful on a device that has run for a while.")
	}
	if len(serverOnly) > 0 {
		r.Notes = append(r.Notes, "In "+these("policy", serverOnly)+" the security profiles see which server encrypted traffic goes to, but not what is inside. That is what certificate-inspection does. To look inside takes deep-inspection, and the FortiGate's certificate on every computer behind it.")
	}
	if l := groups[noLogging]; l != nil {
		r.alsoGap("Not judged: whether anything is logged in "+these("policy", l)+". Only security events are, and those come from the security profiles in the profile group. The relay does not read which ones are in there.", noLogging)
	}
	if l := groups[notInspected]; l != nil {
		r.alsoGap("Not judged: whether internet traffic is inspected in "+these("policy", l)+". The relay does not read which security profiles are in the profile group, and which one for encrypted traffic.", notInspected)
	}
	if l := groups[unprotected]; l != nil {
		r.alsoGap("Not judged: whether something protects the servers behind "+these("policy", l)+" against attacks. The relay does not read which security profiles are in the profile group.", unprotected)
	}
	if unclearIn != nil {
		r.alsoGap("Not judged: "+these("policy", unclearIn)+". No protection against attacks is chosen there, but the FortiGate left out the role of an interface, or the name of an interface or a zone. So nobody can tell whether it leads from the internet to a server.", unprotected)
	}
	if unknownIn != nil {
		why := "The relay cannot tell all that these services let through."
		if in.Services == nil {
			why = "The services could not be read."
		}
		r.alsoGap("Not judged: whether a server is open to the internet in "+these("policy", unknownIn)+". "+why, unprotected)
	}
	if len(look.Unresolved) > 0 {
		why := "The relay cannot tell all that these services let through."
		if in.Services == nil {
			why = "The services could not be read."
		}
		r.alsoGap("Not judged: which ports are open to the internet in "+these("policy", look.Unresolved)+". "+why, opensService)
	}
	if len(unread) > 0 {
		r.alsoGap("Not judged: whether encrypted traffic is inspected in "+these("policy", unread)+". The relay does not read what is set in there.", notInspected)
	}
	open, err := in.openToInternet(ctx, all, look, services, outside, inside)
	if err != nil {
		return nil, err
	}
	r.OpenList = open.List(ctx, listed, checks.GapsOf(r.NotChecked, func(g Gap) string { return g.ID }, opensService))
	for i, f := range r.Findings {
		r.Findings[i].Object, r.Findings[i].Title, r.Findings[i].Detail = checks.Sentence(ctx, f.Object), checks.Sentence(ctx, f.Title), checks.Sentence(ctx, f.Detail)
	}
	for i, g := range r.NotChecked {
		r.NotChecked[i].Reason = checks.Sentence(ctx, g.Reason)
	}
	for i, n := range r.Notes {
		r.Notes[i] = checks.Sentence(ctx, n)
	}
	if err := ctx.Err(); err != nil { // sentences are missing then
		return nil, err
	}
	missing := make([]string, len(r.NotChecked))
	for i, g := range r.NotChecked {
		missing[i] = g.Title
	}
	if in.ServicesUnread != nil {
		missing = append(missing, "the list of services")
	}
	if in.SchedulesUnread != nil {
		missing = append(missing, "some schedules")
	}
	if in.VDOM == "" && in.otherVDOMs() != "" { // else somebody chose this one, and each other one is a device of its own
		missing = append(missing, "the other virtual domains")
	}
	found := make([]checks.Finding, len(r.Findings))
	for i, f := range r.Findings {
		found[i] = f.Finding
	}
	r.Summary = checks.SummaryWithSkipped(r.Checks, missing, found, len(r.NotChecked))
	return r, nil
}

// shownPlaces is how many addresses a finding names.
const shownPlaces = 3

// addressesOf says which addresses the destinations of a rule have on which it lets the internet in to these services. It
// starts with a space. Most servers are behind a virtual IP, which the review doesn't read, so it says where that is.
func (in ReviewInput) addressesOf(rule *rules.Rule, services []rules.Service) string {
	var known, others []string
	for i, objects := range []map[string]AddressObject{in.Addresses, in.Addresses6} { // the paths have the same order
		one := *rule
		one.Paths = rule.Paths[i : i+1]
		to := one.Paths[0].To
		if open, _, _ := one.LetsIn(services); open != yes || to.All || to.Not || to.Makers || objects == nil {
			continue
		}
		_, nameless := objects[""] // it can be any of those that are missing
		for _, name := range to.Names {
			o, there := objects[name]
			switch {
			case name == "none": // FortiOS's own, and nothing is behind it
			case !there && !nameless:
				others = append(others, checks.Name(name))
			case there && !o.unclear && len(o.ranges) == 1:
				address := o.ranges[0].From.String()
				if last := o.ranges[0].To; last != o.ranges[0].From {
					address += " to " + last.String()
				}
				known = append(known, checks.Name(name)+" is "+address)
			}
		}
	}
	says := func(list []string, end string) string {
		if len(list) == 0 {
			return ""
		}
		if more := len(list) - shownPlaces; more > 0 {
			list = append(list[:shownPlaces:shownPlaces], fmt.Sprintf("and %d more", more))
		}
		return " " + strings.Join(list, ", ") + end
	}
	return says(known, ".") + says(others, ": no address object, most likely a virtual IP. The address inside is on the FortiGate under Virtual IPs, and in list_nat_rules.")
}

// unscheduled reports whether a policy has a schedule that could not be read.
func (in ReviewInput) unscheduled(p Policy) bool {
	_, read := in.ScheduleEnds[p.Schedule]
	return in.SchedulesUnread != nil && p.Schedule != "" && p.Schedule != "always" && !read
}

// ending says when a policy stops by itself: why it is over already, or when that will be, or that
// this is not clear.
func (in ReviewInput) ending(p Policy, now time.Time) (over, later string, unclear bool) {
	const day = "2 Jan 2006 15:04 UTC"
	unclear = p.missing([]string{"schedule", "policy-expiry"})
	if p.Schedule != "" && p.Schedule != "always" {
		end, ends := in.ScheduleEnds[p.Schedule]
		_, nameless := in.ScheduleEnds[""]
		later = " It applies only during its schedule, " + checks.Name(p.Schedule)
		switch {
		case ends && !end.IsZero() && end.Before(now):
			return "Its schedule " + checks.Name(p.Schedule) + " ended on " + end.Format(day) + ".", "", false
		case ends && !end.IsZero():
			later += ", which ends on " + end.Format(day)
		case ends || nameless:
			unclear = true
		}
		later += "."
	}
	switch {
	case p.Expires == "":
	case p.ends.IsZero():
		unclear = true
	case p.ends.Before(now):
		return "Its end date was " + p.ends.Format(day) + ".", "", false
	default:
		later += " Its end date is " + p.ends.Format(day) + "."
	}
	return "", later, unclear
}

// whomFields say who may go where with a policy.
var whomFields = slices.Concat(policyLists, matchFields, LimitFields(""))

// utmFields say whether a policy has a security profile.
var utmFields = append([]string{"utm-status", "profile-type", "profile-group"}, profileFields[:4]...)

// neverEncrypted are services of FortiOS whose traffic is always readable.
var neverEncrypted = map[string]bool{"HTTP": true, "DNS": true, "PING": true, "ALL_ICMP": true, "TRACEROUTE": true, "NTP": true, "SYSLOG": true, "FTP": true, "TFTP": true, "TELNET": true, "DHCP": true}

// readable reports whether the policy lets only services through that are never encrypted. An internet
// service as the destination has ports of its own, which nobody knows here.
func (p Policy) readable() bool {
	return len(p.InternetServices)+len(p.to6) == 0 && len(p.Services) > 0 && !p.negates("service") &&
		!slices.ContainsFunc(p.Services, func(n string) bool { return !neverEncrypted[n] })
}

// neededFields are the fields without which a check of the policies' own settings would guess.
var neededFields = map[*checks.Check][]string{
	unprotected:  append(slices.Clone(whomFields), "utm-status"),
	notInspected: {"action", "srcintf", "dstintf", "utm-status"},
}

func (p Policy) missing(fields []string) bool { return p.firstMissing(fields) != "" }

// firstMissing is the first of the fields that the FortiGate left out.
func (p Policy) firstMissing(fields []string) string {
	for _, f := range p.NotSent {
		if slices.Contains(fields, f) {
			return f
		}
	}
	return ""
}

// these names all of the policies or interfaces, and policies only by their numbers when there
// are many. what ends with one of the two words.
func these(what string, labels []string) string {
	if len(labels) > 1 {
		if s, ok := strings.CutSuffix(what, "policy"); ok {
			what = s + "policie"
		}
		what += "s"
	}
	if len(labels) <= 5 {
		return what + " " + strings.Join(labels, ", ")
	}
	var numbers []string
	for _, l := range labels {
		rest := checks.NoNames(l)
		n, _, _ := strings.Cut(rest, " with") // a label can say what the policy has: "1 (Out) with office"
		if strings.HasPrefix(rest, "with ") { // an interface has nothing but its name
			n = strings.TrimSuffix(l, " "+rest)
		}
		numbers = append(numbers, cmp.Or(strings.TrimSpace(n), l))
	}
	return what + " " + strings.Join(numbers, ", ")
}

// wayOut is where policies lead that allow every port to the internet for some sources, not all.
// There can be one for each network, so the review reports them together.
type wayOut struct {
	to     []string // the interfaces
	ids    []int    // the numbers of the policies, without those that the FortiGate left out
	labels []string // the first five policies
	count  int
	notes  string
}

func (w *wayOut) add(p Policy, label, when string) {
	w.count++
	if !slices.Contains(p.NotSent, "policyid") {
		w.ids = append(w.ids, p.ID)
	}
	if len(w.labels) < 5 {
		w.labels = append(w.labels, label)
		if when != "" {
			w.notes += " Policy " + label + ":" + when
		}
	}
}

func (w *wayOut) finding() Finding {
	names := checks.Names(w.to)
	object, to := "policies to "+strings.Join(names, ","), strings.Join(names, ", ") // accepted findings go by the object, so it keeps its form
	if more := len(names) - 3; more > 0 {
		to = fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), more)
	}
	if len(w.to) == 1 && w.to[0] == "any" {
		to = "any interface"
	}
	title, list := fmt.Sprintf("%d policies for certain sources allow every port to the internet through ", w.count), "They are policies "
	if w.count == 1 {
		title, list = "One policy for certain sources allows every port to the internet through ", "It is policy "
	}
	list += strings.Join(w.labels, ", ")
	if more := w.count - len(w.labels); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	list += "."
	if n := w.count - len(w.ids); n > 0 {
		list += fmt.Sprintf(" The FortiGate left out the numbers of %d.", n)
	}
	c := allowsAllOutbound
	return Finding{Finding: c.Found(object, title+to,
		"Destination all, and every service or at least every TCP and UDP port, but only for certain sources. "+list+w.notes),
		Rule: ruleNames[c.ID], Policies: w.ids, Recommendation: c.Fix, partly: len(w.ids) < w.count}
}

// policyLabel is the number and the name of the policy at this place.
func (in ReviewInput) policyLabel(i int) string {
	p := in.Policies[i]
	label := strconv.Itoa(p.ID)
	if slices.Contains(p.NotSent, "policyid") {
		label = fmt.Sprintf("at place %d of the list", i+1)
	}
	if p.Name != "" {
		label += " " + checks.Bracketed(p.Name)
	}
	return label
}

// otherVDOMs says that there are more than the one that was read, as far as the interfaces name them. The status doesn't
// count: it belongs to the whole device, and can name another one than that of the key.
func (in ReviewInput) otherVDOMs() string {
	if in.FromBackup {
		return ""
	}
	var all []string
	for _, i := range in.Interfaces {
		if i.VDOM != "" && !strings.HasPrefix(i.VDOM, "vsys_") { // FortiOS makes these for itself
			all = append(all, i.VDOM)
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	const more = "This FortiGate has more virtual domains (VDOMs), and each has rules of its own. The review read only one of them"
	read := cmp.Or(in.VDOM, in.readVDOM)
	if read == "" && len(all) > 1 {
		return more + "."
	}
	others := slices.DeleteFunc(all, func(name string) bool { return name == read })
	if read == "" || len(others) == 0 {
		return ""
	}
	return more + ", and not: " + strings.Join(checks.Names(others), ", ") + "."
}

// Markdown renders the report for people, for the command-line review.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Firewall review: %s\n\n", checks.InMarkdown(r.Device))
	switch {
	case r.Hostname != "":
		fmt.Fprintf(&b, "Device %s, firmware %s. ", checks.InMarkdown(r.Hostname), checks.InMarkdown(r.Firmware))
	case r.Firmware != "": // a backup of one VDOM may have no host name
		fmt.Fprintf(&b, "Firmware %s. ", checks.InMarkdown(r.Firmware))
	}
	fmt.Fprintf(&b, "Generated %s. %d policies", r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.PoliciesReviewed)
	if r.PoliciesEnabled != nil {
		fmt.Fprintf(&b, ", %d enabled", *r.PoliciesEnabled)
	}
	b.WriteString(".\n\n")
	if r.VersionNote != "" {
		fmt.Fprintf(&b, "**Read this first:** %s\n\n", r.VersionNote)
	}
	fmt.Fprintf(&b, "| High | Medium | Low | Info | Checks not run completely |\n|---|---|---|---|---|\n| %d | %d | %d | %d | %d |\n\n", r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"], len(r.NotChecked))
	b.WriteString(r.OpenList.Markdown())
	if len(r.Findings) == 0 {
		b.WriteString("No findings.")
		if len(r.NotChecked) > 0 {
			b.WriteString(" But some checks could not be done, see below.")
		}
		b.WriteString("\n\n")
	}
	reasons := map[string]string{}
	for _, c := range r.Checks {
		reasons[c.ID] = c.Reason
	}
	for _, f := range r.Findings {
		detail := checks.InMarkdown(f.Detail)
		if len(f.Policies) > 5 { // the detail names only the first ones
			detail += "\n\nAll of them: " + strings.Trim(strings.ReplaceAll(fmt.Sprint(f.Policies), " ", ", "), "[]") + "."
		}
		fmt.Fprintf(&b, "## [%s] %s (%s)\n\n%s\n\nWhy it matters: %s\n\nWhat to do: %s\n\n",
			strings.ToUpper(string(f.Severity)), checks.InMarkdown(f.Title), f.ID, detail, reasons[f.ID], f.Recommendation)
	}
	if r.Admins != nil {
		r.Admins.markdown(&b)
	}
	if len(r.NotChecked) > 0 {
		b.WriteString("## Not checked, or not completely\n\n")
		for _, g := range r.NotChecked {
			fmt.Fprintf(&b, "- %s (%s): %s\n", g.Title, g.ID, checks.InMarkdown(g.Reason))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Notes\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", checks.InMarkdown(n))
	}
	return b.String()
}

// unreadAddresses says which address objects could not be read, and why. Those for IPv4 and those for IPv6 are asked
// for separately, so there can be two reasons. The same one is said once.
func unreadAddresses(four, six error) (which, reason string) {
	switch {
	case six == nil:
		return "address objects for IPv4", four.Error()
	case four == nil:
		return "address objects for IPv6", six.Error()
	case strings.NewReplacer(PathAddresses6, PathAddresses, PathAddrGroups6, PathAddrGroups).Replace(six.Error()) == four.Error():
		return "address objects", four.Error()
	}
	return "address objects", four.Error() + ". The reason for those for IPv6: " + six.Error()
}

// zonesReason says why the zones could not be read. Those of SD-WAN are asked for separately, so
// there can be two reasons. The same one is said once.
func zonesReason(zones, sdwan error) string {
	if zones == nil || sdwan == nil {
		return cmp.Or(zones, sdwan).Error()
	}
	if strings.ReplaceAll(sdwan.Error(), PathSDWAN, PathZones) == zones.Error() {
		return zones.Error()
	}
	return zones.Error() + ". The reason for those of SD-WAN: " + sdwan.Error()
}

// actionName is the action of a policy for a text. In a damaged backup file anything can stand there.
func actionName(action string) string {
	if slices.Contains([]string{"accept", "deny", "ipsec"}, action) {
		return action
	}
	return unknownAction
}

// unknownAction stands for an action that the relay does not know.
const unknownAction = "another one"
