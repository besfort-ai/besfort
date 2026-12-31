// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
)

// looker finds what the checks looked at by its name or number.
type looker struct {
	ReviewInput
	ctx       context.Context // of the call
	places    map[int]int     // of the policies
	ifcs      map[string]Interface
	services  map[string]Service
	forwards  [2]map[string]NATRule // for IPv4 and IPv6
	remembers map[string]meaning    // by kind and name
}

// meaning is a short text for all that a name stands for. It is not ok when the relay can't say
// everything about it, so that a change could stay unseen.
type meaning struct {
	sum string
	ok  bool
}

// objects returns what says for each finding what it is about, with a fingerprint of what its check
// looked at. The one for a policy covers its settings and what the names in it stand for, never the
// name or the comment of the policy or a hit counter. When something is missing, or the relay can't
// say what a name stands for, there is none for the whole finding, so that nobody takes a part for
// the whole.
func (in ReviewInput) objects(ctx context.Context, fingerprint func(any) (string, error)) func(Finding) map[string]string {
	l := looker{in, ctx, map[int]int{}, map[string]Interface{}, map[string]Service{}, [2]map[string]NATRule{{}, {}}, map[string]meaning{}}
	for i, p := range in.Policies {
		l.places[p.ID] = i
	}
	for _, i := range in.Interfaces {
		l.ifcs[i.Name] = i
	}
	for _, s := range in.Services {
		l.services[s.Name] = s
	}
	for six, list := range in.Forwards {
		for _, r := range list {
			l.forwards[six][r.Name] = r
		}
	}
	return func(f Finding) map[string]string {
		looked, ok := l.finding(f)
		if !ok {
			return nil
		}
		return checks.Fingerprints(ctx, looked, func(object string, values any) (string, error) {
			return fingerprint([]any{f.ID, in.Device, object, values})
		})
	}
}

// finding is what the check looked at in each object of the finding. It is not ok when something is
// missing.
func (l looker) finding(f Finding) (looked map[string]any, ok bool) {
	where := ""
	if l.VDOM != "" {
		where = l.VDOM + "/"
	}
	looked = map[string]any{}
	switch f.ID {
	case noPasswordRules.ID: // it belongs to the whole device
		looked["setting password policy"] = l.PasswordPolicy
		return looked, true
	case adminFromInternet.ID:
		ifc, there := l.ifcs[f.Interface]
		second, known := []string{}, true
		for _, s := range ifc.SecondAddresses {
			if access := managing(s.AdminAccess); len(access) > 0 {
				second, known = append(second, s.Address+" "+strings.Join(access, " ")), known && s.Address != ""
			}
		}
		looked[where+"interface "+ifc.Name] = []any{ifc.Role, managing(ifc.AdminAccess), managing(ifc.AdminAccess6), sorted(second)}
		return looked, there && known && len(ifc.NotSent) == 0 && !ifc.accessUnread
	}
	ids := f.Policies
	if ids == nil && f.PolicyID != 0 {
		ids = []int{f.PolicyID}
	}
	if f.partly {
		return nil, false
	}
	for _, id := range ids {
		i, there := l.places[id]
		if !there {
			return nil, false
		}
		if looked[fmt.Sprintf("%spolicy %d", where, id)], ok = l.looked(f, i); !ok {
			return nil, false
		}
	}
	return looked, true
}

// managing are the services for admins among these, each once.
func managing(access []string) []string {
	return slices.Compact(sorted(slices.DeleteFunc(slices.Clone(access), func(a string) bool { return !slices.Contains(forAdmins, a) })))
}

// looked is what the check of this finding looked at in one policy. It is not ok when something of
// it is missing.
func (l looker) looked(f Finding, i int) (looked map[string]any, ok bool) {
	p := l.Policies[i]
	looked = map[string]any{"enabled": p.Enabled, "action": p.Action}
	profiles := func(p Policy) []any { return []any{sorted(p.profiles), p.ProfileGroup, p.NoProfileChosen} }
	switch f.ID {
	case switchedOff.ID:
		if p.Enabled { // it has run out
			looked["until"], ok = l.until(p)
		}
		return looked, len(p.NotSent) == 0 && (ok || !p.Enabled)
	case allowsAllOutbound.ID, noLogging.ID: // they can stay with security profiles, all logs or for certain traffic, says their advice
		looked["logging"], looked["profiles"] = p.Logging, profiles(p)
	case notInspected.ID:
		looked["ssl inspection"], looked["profiles"] = p.SSLInspection, profiles(p)
	case unprotected.ID:
		looked["profiles"] = profiles(p)
	case neverApplies.ID:
		if f.hiddenBy == 0 {
			return nil, false
		}
		earlier := l.Policies[f.hiddenBy-1]
		traffic, ok := l.traffic(earlier)
		// It does no harm when both do the same with the traffic, says the advice of this check.
		does := func(p Policy) []any { return []any{profiles(p), p.SSLInspection, p.Logging, p.NAT} }
		if looked["earlier"], looked["does"] = []any{earlier.ID, earlier.Action, does(earlier), traffic}, does(p); !ok {
			return nil, false
		}
	}
	looked["traffic"], ok = l.traffic(p)
	return looked, ok
}

// traffic is all in a policy that says which traffic it is for, with what the names in it stand for.
func (l looker) traffic(p Policy) (says map[string]any, ok bool) {
	until, known := l.until(p)
	means, ok := l.meanings(p)
	return map[string]any{
		"from": sorted(p.From), "to": sorted(p.To), "sources": sorted(p.Sources), "destinations": sorted(p.Destinations),
		"sources6": sorted(p.Sources6), "destinations6": sorted(p.Destinations6), "internet services": sorted(p.InternetServices),
		"source services": sorted(p.SourceServices), "services": sorted(p.Services), "users": sorted(p.who),
		"until": until, "negated": sorted(p.negatedLists), "limits": sorted(p.OtherLimits), "means": means,
	}, ok && known && len(p.NotSent) == 0 && !p.ownServices && !p.unsaid
}

// until is the time in which a policy applies. It is not known when its end or the times of its schedule
// can't be read, or when the schedule is one that comes again, because the relay doesn't read its days
// and hours.
func (l looker) until(p Policy) (out []string, known bool) {
	end := ""
	if !p.ends.IsZero() { // the moment, because the text can be in the time zone of the FortiGate
		end = strconv.FormatInt(p.ends.Unix(), 10)
	}
	out, known = []string{p.Schedule, end}, p.Expires == "" || end != ""
	if p.Schedule == "" || p.Schedule == "always" {
		return out, known
	}
	times := l.scheduleTimes[p.Schedule]
	return append(out, times...), known && l.SchedulesUnread == nil && times != nil
}

// meanings are what the names in a policy stand for: where its interfaces lead to, and what is in
// its addresses, virtual IPs and services.
func (l looker) meanings(p Policy) (out map[string]string, ok bool) {
	if l.InterfacesUnread || l.ZonesUnread != nil || l.SDWANUnread != nil || l.ServicesUnread != nil {
		return nil, false
	}
	out, ok = map[string]string{}, true
	add := func(kind string, of func(string) meaning, lists ...[]string) {
		for _, n := range slices.Concat(lists...) {
			m := of(n)
			out[kind+" "+n], ok = m.sum, ok && m.ok
		}
	}
	add("interface", l.port, p.From, p.To)
	add("address", func(n string) meaning { return l.address(n, 0) }, p.Sources, p.Destinations)
	add("address6", func(n string) meaning { return l.address(n, 1) }, p.Sources6, p.Destinations6)
	add("service", l.service, p.Services)
	return out, ok
}

// once remembers what a name stands for, because many policies can have the same large group. A name
// that is asked for while it is worked out holds itself, and then nobody knows what it is.
func (l looker) once(key string, of func() (says any, ok bool)) meaning {
	if l.ctx.Err() != nil {
		return meaning{}
	}
	if m, there := l.remembers[key]; there {
		return m
	}
	l.remembers[key] = meaning{}
	says, ok := of()
	raw, err := json.Marshal(says)
	if err != nil || !ok {
		return meaning{}
	}
	sum := sha256.Sum256(raw)
	m := meaning{hex.EncodeToString(sum[:]), true}
	l.remembers[key] = m
	return m
}

// all is what each of the names stands for. It is not ok when that isn't known for one of them.
func all(names []string, of func(string) meaning) (out map[string]string, ok bool) {
	out, ok = map[string]string{}, true
	for _, n := range names {
		m := of(n)
		out[n], ok = m.sum, ok && m.ok
	}
	return out, ok
}

// port is an interface or a zone.
func (l looker) port(name string) meaning {
	return l.once("interface "+name, func() (any, bool) {
		if name == "any" {
			return name, true
		}
		ports, zone := l.Zones[name]
		if !zone {
			ports = []string{name}
		} else if len(l.Zones[""]) > 0 { // interfaces of a zone that the FortiGate didn't name: it can be this one
			return nil, false
		}
		roles := map[string]string{}
		for _, port := range ports {
			ifc, there := l.ifcs[port]
			if !there || port == "" || slices.Contains(ifc.NotSent, "role") {
				return nil, false
			}
			roles[port] = ifc.Role
		}
		return []any{zone, roles}, true
	})
}

// address is an address object, a group of them, a virtual IP or a group of those. six is 1 for IPv6.
func (l looker) address(name string, six int) meaning {
	return l.once(fmt.Sprintf("address %d %s", six, name), func() (any, bool) {
		if name == "all" || name == "none" { // FortiOS's own, which the relay doesn't always read
			return name, true
		}
		of := func(n string) meaning { return l.address(n, six) }
		if o, there := [2]map[string]AddressObject{l.Addresses, l.Addresses6}[six][name]; there {
			var ranges []string
			for _, r := range o.ranges {
				ranges = append(ranges, r.From.String()+"-"+r.To.String())
			}
			members, ok := all(o.members, of)
			without, known := all(o.leftOut, of)
			return []any{ranges, o.exact, members, o.excludes, without}, ok && known && !o.unclear && !o.hazy
		}
		r, there := l.forwards[six][name]
		if !there || l.AddressesUnread != nil || l.Addresses6Unread != nil || l.ForwardsUnread != nil || len(r.NotSent) > 0 || r.odd || r.Type == "access-proxy" { // the servers behind that one stand in another place
			return nil, false
		}
		inner, ok := all(r.Members, of)
		services, known := all(r.Services, l.service)
		// A virtual IP can name address objects too, such as one with a DNS name.
		named, found := all(r.objects, of)
		r.Name, r.Comment, r.Members = "", "", nil
		return []any{r, inner, services, named, r.clients}, ok && known && found && !slices.Contains(r.clients, "")
	})
}

// service is a service or a group of them.
func (l looker) service(name string) meaning {
	return l.once("service "+name, func() (any, bool) {
		s, there := l.services[name]
		members, ok := all(s.Members, l.service)
		ports := func(text string) []string { return sorted(strings.Fields(text)) }
		protocol := s.Protocol
		if protocol == "TCP/UDP/UDP-Lite/SCTP" { // the longer name of FortiOS 7.6 for the same
			protocol = "TCP/UDP/SCTP"
		}
		return []any{s.Kind, protocol, s.Number, s.ICMPType, s.ICMPCode, ports(s.TCP), ports(s.UDP), ports(s.SCTP), ports(s.UDPLite), sorted(s.OnlyTo), members},
			there && ok && len(s.NotSent) == 0 && !s.ByApp // the relay doesn't read which applications
	})
}

// unknownPlaces are the destinations of the policies that are no address objects. They can be
// virtual IPs.
func unknownPlaces(policies []Policy, six bool, known map[string]AddressObject) bool {
	return slices.ContainsFunc(policies, func(p Policy) bool {
		return slices.ContainsFunc(map[bool][]string{false: p.Destinations, true: p.Destinations6}[six], func(n string) bool {
			_, there := known[n]
			return !there && n != "all" && n != "none"
		})
	})
}

// WithoutObjects is the same page without them, for when it gets too large.
func (p *ReviewPage) WithoutObjects() any {
	part, report := *p, *p.Report
	report.Findings = slices.Clone(report.Findings)
	for i := range report.Findings {
		report.Findings[i].Objects = nil
	}
	part.Report = &report
	return &part
}

// sorted is the same list for the same names in another order.
func sorted(names []string) []string { return slices.Sorted(slices.Values(names)) }
