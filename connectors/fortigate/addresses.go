// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// AddressObject is what the review needs of an address object or a group: which addresses it holds.
type AddressObject struct {
	ranges   []rules.Range // of a subnet or a range, and none for a name or a country
	members  []string      // of a group
	excludes bool          // the group leaves some of its members out again, or may do so
	unclear  bool          // the FortiGate left something out, or the relay can't read it

	scattered float64 // how many addresses fit a wildcard with holes, such as 10.0.0.5 255.0.0.255
	elsewhere bool    // something outside of the object decides which addresses it holds
	few       bool    // it holds a few addresses that nobody can name here, such as those of a DNS name

	exact   []string // what else decides which addresses it holds, such as the DNS name or the country
	leftOut []string // the members that a group leaves out again
	hazy    bool     // the relay can't say everything that decides it, so a change could stay unseen
}

// exactFields are the fields behind the kinds of objects that have no range. The kinds that aren't
// here get their addresses from somewhere else.
var exactFields = map[string][]string{"wildcard": {"wildcard"}, "fqdn": {"fqdn"}, "wildcard-fqdn": {"wildcard-fqdn"}, "geography": {"country"},
	"mac": {"macaddr"}, "interface-subnet": {"interface", "subnet"}}

// AddressObjects returns the address objects and groups for IPv4, or for IPv6 with six. Those that the
// FortiGate sent without their name are under "".
func (c *Client) AddressObjects(ctx context.Context, six bool) (map[string]AddressObject, error) {
	path, groupPath, subnet, plain := PathAddresses, PathAddrGroups, "subnet", "ipmask"
	if six {
		path, groupPath, subnet, plain = PathAddresses6, PathAddrGroups6, "ip6", "ipprefix"
	}
	var raw []entry[struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Subnet   string `json:"subnet"`
		IP6      string `json:"ip6"`
		StartIP  string `json:"start-ip"`
		EndIP    string `json:"end-ip"`
		Wildcard string `json:"wildcard"`
	}]
	if _, err := c.get(ctx, path, &raw); err != nil {
		return nil, err
	}
	var groups []entry[struct {
		Name    string    `json:"name"`
		Member  []nameRef `json:"member"`
		Exclude string    `json:"exclude"`
		LeftOut []nameRef `json:"exclude-member"`
	}]
	answer, err := c.get(ctx, groupPath, &groups)
	if err != nil {
		return nil, err
	}
	// Groups for IPv6 can leave members out only from FortiOS 7.4 on, so an older one doesn't send the field.
	m := versionText.FindStringSubmatch(string(answer.Version))
	never := six && m != nil && older(m[1], "7.4")
	if len(raw) == 0 {
		return nil, c.noAddresses(path)
	}
	out := make(map[string]AddressObject, len(raw))
	for _, e := range raw {
		o, r, ok := AddressObject{}, rules.Range{}, true
		switch e.raw.Type {
		case plain:
			r, ok = prefixRange(e.raw.Subnet + e.raw.IP6)
			ok = ok && e.notSent(subnet) == nil
			if ok && filledIn[e.raw.Name] && rules.EveryAddress([]rules.Range{r}) {
				ok = false
			}
		case "iprange":
			from, err1 := netip.ParseAddr(e.raw.StartIP)
			to, err2 := netip.ParseAddr(e.raw.EndIP)
			r, ok = rules.Range{From: from, To: to}, err1 == nil && err2 == nil && from.BitLen() == to.BitLen() && !to.Less(from)
		case "wildcard":
			if r, ok = prefixRange(e.raw.Wildcard); !ok {
				o.scattered, ok = wildcard(e.raw.Wildcard)
			}
		case "fqdn", "wildcard-fqdn", "mac", "interface-subnet":
			o.few = true
		case "dynamic", "geography", "sdn", "route-tag", "template":
			o.elsewhere = true
		default: // a kind that the relay doesn't know, or the FortiGate left it out
			ok = false
		}
		ok = ok && (!r.From.IsValid() || r.From.Is6() == six)
		o.unclear = !ok || e.raw.Name == ""
		for _, f := range exactFields[e.raw.Type] {
			o.exact = append(o.exact, fmt.Sprint(e.all[f]))
			o.hazy = o.hazy || e.lacks(f, f) != nil // of a list, such as macaddr, each entry has its value under the same name
		}
		o.hazy = o.hazy || e.raw.Type != plain && e.raw.Type != "iprange" && o.exact == nil
		if ok && r.From.IsValid() {
			o.ranges = []rules.Range{r}
		}
		if holdsLess(ctx, path, e.all) {
			o.ranges, o.unclear = nil, true
		}
		out[e.raw.Name] = o
	}
	for _, g := range groups {
		excludes := g.raw.Exclude != "disable" && (!never || g.raw.Exclude != "") // without a clear answer it may
		o := AddressObject{members: names(g.raw.Member), excludes: excludes, unclear: g.without("member") != nil || g.raw.Name == ""}
		if excludes {
			o.leftOut, o.hazy = names(g.raw.LeftOut), g.raw.Exclude != "enable" || g.without("exclude-member") != nil
		}
		if holdsLess(ctx, groupPath, g.all) {
			o.excludes, o.unclear, o.hazy = true, true, true
		}
		out[g.raw.Name] = o
	}
	return out, nil
}

// filledIn are two objects that every FortiGate has. It sends 0.0.0.0/0 for them, as for "all". But
// it fills in the addresses of the Security Fabric's devices itself, and most likely those of its
// login page too. So nobody can tell from this value what they hold.
var filledIn = map[string]bool{"FABRIC_DEVICE": true, "FIREWALL_AUTH_PORTAL_ADDRESS": true}

// prefixRange reads "10.0.0.0 255.0.0.0" and "2001:db8::/32".
func prefixRange(text string) (rules.Range, bool) {
	p, err := netip.ParsePrefix(ipMaskToPrefix(text))
	if err != nil {
		return rules.Range{}, false
	}
	return rules.PrefixRange(p), true
}

// wildcard says how many IPv4 addresses "10.0.0.5 255.0.0.255" fits: each 0 in the mask can be both.
func wildcard(text string) (count float64, ok bool) {
	ip, mask, _ := strings.Cut(text, " ")
	a, err1 := netip.ParseAddr(ip)
	m, err2 := netip.ParseAddr(mask)
	if err1 != nil || err2 != nil || !a.Is4() || !m.Is4() {
		return 0, false
	}
	b := m.As4()
	return float64(uint64(1) << (32 - bits.OnesCount32(binary.BigEndian.Uint32(b[:])))), true
}

// addressBook answers what lists of names hold. It remembers each name and each list, because many
// policies can have the same large group.
type addressBook struct {
	six     bool
	objects map[string]AddressObject // nil when nobody read them
	names   map[string]summary
	lists   map[string]whole
	steps   int  // how many names it went through
	limit   int  // it stops looking into groups after that many
	stopped bool // from then on it can't tell what is in a name that it doesn't know yet
}

// maxSteps is how many names a review looks at in the groups, for IPv4 and for IPv6 each. That
// takes about two seconds. 5,000 policies that each have two groups of 20 of their own need 210,000.
const maxSteps = 2_000_000

// elsewhere are names whose addresses are decided outside of the objects, such as a list from the
// internet or the addresses of a country.
type elsewhere struct {
	names []string // the first ones
	more  bool
}

func (e *elsewhere) add(names ...string) {
	for _, n := range names {
		switch {
		case slices.Contains(e.names, n):
		case len(e.names) < 5:
			e.names = append(e.names, n)
		default:
			e.more = true
		}
	}
}

// summary is what the review needs of one name in most cases. size is at most what it holds.
type summary struct {
	size      float64
	unclear   bool
	elsewhere elsewhere
}

func newAddressBook(objects map[string]AddressObject, six bool, limit int) *addressBook {
	if limit == 0 {
		limit = maxSteps
	}
	return &addressBook{limit: limit, six: six, objects: objects, names: map[string]summary{}, lists: map[string]whole{}}
}

// whole says whether a list holds every address. "Can't tell" also means a large part of them, and
// then maybe says whether it can be all.
type whole struct {
	answer
	maybe bool
}

// holdsAll looks at the objects together. The names in others count as a few addresses. Once ctx is
// over the answer is of no use.
func (b *addressBook) holdsAll(ctx context.Context, list []string) (result whole, others elsewhere) {
	result.answer = no
	if b.objects == nil {
		return result, others
	}
	size, unclear := 0.0, false
	for _, name := range list {
		one, ok := b.names[name]
		if !ok {
			h := b.collect(ctx, []string{name})
			one = summary{h.size(b.six), h.unclear, h.elsewhere}
			b.names[name] = one
		}
		size, unclear = size+one.size, unclear || one.unclear
		others.add(one.elsewhere.names...)
		others.more = others.more || one.elsewhere.more
	}
	if unclear {
		result = whole{cantTell, true}
	}
	if size < rules.Many(b.six) { // so they don't hold everything together either
		return result, others
	}
	key := strings.Join(list, "\x00")
	known, ok := b.lists[key]
	if !ok {
		h := b.collect(ctx, list)
		known.answer = no
		switch {
		case rules.EveryAddress(h.sure):
			known.answer = yes
		case h.unclear, h.size(b.six) >= rules.Many(b.six):
			// Of a wildcard with holes only the number of addresses is known, so with one the sum decides.
			all := h.scattered > 0 && h.size(b.six) >= 2*rules.Many(false)
			known = whole{cantTell, h.unclear || all || rules.EveryAddress(slices.Concat(h.sure, h.atMost))}
		}
		b.lists[key] = known
	}
	return known, others
}

// held is what a list of names holds.
type held struct {
	sure      []rules.Range
	atMost    []rules.Range // of groups that leave something out again. Nobody works out here what is left.
	scattered float64       // how many addresses fit a wildcard with holes
	unclear   bool
	few       bool // see AddressObject
	elsewhere elsewhere
	names     map[string]bool // everything it went through, and whether it is in there for sure
}

// collect goes through the names and through everything in them, each at most twice: for sure, and
// as part of a group that leaves something out. So the order makes no difference, and a group can
// be inside itself. When the limit is reached, what it returns is unclear.
func (b *addressBook) collect(ctx context.Context, list []string) (h held) {
	type step struct {
		name         string
		sure, member bool
	}
	steps := make([]step, 0, len(list))
	for _, name := range list {
		steps = append(steps, step{name, true, false})
	}
	_, nameless := b.objects[""] // it can be any of those that are missing
	seen := map[string]bool{}    // true: for sure
	h.names = seen
	for i := 0; i < len(steps); i++ {
		if i%1000 == 0 && ctx.Err() != nil {
			h.unclear = true
			return h
		}
		if b.steps >= b.limit {
			b.stopped, h.unclear = true, true
			return h
		}
		b.steps++
		s := steps[i]
		before, again := seen[s.name]
		if again && (before || !s.sure) {
			continue
		}
		seen[s.name] = s.sure
		o, ok := b.objects[s.name]
		switch {
		case !ok && (nameless || s.member):
			h.unclear = true
		case !ok || o.elsewhere:
			h.elsewhere.add(s.name)
		}
		h.unclear, h.few = h.unclear || o.unclear, h.few || o.few
		if s.sure {
			h.sure = append(h.sure, o.ranges...)
		} else {
			h.atMost = append(h.atMost, o.ranges...)
		}
		if !again {
			h.scattered += o.scattered
		}
		for _, m := range o.members {
			steps = append(steps, step{m, s.sure && !o.excludes, true})
		}
	}
	return h
}

// extent says which addresses a list of a policy holds, for the look at what blocks others.
func (b *addressBook) extent(ctx context.Context, l rules.List) (e rules.Extent) {
	switch {
	case len(l.Names) == 0 || l.Not && l.All:
		return e
	case l.Makers: // nobody knows here which addresses these are
		return rules.Extent{Any: l.Not, Few: true}
	case l.All:
		return rules.Extent{Sure: []rules.Range{rules.Everywhere(b.six)}}
	case b.objects == nil:
		e.Any, e.Names = true, map[string]bool{}
		for _, n := range l.Names {
			e.Names[n] = !l.Not
		}
		return e
	}
	h := b.collect(ctx, l.Names)
	e = rules.Extent{Sure: h.sure, Most: h.atMost, Any: h.unclear || h.scattered >= rules.Many(false), Few: h.few || h.scattered > 0, Names: h.names}
	for name := range h.names {
		switch o, there := b.objects[name]; {
		case there && o.elsewhere && o.exact != nil:
			e.Places = append(e.Places, name)
		case there && o.elsewhere, !there && name != "none":
			e.Few = true
		}
	}
	if l.Not {
		return e.But(b.six)
	}
	return e
}

// size is how many addresses there are at most, and in IPv6 how many of the internet.
func (h held) size(six bool) float64 {
	return h.scattered + rules.Size(slices.Concat(h.sure, h.atMost), six)
}

// addressList is a list of a policy that holds address objects.
type addressList struct {
	field, what string
	six         bool
	of          func(*Policy) *[]string
}

var addressLists = []addressList{
	{"srcaddr", "sources", false, func(p *Policy) *[]string { return &p.Sources }},
	{"dstaddr", "destinations", false, func(p *Policy) *[]string { return &p.Destinations }},
	{"srcaddr6", "IPv6 sources", true, func(p *Policy) *[]string { return &p.Sources6 }},
	{"dstaddr6", "IPv6 destinations", true, func(p *Policy) *[]string { return &p.Destinations6 }},
}

// ownNames reports whether a list of the policies names other objects than FortiOS's "all" and
// "none".
func ownNames(policies []Policy, six bool) bool {
	return slices.ContainsFunc(policies, func(p Policy) bool {
		return slices.ContainsFunc(addressLists, func(l addressList) bool {
			return l.six == six && ownName(*l.of(&p))
		})
	})
}

// ownName is ownNames for one list.
func ownName(list []string) bool {
	return slices.ContainsFunc(list, func(n string) bool { return n != "all" && n != "none" })
}

// lookInside returns the policy with "all" for each list whose objects hold every address, and says
// so in inside. Lists that hold a large part are remembered as unclear. others are sources
// whose addresses are decided elsewhere.
func (p Policy) lookInside(ctx context.Context, v4, v6 *addressBook) (_ Policy, others elsewhere) {
	for _, l := range addressLists {
		list, book := l.of(&p), v4
		if l.six {
			book = v6
		}
		if len(*list) == 0 || slices.Contains(*list, "all") {
			continue
		}
		result, found := book.holdsAll(ctx, *list)
		// Nobody could read what is kept out, so it can be everything. FortiOS's own "none" needs no reading.
		if book.objects == nil && p.negates(l.field) && ownName(*list) {
			result = whole{cantTell, true}
		}
		// As a destination, such a name is mostly a virtual IP. In a negated list it is kept out.
		if strings.HasPrefix(l.field, "src") && !p.negates(l.field) {
			others.add(found.names...)
			others.more = others.more || found.more
		}
		switch result.answer {
		case yes:
			shown := checks.Names((*list)[:min(len(*list), 5)])
			if len(*list) > 5 {
				shown = append(shown, "…")
			}
			if !p.negates(l.field) { // then they are what the policy is not for
				p.inside += " Its " + l.what + " (" + strings.Join(shown, ", ") + ") hold every address."
			}
			*list = []string{"all"}
		case cantTell:
			// Everything but half of the addresses is open for sure.
			if !p.negates(l.field) || result.maybe {
				p.unclearLists = append(p.unclearLists, l.field)
			}
		}
	}
	return p, others
}

// noAddresses is the error for an empty list. A key without the right for the firewall gets one, without a mark.
func (c *Client) noAddresses(path string) error {
	return fmt.Errorf("FortiGate %s: GET %s: the FortiGate sent no address object at all, not even its own, so they could not be read; check that the API admin's profile may read Firewall", c.name, path)
}
