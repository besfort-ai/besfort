// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/change"
)

// What a rule names besides its interfaces, in the words of the relay.
const (
	addressObject = "address"
	addressGroup  = "address_group"
	serviceObject = "service"
	serviceGroup  = "service_group"
)

// paths say where FortiOS keeps each kind.
var paths = map[string]string{
	change.RuleObject: "/api/v2/cmdb/firewall/policy",
	addressObject:     "/api/v2/cmdb/firewall/address",
	addressGroup:      "/api/v2/cmdb/firewall/addrgrp",
	serviceObject:     "/api/v2/cmdb/firewall.service/custom",
	serviceGroup:      "/api/v2/cmdb/firewall.service/group",
}

// The lists of objects come with what FortiOS knows about each entry. Only the number of its uses stays.
const (
	withCount = "with_meta"
	counted   = "q_ref"
)

var aboutEntry = strings.Fields(`q_class q_global_entry q_mkey_type q_name q_no_edit q_no_rename q_path q_static q_type`)

// Path says where FortiOS keeps the objects of one kind.
func Path(object string) string { return paths[object] }

// uses are the lists that can name an object of one kind: the kind they are in, and their fields.
var uses = map[string]map[string][]string{
	addressObject: {change.RuleObject: {"srcaddr", "dstaddr"}, addressGroup: {"member", "exclude-member"}},
	serviceObject: {change.RuleObject: {"service"}, serviceGroup: {"member"}},
}

// family is the kind whose names an object shares: a rule names an address and a group of them in the same field.
func family(object string) string {
	switch object {
	case addressGroup:
		return addressObject
	case serviceGroup:
		return serviceObject
	}
	return object
}

// object is a line of the table besides the rules.
func object(right string, fields map[string]change.Field) change.Object {
	fields[change.Comment] = change.Field{Name: "comment", Is: change.Words, Effect: func(_, _ []string) string { return noTraffic }}
	return change.Object{
		Actions: []string{change.Add, change.Edit, change.Delete}, Right: right, Fields: fields,
		Given: []string{"uuid", "uuid-idx", "q_origin_key"}, Again: true,
		Effects: map[string]string{
			change.Add:    "No traffic changes until a rule uses it",
			change.Delete: "No rule and no group uses it, so no traffic changes",
			change.Return: "It comes back as it was. No traffic changes until a rule uses it",
		},
	}
}

func reaches(_, _ []string) string {
	return "THIS CHANGES TRAFFIC of every rule that uses it, also through a group. Without such a rule, no traffic changes"
}

func members(kind string) map[string]change.Field {
	return map[string]change.Field{"members": {Name: "member", Is: change.Names, Of: []string{kind}, Needed: true, Effect: reaches}}
}

// network turns the address and mask of FortiOS into the words of the relay. One address stands alone.
func network(v string) ([]string, bool) {
	ip, mask, ok := strings.Cut(v, " ")
	a, err := netip.ParseAddr(ip)
	m, err2 := netip.ParseAddr(mask)
	if !ok || err != nil || err2 != nil || !a.Is4() || !m.Is4() {
		return nil, false
	}
	for bits := range 33 {
		if maskOf(bits) != m.String() {
			continue
		}
		p := netip.PrefixFrom(a, bits)
		if p != p.Masked() {
			return nil, false
		}
		if bits == 32 {
			return []string{a.String()}, true
		}
		return []string{p.String()}, true
	}
	return nil, false
}

func maskOf(bits int) string {
	m := ^uint32(0) << (32 - bits)
	if bits == 0 {
		m = 0
	}
	return netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}).String()
}

// subnet is a network as FortiOS writes it.
func subnet(all []string) (string, error) {
	if len(all) != 1 {
		return "", errors.New("an address of a FortiGate is one address or one network")
	}
	if a, err := netip.ParseAddr(all[0]); err == nil && a.Is4() {
		return a.String() + " " + maskOf(32), nil
	}
	p, err := netip.ParsePrefix(all[0])
	if err != nil || !p.Addr().Is4() || p.Bits() == 32 || p != p.Masked() {
		return "", errors.New("write one IPv4 address such as 192.0.2.7, or a network such as 192.0.2.0/24")
	}
	return p.Addr().String() + " " + maskOf(p.Bits()), nil
}

// portsIn reads the ports of a service. One that also names source ports has another form, and the relay leaves it alone.
func portsIn(v string) ([]string, bool) {
	all := strings.Fields(v)
	for i, one := range all {
		if !change.IsPorts(one) || slices.Contains(all[:i], one) {
			return nil, false
		}
	}
	return all, true
}

// writable is how FortiOS marks the form that the relay can write. Others, such as an address with a name of the DNS, stay as they are.
var writable = map[string]map[string]any{
	addressObject: {"type": "ipmask"},
	addressGroup:  {"type": "default", "exclude": "disable"},
	serviceObject: {"protocol": "TCP/UDP/SCTP"},
}

const longestObject = 79 // characters of the name

// fitsObject refuses what FortiOS would take in another way than the person reads it. now are the lists before this step.
func (c *Client) fitsObject(ctx context.Context, s change.Step, now lists) error {
	builtIn := func(name string) bool {
		return slices.Contains(standard[family(s.Object)], name) || strings.HasPrefix(name, "FABRIC_DEVICE") || name == "FIREWALL_AUTH_PORTAL_ADDRESS"
	}
	if s.Action != change.Add && builtIn(s.ID) {
		return fmt.Errorf("this %s belongs to the FortiGate itself, so it stays", s.Object)
	}
	if s.Action == change.Delete {
		if by := now.usedBy(family(s.Object), s.ID); len(by) != 0 {
			return &change.InUseError{Object: s.Object, ID: s.ID, By: by}
		}
		return nil
	}
	after := map[string][]string{}
	for _, v := range s.Values {
		after[v.Field] = v.After
	}
	if s.Action == change.Add {
		if utf8.RuneCountInString(s.Name) > longestObject || strings.ContainsAny(s.Name, `<>()#"'/\?%&`) || strings.TrimSpace(s.Name) != s.Name {
			return fmt.Errorf("the name of a new %s has at most %d characters, and none of < > ( ) # \" ' / \\ ? %% &", s.Object, longestObject)
		}
		there, err := c.names(ctx, family(s.Object), now)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(there, func(one string) bool { return strings.EqualFold(one, s.Name) }) || builtIn(s.Name) {
			return errors.New("this name is taken already")
		}
	}
	if s.All != nil {
		return nil // it was like this before
	}
	if s.Action == change.Edit && slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field != change.Comment }) {
		is := now.one(s.Object, s.ID)
		for name, v := range writable[s.Object] {
			if is[name] != v {
				return fmt.Errorf("this %s has another form than the ones that the relay writes. Change it on the device", s.Object)
			}
		}
	}
	switch s.Object {
	case addressObject:
		if v, ok := after["network"]; ok {
			_, err := subnet(v)
			return err
		}
	case serviceObject:
		tcp, udp := after["tcp_ports"], after["udp_ports"]
		if s.Action == change.Edit {
			t, err := c.thing(s.Object, now.one(s.Object, s.ID))
			if err != nil {
				return err
			}
			for word, v := range map[string]*[]string{"tcp_ports": &tcp, "udp_ports": &udp} {
				if _, ok := after[word]; !ok {
					*v = t.Values[word]
				}
			}
		}
		if len(tcp)+len(udp) == 0 {
			return errors.New("a service needs a TCP or a UDP port")
		}
	default:
		there, err := c.names(ctx, family(s.Object), now)
		if err != nil {
			return err
		}
		self := s.ID
		if s.Action == change.Add {
			self = s.Name
		}
		for _, one := range after["members"] {
			if one == self {
				return errors.New("a group can't be a member of itself")
			}
			if !slices.Contains(there, one) {
				return fmt.Errorf("the relay found no %s with the name in the field members on this device", family(s.Object))
			}
		}
	}
	return nil
}

// lists are all objects that a check needs, by their kind, in the words of FortiOS.
type lists map[string][]map[string]any

// idOf is the number of a rule or the name of any other object.
func idOf(object string, o map[string]any) string {
	if object == change.RuleObject {
		return fmt.Sprint(o["policyid"])
	}
	name, _ := o["name"].(string)
	return name
}

func (l lists) at(object, id string) int {
	return slices.IndexFunc(l[object], func(o map[string]any) bool { return idOf(object, o) == id })
}

func (l lists) one(object, id string) map[string]any {
	if i := l.at(object, id); i >= 0 {
		return l[object][i]
	}
	return nil
}

// holders are the rules and groups that name an address or a service, each once.
func (l lists) holders(kind, name string) (all []string) {
	for _, in := range slices.Sorted(maps.Keys(uses[kind])) {
		for _, o := range l[in] {
			if slices.ContainsFunc(uses[kind][in], func(field string) bool {
				names, _ := namesIn(o[field])
				return slices.Contains(names, name)
			}) {
				all = append(all, in+" "+idOf(in, o))
			}
		}
	}
	return all
}

// usedBy says what uses an address or a service, one step up. The names of groups stay out.
func (l lists) usedBy(kind, name string) (all []string) {
	for _, one := range l.holders(kind, name) {
		if !strings.HasPrefix(one, change.RuleObject+" ") {
			one = "a group"
		}
		if !slices.Contains(all, one) {
			all = append(all, one)
		}
	}
	return all
}

// upFrom is the name of an object and those of all groups that hold it, also through other groups.
func (l lists) upFrom(kind, name string) (group string, names []string) {
	group = addressGroup
	if kind == serviceObject {
		group = serviceGroup
	}
	names = []string{name}
	for i := 0; i < len(names); i++ {
		for _, g := range l[group] {
			for _, field := range uses[kind][group] {
				if in, _ := namesIn(g[field]); slices.Contains(in, names[i]) && !slices.Contains(names, idOf(group, g)) {
					names = append(names, idOf(group, g))
				}
			}
		}
	}
	return group, names
}

// routes says whether a route may use this address or group. FortiOS lets it only with this mark, and an edit would move the route.
func (l lists) routes(object, id string) bool {
	if family(object) != addressObject {
		return false
	}
	marked := func(o map[string]any) bool { return o != nil && o["allow-routing"] != "disable" }
	group, names := l.upFrom(addressObject, id)
	return marked(l.one(object, id)) || slices.ContainsFunc(names[1:], func(one string) bool { return marked(l.one(group, one)) })
}

// usedElsewhere says whether FortiOS counts more uses of an object than there are rules and groups with it, such as a VPN or the
// access to the FortiGate itself. The relay doesn't read those. Without a count, nobody can tell.
func (l lists) usedElsewhere(object, id string) bool {
	n, ok := l.one(object, id)[counted].(json.Number)
	uses, err := n.Int64()
	return !ok || err != nil || uses > int64(len(l.holders(family(object), id)))
}

// alone refuses to change or delete what something else than rules and groups may use, itself or through a group. It goes by the
// lists before the change, because those have the counts of the device.
func (l lists) alone(s change.Step) error {
	if s.Object == change.RuleObject || s.Action == change.Add || l.one(s.Object, s.ID) == nil {
		return nil
	}
	if s.Action == change.Delete {
		if l.usedElsewhere(s.Object, s.ID) {
			return &change.InUseError{Object: s.Object, ID: s.ID, By: []string{"something else than a rule or a group"}}
		}
		return nil
	}
	if !slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field != change.Comment }) {
		return nil
	}
	if l.routes(s.Object, s.ID) {
		return fmt.Errorf("routes may use this %s, itself or through a group, because allow-routing is on. Change it on the device", s.Object)
	}
	group, names := l.upFrom(family(s.Object), s.ID)
	if l.usedElsewhere(s.Object, s.ID) || slices.ContainsFunc(names[1:], func(one string) bool { return l.usedElsewhere(group, one) }) {
		return fmt.Errorf("something else than rules may use this %s, itself or through a group. Change it on the device", s.Object)
	}
	return nil
}

// rulesWith are the numbers of the rules that use an object, also through groups.
func (l lists) rulesWith(kind, name string) (all []string) {
	_, names := l.upFrom(kind, name)
	for _, r := range l[change.RuleObject] {
		for _, field := range uses[kind][change.RuleObject] {
			in, _ := namesIn(r[field])
			if id := idOf(change.RuleObject, r); slices.ContainsFunc(in, func(one string) bool { return slices.Contains(names, one) }) && !slices.Contains(all, id) {
				all = append(all, id)
			}
		}
	}
	return all
}

// needs are the lists for these steps. For a change of rules alone, the key needs no other right.
func needs(steps []change.Step) []string {
	all := []string{change.RuleObject}
	for _, s := range steps {
		switch kind := family(s.Object); {
		case kind == change.RuleObject || slices.Contains(all, kind):
		case kind == addressObject:
			all = append(all, addressObject, addressGroup)
		default:
			all = append(all, serviceObject, serviceGroup)
		}
	}
	return all
}

const mostRules = 20 // that a note names

// noteObject says which rules an edit reaches.
func noteObject(s change.Step, now lists) []string {
	if s.Action != change.Edit || !slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field != change.Comment }) {
		return nil
	}
	in := now.rulesWith(family(s.Object), s.ID)
	switch n := len(in); {
	case n == 0:
		return []string{"no rule uses this " + s.Object + " now"}
	case n > mostRules:
		return []string{fmt.Sprintf("%d rules use this %s, also through groups: %s and more", n, s.Object, strings.Join(in[:mostRules], ", "))}
	case n == 1:
		return []string{fmt.Sprintf("rule %s uses this %s", in[0], s.Object)}
	}
	return []string{fmt.Sprintf("%d rules use this %s, also through groups: %s", len(in), s.Object, strings.Join(in, ", "))}
}

// objectFields are those of FortiOS 7.4.14.
var objectFields = map[string]change.Fields{
	change.RuleObject: ruleFields,
	addressObject: change.NewFields(map[string]string{
		change.Number: `cache-ttl color route-tag`,
		change.List:   `fsso-group list macaddr tagging`,
		change.Text: `allow-routing associated-interface clearpass-spt comment country dirty fabric-object filter hw-model hw-vendor interface name
node-ip-only obj-id obj-type os q_origin_key sdn sdn-addr-type sub-type sw-version tag-detection-level tag-type type uuid`,
	}, some(`end-ip fqdn obj-tag q_ref start-ip subnet`)).Needs(`name type allow-routing comment`),
	addressGroup: change.NewFields(map[string]string{
		change.Number: `color`, change.List: `exclude-member member tagging`,
		change.Text: `allow-routing category comment exclude fabric-object name q_origin_key type uuid`,
	}, some(counted)).Needs(`name type member exclude exclude-member allow-routing comment`),
	serviceObject: change.NewFields(map[string]string{
		change.Number: `color tcp-halfclose-timer tcp-halfopen-timer tcp-rst-timer tcp-timewait-timer udp-idle-timer uuid-idx`,
		change.List:   `app-category application`,
		change.Text:   `app-service-type category check-reset-range comment fabric-object fqdn helper iprange name protocol proxy q_origin_key session-ttl uuid`,
	}, some(`icmpcode icmptype protocol-number q_ref sctp-portrange tcp-portrange udp-portrange`)).Needs(`name protocol comment`),
	serviceGroup: change.NewFields(map[string]string{
		change.Number: `color uuid-idx`, change.List: `member`,
		change.Text: `comment fabric-object name proxy q_origin_key uuid`,
	}, some(counted)).Needs(`name member comment`),
}

// some are fields that depend on the type of the object.
func some(names string) func(string) string {
	all := strings.Fields(names)
	return func(name string) string {
		if slices.Contains(all, name) {
			return change.Known
		}
		return ""
	}
}
