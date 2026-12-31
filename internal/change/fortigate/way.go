// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/rules"
)

// Way says whether the relay reaches one address of its server with these rules, in the words of FortiOS and in their order.
// With yes come the numbers of the rules that can be the one that lets it through. The other lists are those that the change touches, by the kind of object. What isn't there is as on the device.
type Way func(ctx context.Context, list map[string][]map[string]any, version string) (answer rules.Answer, by []int)

var errWay = errors.New("after this change, the relay might not reach its Besfort server through this firewall any more. So it can only be done on the device")

const mayLoseWay = "if the relay reaches its Besfort server through this firewall, make sure that it still can. Otherwise this change can only be taken back at the relay's own computer"

// keepsWay refuses a change that takes the relay the way to its server. When nobody can tell which rule lets the relay
// through now, the person learns that. The way to the FortiGate itself doesn't depend on these rules.
func (c *Client) keepsWay(ctx context.Context, steps []change.Step, before, after lists, version string) (know []string, err error) {
	if !slices.ContainsFunc(steps, func(s change.Step) bool {
		return canBlock(s, before)
	}) {
		return nil, nil
	}
	var ways []Way
	if c.ways != nil {
		ways = c.ways(ctx)
	}
	sure := len(ways) != 0
	for _, through := range ways {
		was, by := through(ctx, before, version)
		if was != rules.Yes {
			sure = false
			continue
		}
		is, now := through(ctx, after, version)
		if is != rules.Yes || !same(translates, before[change.RuleObject], by, after[change.RuleObject], now) {
			return nil, cmp.Or(ctx.Err(), errWay)
		}
		sure = sure && same(others, before[change.RuleObject], by, after[change.RuleObject], now)
	}
	if !sure {
		know = []string{mayLoseWay}
	}
	return know, ctx.Err()
}

// translation is what packets leave with. With another one, the answers of the server can stay away.
var translation = strings.Fields(`nat ippool poolname poolname6 nat46 nat64 natip natoutbound fixedport port-preserve pcp-outbound pcp-poolname vpntunnel`)

// plainly are the fields that can't end a connection which a rule lets through: which traffic fits, because WouldAllow has
// looked at that, and what is only written down. Each other field can: profiles, shapers, a page to agree on, and what a newer
// FortiOS brings.
var plainly = strings.Fields(`action status schedule srcintf dstintf srcaddr dstaddr srcaddr6 dstaddr6 service users groups fsso-groups
srcaddr-negate dstaddr-negate srcaddr6-negate dstaddr6-negate service-negate policy-expiry policy-expiry-date policy-expiry-date-utc
internet-service internet-service-custom internet-service-custom-group internet-service-group internet-service-name internet-service-negate
internet-service-src internet-service-src-custom internet-service-src-custom-group internet-service-src-group internet-service-src-name internet-service-src-negate
policyid q_origin_key uuid uuid-idx name comments label global-label logtraffic logtraffic-start custom-log-fields`)

// usual is what FortiOS 7.4 has in a field that nobody has set, where that is not empty, 0 or "disable".
//
//nolint:misspell // one name has the British spelling, and it is FortiOS's own
var usual = map[string]string{
	"anti-replay": "enable", "auto-asic-offload": "enable", "outbound": "enable", "match-vip": "enable", "port-preserve": "enable",
	"diffservcode-forward": "000000", "diffservcode-rev": "000000", "firewall-session-dirty": "check-all", "geoip-match": "physical-location",
	"inspection-mode": "flow", "ip-version-type": "ipv4", "natip": "0.0.0.0 0.0.0.0", "policy-behaviour-type": "standard", "profile-protocol-options": "default",
	"profile-type": "single", "reputation-direction": "destination", "reputation-direction6": "destination", "ssl-ssh-profile": "no-inspection",
	"tos": "0x00", "tos-mask": "0x00", "vlan-cos-fwd": "255", "vlan-cos-rev": "255", "wanopt-detection": "active", "wanopt-passive-opt": "default", "ztna-tags-match-logic": "or",
}

// isSet is the value of a field as text, and nothing when nobody has set it.
func isSet(field string, v any) string {
	s := fmt.Sprint(v)
	if all, ok := v.([]any); ok && len(all) == 0 || v == nil || s == "" || s == usual[field] {
		return ""
	}
	if names, ok := namesIn(v); ok {
		return fmt.Sprintf("%q", names)
	}
	if usual[field] == "" && (s == off || s == "0") {
		return ""
	}
	return s
}

// others are the fields that somebody has set in this rule, without plainly and translation, each with its value.
func others(r map[string]any) string {
	var all []string
	for f, v := range r {
		if s := isSet(f, v); s != "" && !slices.Contains(plainly, f) && !slices.Contains(translation, f) {
			all = append(all, f+" "+s)
		}
	}
	slices.Sort(all)
	return strings.Join(all, "\n")
}

// translates is what this rule does with the addresses of packets.
func translates(r map[string]any) string {
	var all []string
	for _, f := range translation {
		all = append(all, isSet(f, r[f]))
	}
	return strings.Join(all, "\n")
}

// same says whether each rule of now does what one of by did.
func same(does func(r map[string]any) string, before []map[string]any, by []int, after []map[string]any, now []int) bool {
	of := func(list []map[string]any, ids []int) (all []string, ok bool) {
		for _, id := range ids {
			i := lists{change.RuleObject: list}.at(change.RuleObject, strconv.Itoa(id))
			if i < 0 {
				return nil, false
			}
			all = append(all, does(list[i]))
		}
		return all, len(all) != 0
	}
	was, ok := of(before, by)
	is, ok2 := of(after, now)
	return ok && ok2 && !slices.ContainsFunc(is, func(one string) bool { return !slices.Contains(was, one) })
}

// canBlock says whether this step can end a connection that works now.
func canBlock(s change.Step, now lists) bool {
	if s.Object != change.RuleObject {
		return len(noteObject(s, now)) != 0 && len(now.rulesWith(family(s.Object), s.ID)) != 0
	}
	list := now[s.Object]
	isOff := func(status any) bool { return status == off }
	if s.Action == change.Add {
		r, err := added(s)
		return err != nil || !isOff(r["status"])
	}
	i := now.at(s.Object, s.ID)
	if i < 0 {
		return true
	}
	was := isOff(list[i]["status"])
	if s.Action != change.Edit {
		return !was
	}
	is := was
	loud := false
	for _, v := range s.Values {
		if v.Field == change.Status {
			is = strings.Join(v.After, ",") == off
		}
		loud = loud || !slices.Contains([]string{"name", change.Comment, change.Logging}, v.Field)
	}
	return loud && (!was || !is)
}

// whole is a new rule as FortiOS sends it once it is there. Until then it has a number that no rule has.
func whole(fields map[string]any, id int) map[string]any {
	r := maps.Clone(unset)
	maps.Copy(r, fields)
	r["policyid"] = id
	return r
}

// after is what is there once this step is done.
func (l lists) after(s change.Step) (lists, error) {
	l = maps.Clone(l)
	list := slices.Clone(l[s.Object])
	i := l.at(s.Object, s.ID)
	var o map[string]any
	switch {
	case s.Action == change.Add:
		var err error
		if o, err = added(s); err != nil {
			return nil, err
		}
		if s.Object == change.RuleObject && s.All == nil {
			id := -1
			for l.at(s.Object, strconv.Itoa(id)) >= 0 {
				id--
			}
			o = whole(o, id)
		}
	case i < 0:
		return nil, errOther
	case s.Action == change.Edit:
		fields, err := written(s)
		if err != nil {
			return nil, err
		}
		list[i] = maps.Clone(list[i])
		maps.Copy(list[i], fields)
		l[s.Object] = list
		return l, nil
	default:
		o = list[i]
		list = slices.Delete(list, i, i+1)
	}
	l[s.Object] = list
	if s.Action == change.Delete {
		return l, nil
	}
	to := len(list)
	if s.Next != "" {
		if to = l.at(s.Object, s.Next); to < 0 {
			return nil, errOther
		}
	}
	l[s.Object] = slices.Insert(list, to, o)
	return l, nil
}
