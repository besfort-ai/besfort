// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
)

// silent are the fields of a rule that say nothing about its traffic.
var silent = []string{"name", change.Comment, change.Logging}

// loud says whether what a step touches matters for traffic afterwards.
func loud(s change.Step) bool {
	return s.Action == change.Add || s.Action == change.Move || s.Action == change.Edit && slices.ContainsFunc(s.Values, func(v change.Value) bool {
		return !slices.Contains(silent, v.Field)
	})
}

var errNames = errors.New("the relay can't read which addresses, services or interfaces this change relies on")

// Uses implements change.Device.
func (c *Client) Uses(ctx context.Context, steps []change.Step) (all []change.Use, err error) {
	if isOne(steps) { // the FortiGate itself refuses a name that isn't there
		return nil, nil
	}
	if !slices.ContainsFunc(steps, loud) {
		return nil, nil
	}
	is := lists{}
	for _, object := range needs(steps) {
		if is[object], _, err = c.objects(ctx, object, ""); err != nil {
			return nil, err
		}
	}
	names, rules, looks := map[string][]string{}, []string{}, false
	add := func(kind string, more ...string) {
		for _, one := range more {
			if one != "" && !slices.Contains(names[kind], one) {
				names[kind] = append(names[kind], one)
			}
		}
	}
	comes, set := map[string][]string{}, map[string][]string{}
	now := is
	for _, s := range steps {
		if s.Action == change.Add && s.Object != change.RuleObject {
			comes[family(s.Object)] = append(comes[family(s.Object)], s.Name)
		}
		if now, err = now.after(s); err != nil {
			return nil, err
		}
		if !loud(s) {
			continue
		}
		for _, v := range s.Values {
			if of := table[s.Object].Fields[v.Field].Of; len(of) == 1 {
				set[of[0]] = append(set[of[0]], v.After...)
			}
		}
		var o map[string]any
		if s.Action == change.Add {
			o, err = added(s)
		} else {
			o = now.one(s.Object, s.ID)
		}
		if err != nil {
			return nil, err
		}
		if s.Object != change.RuleObject {
			if members := o["member"]; members != nil {
				all, ok := namesIn(members)
				if !ok {
					return nil, errNames
				}
				add(family(s.Object), all...)
			}
			rules = append(rules, is.rulesWith(family(s.Object), s.ID)...)
			continue
		}
		for word, f := range table[s.Object].Fields {
			if len(f.Of) != 1 {
				continue
			}
			if o[f.Name] == nil { // the device doesn't have it for this rule
				continue
			}
			v, ok := ours(word, o[f.Name])
			if !ok {
				return nil, errNames
			}
			add(f.Of[0], v...)
		}
		for field, names := range alsoNamed(o) {
			add(cmp.Or(alsoKinds[field], field), names...)
		}
		looks = looks || o["utm-status"] != off
	}
	for _, kind := range slices.Sorted(maps.Keys(names)) {
		in := map[string]string{}
		if c.inside != nil {
			if in, err = c.inside(ctx, kind, names[kind]); err != nil {
				return nil, err
			}
		}
		for _, name := range names[kind] {
			u := change.Use{Kind: kind, Name: name, Inside: in[name]}
			switch {
			case slices.Contains(comes[kind], name) && u.Inside == "": // it comes with this change
			case u.Inside == "" && (name == noProfile || slices.Contains(standard[kind], name)): // always the same
			case !looks && builtIn[kind] != nil && !slices.Contains(set[kind], name): // the rule has a profile, but looks into nothing
			case kind == "SSL inspection profile" && name == noInspection:
			default:
				all = append(all, u)
			}
		}
	}
	for _, id := range rules {
		b, err := json.Marshal(is.one(change.RuleObject, id))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		all = append(all, change.Use{Kind: change.RuleObject, Name: id, Inside: hex.EncodeToString(sum[:])})
	}
	return all, nil
}

// alsoKinds are kinds of what a rule can name besides the fields of the table. The others have the word of FortiOS for the field.
var alsoKinds = map[string]string{
	"srcaddr6": address6, "dstaddr6": address6, "poolname": "IP pool", "poolname6": "IPv6 pool",
	"users": "user", "groups": "user group", "fsso-groups": "user group", "traffic-shaper": "traffic shaper", "traffic-shaper-reverse": "traffic shaper",
}

const address6 = "IPv6 address"

// namingTexts are the texts of a rule that name something else on the FortiGate. The other texts say it themselves.
var namingTexts = strings.Fields(`auth-cert decrypted-traffic-mirror fsso-agent-for-ntlm identity-based-route ips-voip-filter per-ip-shaper
replacemsg-override-group traffic-shaper traffic-shaper-reverse vpntunnel wanopt-peer wanopt-profile webproxy-forward-server
webproxy-profile`)

// alsoNamed are the names in a rule that are in no field of the table, by the field.
func alsoNamed(rule map[string]any) map[string][]string {
	all := map[string][]string{}
	for field, v := range rule {
		if slices.ContainsFunc(slices.Collect(maps.Values(table[change.RuleObject].Fields)), func(f change.Field) bool { return f.Name == field }) ||
			strings.HasPrefix(field, "poolname") && (rule["nat"] == off || rule["ippool"] != "enable") {
			continue
		}
		looks := rule["utm-status"] != off
		switch v := v.(type) {
		case []any:
			for _, one := range v {
				all[field] = append(all[field], nameIn(one))
			}
		case string:
			profile := strings.HasSuffix(field, "-profile") || strings.HasPrefix(field, "profile-")
			if v != "" && v != off && v != "enable" && field != "profile-type" && (profile && looks || slices.Contains(namingTexts, field)) {
				all[field] = []string{v}
			}
		}
	}
	return all
}

// nameIn is the name in an entry of a list, or what stands there instead, such as a number.
func nameIn(entry any) string {
	m, _ := entry.(map[string]any)
	if name, _ := m["name"].(string); name != "" {
		return name
	}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		if key != "q_origin_key" {
			return fmt.Sprint(m[key])
		}
	}
	return fmt.Sprint(entry)
}
