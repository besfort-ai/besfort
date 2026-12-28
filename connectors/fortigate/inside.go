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
	"strings"
)

// insides are the lists with the objects of each kind that a rule names.
var insides = map[string][]string{
	"address":      {PathAddresses, PathAddrGroups, PathVIPs, PathVIPGroups},
	"IPv6 address": {PathAddresses6, PathAddrGroups6},
	"service":      {PathServices, PathServiceGroups},
	"schedule":     {PathSchedules, PathScheduleGroups},
	"interface":    {PathInterfaces, PathZones},
	"IP pool":      {PathIPPools},
}

// ofInterface are the settings that say where an interface leads. The others hold keys, or what the FortiGate counts.
var ofInterface = strings.Fields(`name type vdom vlanid interface member status mode`)

// moving are fields that the FortiGate fills in by itself.
var moving = strings.Fields(`list dirty uuid-idx`)

// Inside is a hash for each of these names: of the object behind it, and of all that is in it, down to the last member of a group.
// The same object gives the same hash. One that the relay can't read to its end isn't in the answer.
func (c *Client) Inside(ctx context.Context, kind string, names []string) (map[string]string, error) {
	all, twice := map[string]map[string]any{}, map[string]bool{}
	for _, path := range insides[kind] {
		var list []entry[struct{}]
		if _, err := c.get(ctx, path, &list); err != nil {
			return nil, err
		}
		for _, one := range list {
			name, _ := one.all["name"].(string)
			if name == "" {
				return nil, fmt.Errorf("FortiGate %s: GET %s: an object came without its name", c.name, path)
			}
			twice[name] = all[name] != nil
			all[name] = settled(path, one.all)
		}
	}
	if kind == "interface" {
		zones, err := c.SDWANZones(ctx)
		if err != nil {
			return nil, err
		}
		for name, in := range zones {
			members := []any{}
			for _, one := range slices.Sorted(slices.Values(in)) {
				members = append(members, map[string]any{"name": one})
			}
			all[name], twice[name] = map[string]any{"name": name, "member": members, "is": all[name]}, false
		}
	}
	found := map[string]string{}
	for _, name := range names {
		if all[name] == nil {
			continue
		}
		within := []string{name}
		var parts []any
		ends := true
		for i := 0; i < len(within); i++ {
			o := all[within[i]]
			// A virtual IP can also name services, and those are in another list.
			if services, _ := o["service"].([]any); o == nil || twice[within[i]] || kind == "address" && len(services) != 0 {
				ends = false
				break
			}
			parts = append(parts, o)
			if on, _ := o["interface"].(string); kind == "interface" && on != "" && !slices.Contains(within, on) { // a VLAN is on another one
				within = append(within, on)
			}
			for _, field := range []string{"member", "exclude-member", "interface"} {
				list, _ := o[field].([]any)
				for _, one := range list {
					m, _ := one.(map[string]any)
					for _, key := range []string{"name", "interface-name"} {
						if in, _ := m[key].(string); in != "" && !slices.Contains(within, in) {
							within = append(within, in)
						}
					}
				}
			}
		}
		if !ends {
			continue
		}
		b, err := json.Marshal(parts)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		found[name] = hex.EncodeToString(sum[:])
	}
	return found, nil
}

// settled is an object without what changes although nobody changed it.
func settled(path string, o map[string]any) map[string]any {
	is := map[string]any{}
	for name, v := range o {
		text, _ := v.(string)
		switch {
		case path == PathInterfaces && !slices.Contains(ofInterface, name) && (name != "ip" || o["mode"] != "static"):
		case strings.HasPrefix(name, "q_"), slices.Contains(moving, name):
		case strings.HasPrefix(text, "ENC "): // a secret, and another text each time
		default:
			is[name] = v
		}
	}
	return is
}
