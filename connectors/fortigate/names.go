// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// ObjectNames are names that a rule can use for an interface, an address, a service or a schedule. Of the addresses it has no
// IPv6 address and no group of them, and of the schedules it has those that end and their groups. A name that the FortiGate left out isn't in it.
func (c *Client) ObjectNames(ctx context.Context, kind string) (all []string, err error) {
	switch kind {
	case "interface":
		interfaces, err := c.Interfaces(ctx)
		if err != nil {
			return nil, err
		}
		for _, i := range interfaces {
			all = append(all, i.Name)
		}
		for _, read := range []func(context.Context) (map[string][]string, error){c.Zones, c.SDWANZones} {
			zones, err := read(ctx)
			if err != nil {
				return nil, err
			}
			all = append(all, slices.Collect(maps.Keys(zones))...)
		}
	case "address":
		addresses, err := c.Addresses(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range addresses {
			all = append(all, a.Name)
		}
		published, err := c.NATRules(ctx) // a rule names a virtual IP as its destination
		if err != nil {
			return nil, err
		}
		for _, r := range published {
			if r.Kind != "pool" {
				all = append(all, r.Name)
			}
		}
	case "service":
		services, err := c.Services(ctx)
		if err != nil {
			return nil, err
		}
		for _, s := range services {
			all = append(all, s.Name)
		}
	case "schedule":
		ends, err := c.ScheduleEnds(ctx)
		if err != nil {
			return nil, err
		}
		all = slices.Collect(maps.Keys(ends))
	default:
		return nil, fmt.Errorf("the relay knows no names of the kind %q", kind)
	}
	slices.Sort(all)
	return slices.DeleteFunc(slices.Compact(all), func(name string) bool { return name == "" }), nil
}
