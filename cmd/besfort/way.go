// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/rules"

	fortichange "github.com/besfort-ai/besfort/internal/change/fortigate"
	opnchange "github.com/besfort-ai/besfort/internal/change/opnsense"
)

// changeReader reads what a change needs to know. Nothing of it is shown, so it hides nothing from the relay itself.
func changeReader(f config.FortiGate, key string) (*fortigate.Client, error) {
	d := firewall(f, key)
	d.Hide = false
	return fortigate.NewClient(d)
}

// waysThrough are the ways from this computer to the server or to the company proxy before it. The FortiGate says for each
// whether its rules let it through.
func waysThrough(reader *fortigate.Client, server string) func(context.Context) []fortichange.Way {
	return func(ctx context.Context) (all []fortichange.Way) {
		for _, t := range ownWays(ctx, server) {
			all = append(all, func(ctx context.Context, list map[string][]map[string]any, version string) (rules.Answer, []int) {
				with := map[string][]map[string]any{}
				for object, all := range list {
					with[fortichange.Path(object)] = all
				}
				a, by, err := reader.WouldAllow(ctx, t, with, version, fortichange.KnowsField)
				if err != nil {
					return rules.CantTell, nil
				}
				return a, by
			})
		}
		return all
	}
}

// waysAround are the ways from this computer to an OPNsense and to the server. The OPNsense says for each whether its rules let it
// through. There are none when one of the two isn't known. Unlike on a FortiGate, a rule can also be for the firewall itself.
func waysAround(reader *opnsense.Connector, device, address, server string) func(context.Context) []opnchange.Way {
	return func(ctx context.Context) (all []opnchange.Way) {
		here, there := deviceWays(ctx, address), ownWays(ctx, server)
		if len(here) == 0 || len(there) == 0 {
			return nil
		}
		for _, t := range slices.Concat(here, there) {
			from, err := netip.ParseAddr(t.SourceIP)
			to, err2 := netip.ParseAddr(t.DestinationIP)
			if err != nil || err2 != nil {
				return nil
			}
			all = append(all, opnchange.Way{From: from, To: to, Port: t.Port, Through: func(ctx context.Context, list, aliases []map[string]any) rules.Answer {
				a, err := reader.WouldAllow(ctx, opnsense.TrafficArgs{Device: device, SourceIP: t.SourceIP, DestinationIP: t.DestinationIP, Port: t.Port}, list, aliases)
				if err != nil {
					return rules.CantTell
				}
				return a
			}})
		}
		return all
	}
}

// deviceWays are the connections with which this computer reaches a device. No proxy is ever between them. Tests replace it.
var deviceWays = func(ctx context.Context, address string) []fortigate.TrafficArgs {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	return waysTo(ctx, u)
}

// ownWays are the connections with which this computer reaches the server. Tests replace it.
var ownWays = func(ctx context.Context, server string) []fortigate.TrafficArgs {
	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err != nil {
		return nil
	} else if proxy != nil {
		u = proxy
	}
	return waysTo(ctx, u)
}

// mostAddresses of a name that count as ways. With more, nobody can tell.
const mostAddresses = 16

// addressesOf are all addresses of a name. Tests replace it.
var addressesOf = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// waysTo are the connections from this computer to a name: one for each of its addresses, because the next lookup can give another
// one. An address to which this computer has no way at all is left out.
func waysTo(ctx context.Context, u *url.URL) (all []fortigate.TrafficArgs) {
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return nil
	}
	ctx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	addresses, err := addressesOf(ctx, u.Hostname())
	if err != nil || len(addresses) > mostAddresses {
		return nil
	}
	for _, one := range addresses { // nothing goes out: it only asks this computer for its address on that way
		c, err := new(net.Dialer).DialContext(ctx, "udp", net.JoinHostPort(one.Unmap().String(), port))
		if err != nil {
			continue
		}
		from, err1 := netip.ParseAddrPort(c.LocalAddr().String())
		to, err2 := netip.ParseAddrPort(c.RemoteAddr().String())
		_ = c.Close()
		if err1 != nil || err2 != nil || to.Addr().IsLoopback() {
			continue
		}
		all = append(all, fortigate.TrafficArgs{SourceIP: from.Addr().Unmap().WithZone("").String(), DestinationIP: to.Addr().Unmap().WithZone("").String(), Port: n})
	}
	return all
}
