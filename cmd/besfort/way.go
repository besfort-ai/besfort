// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/config"
	"github.com/besfort-ai/relay/internal/rules"

	fortichange "github.com/besfort-ai/relay/internal/change/fortigate"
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
				a, by, err := reader.WouldAllow(ctx, t, with, version)
				if err != nil {
					return rules.CantTell, nil
				}
				return a, by
			})
		}
		return all
	}
}

// ownWays are the connections with which this computer reaches the server: one over IPv4, one over IPv6. Tests replace it.
var ownWays = func(ctx context.Context, server string) (all []fortigate.TrafficArgs) {
	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err != nil {
		return nil
	} else if proxy != nil {
		u = proxy
	}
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
	for _, kind := range []string{"udp4", "udp6"} { // nothing goes out: it only asks this computer for its address on that way
		c, err := new(net.Dialer).DialContext(ctx, kind, net.JoinHostPort(u.Hostname(), port))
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
