// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// WiFi is one wireless network.
type WiFi struct {
	Name       string   `json:"name"`
	Site       string   `json:"site,omitempty"`
	Enabled    bool     `json:"enabled"`
	Protection string   `json:"protection"`
	Networks   []string `json:"networks,omitempty"`
	Own        bool     `json:"network_of_the_access_point,omitempty"` // the one that the access point itself is in
	NotKnown   bool     `json:"network_not_known,omitempty"`           // there is one, or one more, that nothing here names
	Hotspot    string   `json:"hotspot,omitempty"`                     // captive portal: a page comes first where a guest signs in
	Some       bool     `json:"only_some_access_points,omitempty"`
	Bands      []string `json:"bands,omitempty"`
}

// networkOf says where a WiFi leads: SPECIFIC with the ID of a network, or NATIVE, the one that the access point is in.
type networkOf struct {
	Type string `json:"type"`
	ID   string `json:"networkId"`
}

type wifiRow struct {
	ID       string  `json:"id"`
	Name     *string `json:"name"`
	Enabled  *bool   `json:"enabled"`
	Security struct {
		Type     string      `json:"type"`
		Networks []networkOf `json:"presharedKeyNetworkIds"` // one for each password, if there are several
	} `json:"securityConfiguration"`
	Network *networkOf `json:"network"`
	Hotspot *struct {
		Type string `json:"type"`
	} `json:"hotspotConfiguration"`
	Only  *struct{} `json:"broadcastingDeviceFilter"`
	Bands []float64 `json:"broadcastingFrequenciesGHz"`
}

func (w wifiRow) id() string {
	if w.Name == nil || w.Enabled == nil || w.Security.Type == "" {
		return ""
	}
	return w.ID
}

// page says whether a page comes first where a guest signs in. strangePage is for something first that the relay doesn't know.
// noKind is a hotspot whose kind UniFi leaves out. That one can be such a page: Network 11.1.65 sent it so.
func (w wifiRow) page() bool   { return w.Hotspot != nil && w.Hotspot.Type == "CAPTIVE_PORTAL" }
func (w wifiRow) noKind() bool { return w.Hotspot != nil && w.Hotspot.Type == "" }
func (w wifiRow) strangePage() bool {
	return w.Hotspot != nil && !w.page() && !w.noKind() && w.Hotspot.Type != "PASSPOINT"
}

func (w wifiRow) forGuests() bool { return w.Security.Type == "OPEN" || w.page() || w.noKind() }

var protections = map[string]string{
	"OPEN": "none: no password is needed", "WPA2_PERSONAL": "WPA2 with a password", "WPA3_PERSONAL": "WPA3 with a password", "WPA2_WPA3_PERSONAL": "WPA2 or WPA3 with a password",
	"WPA2_ENTERPRISE": "WPA2 with an account for each person", "WPA3_ENTERPRISE": "WPA3 with an account for each person", "WPA2_WPA3_ENTERPRISE": "WPA2 or WPA3 with an account for each person",
}

func (c *session) wifis(ctx context.Context, name string) ([]WiFi, error) {
	return each(ctx, c, name, "wifi/broadcasts", func(s site, shown string, all []wifiRow) (out []WiFi, _ error) {
		if len(all) == 0 {
			return nil, nil
		}
		networks, err := list[networkRow](ctx, c, "sites/"+s.ID+"/networks")
		if err != nil {
			return nil, err
		}
		names, same := map[string]string{}, map[string]int{}
		for _, n := range networks {
			same[*n.Name]++
		}
		for _, n := range networks {
			if names[n.ID] = *n.Name; same[*n.Name] > 1 || *n.Name == "" { // the name alone doesn't say which one it is
				names[n.ID] = strings.TrimSpace(fmt.Sprintf("%s (VLAN %d)", *n.Name, *n.VLAN))
			}
		}
		for _, w := range all {
			one := WiFi{Name: *w.Name, Site: shown, Enabled: *w.Enabled, Protection: protections[w.Security.Type], Some: w.Only != nil}
			if one.Protection == "" {
				one.Protection = unknown
			}
			if w.noKind() {
				one.Hotspot = "on, and UniFi doesn't name its kind"
			} else if w.Hotspot != nil {
				one.Hotspot = words(w.Hotspot.Type)
			}
			leads := w.Security.Networks
			if w.Network != nil {
				leads = append([]networkOf{*w.Network}, leads...)
			}
			one.NotKnown = len(leads) == 0
			seen := map[string]bool{}
			for _, n := range leads {
				name, found := names[n.ID]
				switch {
				case n.Type == "NATIVE":
					one.Own = true
				case n.Type != "SPECIFIC" || !found:
					one.NotKnown = true
				case !seen[n.ID]:
					seen[n.ID] = true
					one.Networks = append(one.Networks, name)
				}
			}
			for _, b := range w.Bands {
				one.Bands = append(one.Bands, strconv.FormatFloat(b, 'f', -1, 64)+" GHz")
			}
			out = append(out, one)
		}
		return out, nil
	})
}

func (c *Connector) wifiTool() *sdk.Tool {
	return sdk.MustTool("list_wifi_networks", "List WiFi networks",
		forUniFi+"The WiFi networks: on or off, how they are protected, and into which network they lead. More than one of them means that the password decides. network_of_the_access_point: into the network that the access point itself is in. network_not_known: into one that UniFi doesn't name here, so say that you don't know it. "+
			"hotspot captive portal: a page comes first where a guest signs in. Without a kind it can be such a page, or the sign-in for roaming between networks (Passpoint). The relay never asks for the password of a WiFi."+siteHint,
		sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
			return page(ctx, c, a, func(cl *session) ([]WiFi, error) { return cl.wifis(ctx, a.Site) })
		})
}
