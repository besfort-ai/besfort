// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/versions"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	oldest   = "10.1"
	maxSites = 500 // one list for each of them
	// mostNamed is how many site names an answer names when nobody has the one that was asked for.
	mostNamed = 50
	unknown   = "not known"
)

var versionRE = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})(?:\.[0-9]{1,5}){0,2}$`)

// ErrTooOld means that this version can't answer what the relay asks.
var ErrTooOld = errors.New("the relay reads UniFi Network from version " + oldest + " on; update UniFi Network on the console's own page")

// likeVersion finds the numbers in a version of another form.
var likeVersion = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})(?:[^0-9]|$)`)

// noteOf says with an answer that the relay doesn't know the version. It is empty for the others.
func noteOf(version string) string {
	if version != "" {
		return ""
	}
	return versions.Note("UniFi Network " + oldest + " and newer")
}

// version reads the version of the UniFi Network application. It is not the one of the console's own system. It is empty for one that
// the relay doesn't know: reading goes on, and noteOf says so.
func (c *session) version(ctx context.Context) (string, error) {
	var answer struct {
		Version versions.Text `json:"applicationVersion"`
	}
	if err := c.get(ctx, "info", "", &answer); err != nil {
		return "", err
	}
	version := string(answer.Version)
	m := versionRE.FindStringSubmatch(version)
	if m == nil {
		if m = likeVersion.FindStringSubmatch(version); m == nil {
			return "", nil
		}
		version = ""
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 10 || major == 10 && minor < 1 {
		return "", fmt.Errorf("UniFi %s: this is version %s: %w", c.name, cmp.Or(version, m[1]+"."+m[2]), ErrTooOld)
	}
	return version, nil
}

type site struct {
	ID   string  `json:"id"`
	Name *string `json:"name"`
}

func (s site) id() string {
	if s.Name == nil || !idOnly.MatchString(s.ID) {
		return ""
	}
	return s.ID
}

// sites are those that were asked for: the one with this name, or all.
func (c *session) sites(ctx context.Context, name string) (all []site, many bool, err error) {
	all, err = list[site](ctx, c, "sites")
	if err != nil {
		return nil, false, err
	}
	many = len(all) > 1
	if name != "" {
		var names []string
		all = slices.DeleteFunc(all, func(s site) bool {
			// One with a hidden name can't be asked for: the answer would tell whether a guess is right.
			shown, ok := c.shown(ctx, *s.Name)
			if !ok {
				return true
			}
			names = append(names, shown)
			return !strings.EqualFold(shown, name)
		})
		if len(all) == 0 {
			text := "no site has this name; there are: " + strings.Join(names[:min(len(names), mostNamed)], ", ")
			if more := len(names) - mostNamed; more > 0 {
				text += fmt.Sprintf(" and %d more", more)
			}
			return nil, false, &sdk.ArgError{Err: errors.New(text)}
		}
	}
	if len(all) > maxSites {
		return nil, false, &sdk.ArgError{Err: fmt.Errorf("this console has %d sites, and one answer is for at most %d: pass site", len(all), maxSites)}
	}
	return all, many, nil
}

// each reads a list of every site and turns its entries into those of the answer. The name of the site is empty
// when there is only one.
func each[T entry, Out any](ctx context.Context, c *session, name, path string, turn func(where site, shown string, all []T) ([]Out, error)) ([]Out, error) {
	sites, many, err := c.sites(ctx, name)
	if err != nil {
		return nil, err
	}
	out := []Out{}
	for _, s := range sites {
		all, err := list[T](ctx, c, "sites/"+s.ID+"/"+path)
		if err != nil {
			return nil, err
		}
		shown := ""
		if many {
			shown = *s.Name
		}
		more, err := turn(s, shown, all)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// Device is an access point, a switch or a gateway.
type Device struct {
	Name     string   `json:"name"`
	Site     string   `json:"site,omitempty"`
	Kinds    []string `json:"kinds"`
	Model    string   `json:"model"`
	State    string   `json:"state"`
	Address  string   `json:"address,omitempty"`
	MAC      string   `json:"mac_address,omitempty"`
	Firmware string   `json:"firmware,omitempty"`
	Newer    bool     `json:"newer_firmware_available"`
	// NotSupported means that UniFi says so. Then it may also know nothing about newer firmware.
	NotSupported bool `json:"not_supported,omitempty"`
}

type deviceRow struct {
	ID        string   `json:"id"`
	Name      *string  `json:"name"`
	Model     string   `json:"model"`
	State     string   `json:"state"`
	Address   string   `json:"ipAddress"`
	MAC       string   `json:"macAddress"`
	Firmware  string   `json:"firmwareVersion"`
	Newer     *bool    `json:"firmwareUpdatable"`
	Supported *bool    `json:"supported"`
	Features  []string `json:"features"`
}

func (d deviceRow) id() string {
	if d.Name == nil || d.State == "" || d.Newer == nil {
		return ""
	}
	return d.ID
}

var kinds = map[string]string{"switching": "switch", "accessPoint": "access point", "gateway": "gateway"}

func (d deviceRow) device(site string) Device {
	out := Device{Name: *d.Name, Site: site, Kinds: []string{}, Model: d.Model, State: words(d.State), Address: d.Address, MAC: d.MAC, Firmware: d.Firmware, Newer: *d.Newer, NotSupported: d.Supported != nil && !*d.Supported}
	for _, f := range d.Features {
		if k := cmp.Or(kinds[f], unknown); !slices.Contains(out.Kinds, k) {
			out.Kinds = append(out.Kinds, k)
		}
	}
	return out
}

// maybeGateway is also true for a device of a kind that the relay doesn't know.
func (d deviceRow) maybeGateway() bool {
	return len(d.Features) == 0 || slices.ContainsFunc(d.Features, func(f string) bool { return kinds[f] == "" || f == "gateway" })
}

var constantRE = regexp.MustCompile(`^[A-Z0-9_]{1,60}$`)

// words makes "connection interrupted" of CONNECTION_INTERRUPTED.
func words(s string) string {
	if !constantRE.MatchString(s) {
		return unknown
	}
	return strings.ToLower(strings.ReplaceAll(s, "_", " "))
}

func (c *session) devices(ctx context.Context, name string) ([]Device, error) {
	return each(ctx, c, name, "devices", func(_ site, shown string, all []deviceRow) (out []Device, _ error) {
		for _, d := range all {
			out = append(out, d.device(shown))
		}
		return out, nil
	})
}

// Status says how the devices of a console are.
type Status struct {
	Device  string `json:"device"`
	Version string `json:"version"`
	// VersionNote says that the relay doesn't know this version.
	VersionNote string `json:"version_note,omitempty"`
	devicetls.Certificate
	Sites     []SiteStatus `json:"sites"`
	NotOnline []Device     `json:"not_online"` // at most 100
	More      int          `json:"more_not_online,omitempty"`
}

// SiteStatus counts the devices of one site.
type SiteStatus struct {
	Name    string `json:"name"`
	Devices int    `json:"devices"`
	Online  int    `json:"online"`
	Newer   int    `json:"newer_firmware_available"`
}

func (c *session) status(ctx context.Context, name string) (*Status, error) {
	looking, shown := devicetls.Look(ctx)
	version, err := c.version(looking)
	if err != nil {
		return nil, err
	}
	st := &Status{Device: c.name, Version: cmp.Or(version, versions.Unknown), VersionNote: noteOf(version), Certificate: shown.Certificate(time.Now(), c.pinned), Sites: []SiteStatus{}, NotOnline: []Device{}}
	_, err = each(ctx, c, name, "devices", func(s site, shown string, all []deviceRow) ([]Device, error) {
		one := SiteStatus{Name: *s.Name, Devices: len(all)}
		for _, d := range all {
			if *d.Newer {
				one.Newer++
			}
			switch {
			case d.State == "ONLINE":
				one.Online++
			case len(st.NotOnline) < 100:
				st.NotOnline = append(st.NotOnline, d.device(shown))
			default:
				st.More++
			}
		}
		st.Sites = append(st.Sites, one)
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

// VLAN is a network with its number.
type VLAN struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Site      string `json:"site,omitempty"`
	Enabled   bool   `json:"enabled"`
	Default   bool   `json:"default,omitempty"`
	ManagedBy string `json:"managed_by"` // gateway, noGateway, gatewayUnread, switch or nobody in UniFi
}

type networkRow struct {
	ID        string  `json:"id"`
	Name      *string `json:"name"`
	VLAN      *int    `json:"vlanId"`
	Enabled   *bool   `json:"enabled"`
	Default   bool    `json:"default"`
	ManagedBy string  `json:"management"`
}

func (n networkRow) id() string {
	if n.Name == nil || n.VLAN == nil || n.Enabled == nil {
		return ""
	}
	return n.ID
}

// noGateway: a console without a gateway of its own calls a network the same as one with it.
const (
	noGateway     = "a gateway, none from UniFi is in the list"
	gatewayUnread = "a gateway, and the relay could not read whether it is one from UniFi"
)

func (c *session) vlans(ctx context.Context, name string) ([]VLAN, error) {
	return each(ctx, c, name, "networks", func(where site, shown string, all []networkRow) (out []VLAN, _ error) {
		gateway := "gateway"
		if slices.ContainsFunc(all, func(n networkRow) bool { return n.ManagedBy == "GATEWAY" }) {
			devices, err := list[deviceRow](ctx, c, "sites/"+where.ID+"/devices")
			switch {
			case ctx.Err() != nil:
				return nil, ctx.Err()
			case err != nil:
				gateway = gatewayUnread // the networks themselves are there
			case !slices.ContainsFunc(devices, deviceRow.maybeGateway):
				gateway = noGateway
			}
		}
		for _, n := range all {
			by := words(n.ManagedBy)
			switch by {
			case "gateway":
				by = gateway
			case "unmanaged":
				by = "nobody in UniFi"
			}
			out = append(out, VLAN{ID: *n.VLAN, Name: *n.Name, Site: shown, Enabled: *n.Enabled, Default: n.Default, ManagedBy: by})
		}
		return out, nil
	})
}
