// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
)

// FortiOS REST API paths used by this connector. All are read-only.
const (
	PathSystemStatus   = "/api/v2/monitor/system/status"
	PathInterfaces     = "/api/v2/cmdb/system/interface"
	PathZones          = "/api/v2/cmdb/system/zone"
	PathSDWAN          = "/api/v2/cmdb/system/sdwan"
	PathAdminRules     = "/api/v2/cmdb/system/password-policy"
	PathSettings       = "/api/v2/cmdb/system/settings"
	PathPolicies       = "/api/v2/cmdb/firewall/policy"
	PathPolicyHits     = "/api/v2/monitor/firewall/policy"
	PathAddresses      = "/api/v2/cmdb/firewall/address"
	PathAddrGroups     = "/api/v2/cmdb/firewall/addrgrp"
	PathAddresses6     = "/api/v2/cmdb/firewall/address6"
	PathAddrGroups6    = "/api/v2/cmdb/firewall/addrgrp6"
	PathServices       = "/api/v2/cmdb/firewall.service/custom"
	PathServiceGroups  = "/api/v2/cmdb/firewall.service/group"
	PathSchedules      = "/api/v2/cmdb/firewall.schedule/onetime"
	PathScheduleGroups = "/api/v2/cmdb/firewall.schedule/group"
	PathVIPs           = "/api/v2/cmdb/firewall/vip"
	PathVIPGroups      = "/api/v2/cmdb/firewall/vipgrp"
	PathIPPools        = "/api/v2/cmdb/firewall/ippool"
	PathVIPs6          = "/api/v2/cmdb/firewall/vip6"
	PathVIPGroups6     = "/api/v2/cmdb/firewall/vipgrp6"
	PathIPPools6       = "/api/v2/cmdb/firewall/ippool6"
	PathVPNIPsec       = "/api/v2/monitor/vpn/ipsec"
	PathVPNPhase1      = "/api/v2/cmdb/vpn.ipsec/phase1-interface"
	PathVPNPhase2      = "/api/v2/cmdb/vpn.ipsec/phase2-interface"
	PathARP            = "/api/v2/monitor/network/arp"
	PathDHCP           = "/api/v2/monitor/system/dhcp"
	PathRoute          = "/api/v2/monitor/router/lookup"
	PathLicenses       = "/api/v2/monitor/license/status"
	PathCertificates   = "/api/v2/monitor/system/available-certificates"
)

// AllPaths lists every path the connector reads, for docs and the mock API.
var AllPaths = []string{
	PathSystemStatus, PathInterfaces, PathZones, PathSDWAN, PathAdminRules, PathSettings, PathPolicies, PathPolicyHits,
	PathAddresses, PathAddrGroups, PathAddresses6, PathAddrGroups6, PathServices, PathServiceGroups, PathSchedules, PathScheduleGroups, PathVPNIPsec, PathVPNPhase1, PathVPNPhase2,
	PathVIPs, PathVIPGroups, PathIPPools, PathVIPs6, PathVIPGroups6, PathIPPools6, PathARP, PathDHCP, PathRoute, PathLicenses, PathCertificates,
}

type nameRef struct {
	Name string `json:"name"`
}

func names(refs []nameRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.Name != "" {
			out = append(out, r.Name)
		}
	}
	return out
}

// errNotNumber does not quote the text, because it comes from the device.
var errNotNumber = errors.New("expected a number in the usual range, got something else")

// flexInt decodes numbers that FortiOS sometimes sends as strings.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*f = flexInt(n)
		return nil
	}
	n, err := strconv.ParseFloat(s, 64)
	// ParseFloat also takes "NaN" and "Inf". Neither they nor a number that is
	// too large have a whole number to turn into.
	if err != nil || math.IsNaN(n) || math.Abs(n) >= 1<<63 {
		return errNotNumber
	}
	*f = flexInt(n)
	return nil
}

// maybeInt is a flexInt that stays nil when the FortiGate sent no number.
type maybeInt struct{ n *int64 }

func (m *maybeInt) UnmarshalJSON(b []byte) error {
	if s := strings.Trim(string(b), `"`); s == "" || s == "null" {
		m.n = nil
		return nil
	}
	var f flexInt
	if err := f.UnmarshalJSON(b); err != nil {
		return err
	}
	n := int64(f)
	m.n = &n
	return nil
}

// SystemStatus is the trimmed answer of get_device_status.
type SystemStatus struct {
	VersionNote string `json:"version_note,omitempty"`
	devicetls.Certificate
	Device   string         `json:"device"`
	Hostname string         `json:"hostname"`
	Model    string         `json:"model"`
	Firmware string         `json:"firmware"`
	Support  VersionSupport `json:"firmware_support"`
	Build    int            `json:"build,omitempty"`
	Serial   string         `json:"serial"`
	VDOM     string         `json:"vdom,omitempty"`
	NotSent  []string       `json:"not_sent,omitempty"` // what the FortiGate left out
}

// SystemStatus reads model, hostname and firmware.
func (c *Client) SystemStatus(ctx context.Context) (*SystemStatus, error) {
	var r struct {
		ModelName   string `json:"model_name"`
		ModelNumber string `json:"model_number"`
		Model       string `json:"model"`
		Hostname    string `json:"hostname"`
	}
	ctx, shown := devicetls.Look(ctx)
	env, err := c.get(ctx, PathSystemStatus, &r)
	if err != nil {
		return nil, err
	}
	model := strings.TrimSpace(r.ModelName + " " + r.ModelNumber)
	if model == "" {
		model = r.Model
	}
	var left []string
	for _, f := range [][2]string{{"hostname", r.Hostname}, {"model", model}, {"serial", env.Serial}, {"version", string(env.Version)}} {
		if f[1] == "" {
			left = append(left, f[0])
		}
	}
	if env.Build == 0 {
		left = append(left, "build")
	}
	return &SystemStatus{
		NotSent:     left,
		VersionNote: VersionNote(string(env.Version)),
		Certificate: shown.Certificate(c.now(), c.pinned),
		Device:      c.name, Hostname: r.Hostname, Model: model,
		Firmware: string(env.Version), Support: SupportOf(string(env.Version), c.now()), Build: env.Build, Serial: env.Serial, VDOM: env.VDOM,
	}, nil
}

// Interface is one trimmed interface.
type Interface struct {
	Name        string   `json:"name"`
	Alias       string   `json:"alias,omitempty"`
	Type        string   `json:"type,omitempty"`
	Role        string   `json:"role,omitempty"`
	Zones       []string `json:"zones,omitempty"` // only list_interfaces fills it
	Status      string   `json:"status,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Address     string   `json:"address,omitempty"`
	AdminAccess []string `json:"admin_access,omitempty"`
	// IPv6 and each further address have admin access of their own.
	AdminAccess6    []string        `json:"admin_access_ipv6,omitempty"`
	SecondAddresses []SecondAddress `json:"second_addresses,omitempty"`

	VDOM        string   `json:"vdom,omitempty"`
	Description string   `json:"description,omitempty"`
	NotSent     []string `json:"not_sent,omitempty"` // fields the FortiGate left out

	accessUnread bool // one of the lists of admin access is a text that can't be split into names
	// parts are the ports of an aggregate or redundant interface. "" stands for one without a name.
	parts []string
	own   []netip.Addr // its IPv6 addresses, and those that it shares with another FortiGate (VRRP)
}

// SecondAddress is a further IPv4 address of an interface.
type SecondAddress struct {
	Address     string   `json:"address,omitempty"`
	AdminAccess []string `json:"admin_access,omitempty"`
}

// Interfaces lists interfaces.
func (c *Client) Interfaces(ctx context.Context) ([]Interface, error) {
	var raw []entry[struct {
		Name        string `json:"name"`
		Alias       string `json:"alias"`
		Type        string `json:"type"`
		Role        string `json:"role"`
		Status      string `json:"status"`
		Mode        string `json:"mode"`
		IP          string `json:"ip"`
		AllowAccess string `json:"allowaccess"`
		VDOM        string `json:"vdom"`
		Description string `json:"description"`
		Member      []struct {
			Name string `json:"interface-name"`
		} `json:"member"`
	}]
	if _, err := c.get(ctx, PathInterfaces, &raw); err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(raw))
	for _, e := range raw {
		r := e.raw
		access, read := accessNames(ctx, r.AllowAccess)
		left := e.notSent("name", "type", "role", "status", "mode", "ip", "allowaccess", "vdom")
		access6, read6, sent := accessIn(ctx, e.all["ipv6"], "ip6-allowaccess")
		if !sent {
			left = append(left, "ip6-allowaccess")
		}
		var second []SecondAddress
		if e.all[secondaryIP] != "disable" { // then FortiOS uses none of them
			list, ok := e.all["secondaryip"].([]any)
			for _, x := range list {
				names, readable, sent := accessIn(ctx, x, "allowaccess")
				o, _ := x.(map[string]any)
				ip, _ := o["ip"].(string)
				second = append(second, SecondAddress{interfaceAddress(ip), names})
				read, ok = read && readable, ok && sent
			}
			if !ok {
				left = append(left, "secondaryip")
			}
		}
		var parts []string
		for _, m := range r.Member {
			parts = append(parts, m.Name)
		}
		if e.notSent("member") != nil {
			parts = append(parts, "")
		}
		out = append(out, Interface{
			parts: parts, own: ownAddresses(e.all), NotSent: left, AdminAccess6: access6, SecondAddresses: second,
			Name: r.Name, Alias: r.Alias, Type: r.Type, Role: r.Role, Status: r.Status,
			Mode: r.Mode, Address: interfaceAddress(r.IP), AdminAccess: access, accessUnread: !read || !read6,
			VDOM: r.VDOM, Description: r.Description,
		})
	}
	return out, ctx.Err()
}

// ownAddresses are the addresses of an interface that stand in no field of an answer.
func ownAddresses(all map[string]any) (own []netip.Addr) {
	add := func(part any, field string) {
		o, _ := part.(map[string]any)
		text, _ := o[field].(string)
		text, _, _ = strings.Cut(text, "/")
		if ip, err := netip.ParseAddr(text); err == nil && !ip.IsUnspecified() {
			own = append(own, ip)
		}
	}
	each := func(list any, field string) {
		entries, _ := list.([]any)
		for _, one := range entries {
			add(one, field)
		}
	}
	six, _ := all["ipv6"].(map[string]any)
	add(six, "ip6-address")
	each(six["ip6-extra-addr"], "prefix")
	each(six["vrrp6"], "vrip6")
	each(all["vrrp"], "vrip")
	return own
}

// accessIn reads the admin access in a part of an interface. sent is false when it isn't there.
func accessIn(ctx context.Context, part any, field string) (names []string, readable, sent bool) {
	o, _ := part.(map[string]any)
	text, sent := o[field].(string)
	names, readable = accessNames(ctx, text)
	return names, readable, sent
}

// ScheduleEnds reads when each one-time schedule ends, and each group that holds only such ones. The
// zero time means that it ends, but the FortiGate didn't say clearly when. Recurring schedules have
// no end and are not in the result. A name that the FortiGate left out is "", and then every name
// that is not in the result can be that one. With an error it holds what could be read.
func (c *Client) ScheduleEnds(ctx context.Context) (map[string]time.Time, error) {
	ends, _, err := c.schedules(ctx)
	return ends, err
}

// schedules is ScheduleEnds, with the times in which each of them applies. A schedule of which the
// FortiGate didn't say clearly when it starts and ends has no times, and neither has a group with it.
func (c *Client) schedules(ctx context.Context) (out map[string]time.Time, times map[string][]string, _ error) {
	var schedules []struct {
		Name  string  `json:"name"`
		Start flexInt `json:"start-utc"`
		End   flexInt `json:"end-utc"`
	}
	if _, err := c.get(ctx, PathSchedules, &schedules); err != nil {
		return nil, nil, err
	}
	out, times = map[string]time.Time{}, map[string][]string{}
	for _, s := range schedules {
		out[s.Name] = time.Time{}
		if s.Name != "" && s.End > 0 && s.End <= lastTime {
			out[s.Name] = time.Unix(int64(s.End), 0).UTC()
			if s.Start > 0 && s.Start <= lastTime {
				times[s.Name] = []string{fmt.Sprintf("%d-%d", s.Start, s.End)}
			}
		}
	}
	var groups []struct {
		Name    string    `json:"name"`
		Members []nameRef `json:"member"`
	}
	if _, err := c.get(ctx, PathScheduleGroups, &groups); err != nil {
		return out, times, err
	}
	_, nameless := out[""]
	for _, g := range groups {
		var last time.Time
		ends, clear := true, g.Name != ""
		var all []string
		known := ends && clear
		for _, m := range g.Members {
			end, once := out[m.Name]
			ends, clear = ends && (once || nameless || m.Name == ""), clear && !end.IsZero()
			all, known = append(all, times[m.Name]...), known && times[m.Name] != nil
			if end.After(last) {
				last = end
			}
		}
		if !clear {
			last = time.Time{}
		}
		if ends || g.Name == "" {
			out[g.Name] = last
		}
		if known && all != nil {
			times[g.Name] = sorted(all)
		}
	}
	return out, times, nil
}

// Zones reads which interfaces are in which zone. A policy can name a zone in place of an
// interface. A name that the FortiGate left out, of a zone or of a member, is "".
func (c *Client) Zones(ctx context.Context) (map[string][]string, error) {
	zones, _, err := c.zonesIn(ctx)
	return zones, err
}

// zonesIn is Zones, with the VDOM that they are from.
func (c *Client) zonesIn(ctx context.Context) (zones map[string][]string, vdom string, err error) {
	var raw []entry[struct {
		Name       string `json:"name"`
		Interfaces []struct {
			Name string `json:"interface-name"`
		} `json:"interface"`
	}]
	env, err := c.get(ctx, PathZones, &raw)
	if err != nil {
		return nil, "", err
	}
	zones = map[string][]string{}
	for _, z := range raw {
		if z.notSent("interface") != nil {
			zones[z.raw.Name] = append(zones[z.raw.Name], "")
		}
		for _, i := range z.raw.Interfaces {
			zones[z.raw.Name] = append(zones[z.raw.Name], i.Name)
		}
	}
	return zones, env.VDOM, nil
}

// SDWANZones reads the same for the zones of SD-WAN, which have a place of their own.
func (c *Client) SDWANZones(ctx context.Context) (map[string][]string, error) {
	zones, _, err := c.sdwanZonesIn(ctx)
	// The review takes a zone in this list for one whose members it knows.
	maps.DeleteFunc(zones, func(_ string, members []string) bool { return len(members) == 0 })
	return zones, err
}

// sdwanZonesIn has the zones without a member too, because a member can come without its zone.
func (c *Client) sdwanZonesIn(ctx context.Context) (zones map[string][]string, vdom string, err error) {
	var sdwan struct {
		// A key without the right for the network gets empty lists here, without a mark. The
		// FortiGate always has at least its own zone virtual-wan-link.
		Zones   *[]any `json:"zone"`
		Members *[]struct {
			Interface string `json:"interface"`
			Zone      string `json:"zone"`
		} `json:"members"`
	}
	env, err := c.get(ctx, PathSDWAN, &sdwan)
	if err != nil {
		return nil, "", err
	}
	if sdwan.Zones == nil || sdwan.Members == nil {
		return nil, "", fmt.Errorf("FortiGate %s: GET %s: the FortiGate left out the zones or their members", c.name, PathSDWAN)
	}
	if len(*sdwan.Zones) == 0 {
		return nil, "", fmt.Errorf("FortiGate %s: GET %s: the FortiGate sent no SD-WAN zone at all, not even its own, so they could not be read; check that the API admin's profile may read Network", c.name, PathSDWAN)
	}
	zones = map[string][]string{}
	for _, z := range *sdwan.Zones {
		fields, _ := z.(map[string]any)
		name, _ := fields["name"].(string) // empty when the FortiGate left it out
		zones[name] = []string{}
	}
	for _, m := range *sdwan.Members {
		zones[m.Zone] = append(zones[m.Zone], m.Interface)
	}
	return zones, env.VDOM, nil
}

// maxAccess is the longest list of admin access that the relay reads, in bytes. All that FortiOS has
// fit in about 100.
const maxAccess = 1000

// accessNames splits FortiOS "ping https ssh" into its names. Text that the
// relay's output check would remove stays in one piece: cut into words, it
// would pass that check. Of a text that is far too long nothing is shown. ok is false for both.
func accessNames(ctx context.Context, s string) (names []string, ok bool) {
	if len(s) > maxAccess {
		return []string{guard.LeftOut("length")}, false
	}
	clean, reason := guard.Text(ctx, s)
	if reason != "" {
		return []string{s}, false
	}
	return strings.Fields(clean), true
}

// Policy is one trimmed firewall policy, in the order the FortiGate checks them.
type Policy struct {
	ID               int      `json:"id"`
	Name             string   `json:"name,omitempty"`
	Enabled          bool     `json:"enabled"`
	Action           string   `json:"action"`
	From             []string `json:"from"`
	To               []string `json:"to"`
	Sources          []string `json:"sources,omitempty"`
	Destinations     []string `json:"destinations,omitempty"`
	Sources6         []string `json:"sources6,omitempty"`
	Destinations6    []string `json:"destinations6,omitempty"`
	InternetServices []string `json:"internet_services,omitempty"`        // as the destination
	SourceServices   []string `json:"source_internet_services,omitempty"` // in place of sources
	Services         []string `json:"services,omitempty"`
	Users            []string `json:"users,omitempty"`
	Schedule         string   `json:"schedule,omitempty"`
	NAT              bool     `json:"nat"`
	Logging          string   `json:"logging"`
	SecurityProfiles []string `json:"security_profiles,omitempty"`
	NoProfileChosen  bool     `json:"no_profile_chosen,omitempty"` // security profiles are switched on, but there is none
	ProfileGroup     string   `json:"profile_group,omitempty"`     // it then holds all profiles, the one for encrypted traffic too
	SSLInspection    string   `json:"ssl_inspection,omitempty"`    // the profile that says whether it looks into encrypted traffic
	InspectionMode   string   `json:"inspection_mode,omitempty"`   // flow or proxy
	Negated          bool     `json:"negated,omitempty"`
	OtherLimits      []string `json:"other_limits,omitempty"` // what else has to be true for the policy to apply
	Expires          string   `json:"expires,omitempty"`      // the policy ends then
	Unsure           []string `json:"unsure,omitempty"`       // the filters of which nobody can tell whether the policy fits

	NotSent []string `json:"not_sent,omitempty"` // fields the FortiGate left out: unknown, not off

	// Internet services for IPv6, which stand in other_limits, take the place of its addresses.
	from6, to6   []string
	negatedLists []string // the fields behind negated

	againstAttacks bool                // IPS or a web application firewall is chosen
	alsoNames      map[string][]string // address objects in other fields than the lists, by the field
	alsoNegated    []string            // those of these fields that mean everything but the objects
	alsoUnclear    []string            // those of them that have an entry without a name, and their switches that the FortiGate left out
	textLeftOut    bool                // the FortiGate left out the name or the comment, which only a search needs
	profiles       []string            // each of SecurityProfiles with its field, because most are called "default"
	ownServices    bool                // it names internet services that somebody set up, and the relay doesn't read what is in them
	unsaid         bool                // one of OtherLimits is there without its value
	toProxy        bool                // the rules of the web proxy decide about its web traffic
	inbound        bool                // for the action ipsec: what comes out of the VPN may pass too
	outbound       bool                // for the action ipsec: what fits goes into the VPN
	who            []string            // each of Users with its field, because a user and a group can have the same name

	// What the review found in the address objects, see lookInside.
	inside       string
	unclearLists []string

	handling *handling // only for a review that proposes changes

	ends    time.Time // the moment behind expires
	Comment string    `json:"comment,omitempty"`
}

// MarshalJSON leaves out what the FortiGate didn't send, where the zero value would say something.
func (p Policy) MarshalJSON() ([]byte, error) {
	type plain Policy
	return json.Marshal(struct {
		ID      *int  `json:"id,omitempty"`
		Enabled *bool `json:"enabled,omitempty"`
		NAT     *bool `json:"nat,omitempty"`
		plain
	}{known(p.ID, "policyid", p.NotSent), known(p.Enabled, "status", p.NotSent), known(p.NAT, "nat", p.NotSent), plain(p)})
}

// The fields the relay counts on. The first two lists say which traffic a policy is for,
// together with those of limits.go.
var (
	policyLists = []string{"srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "users", "groups", "fsso-groups"}
	matchFields = []string{"status", "action", "srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service", "internet-service-src"}
	showFields  = []string{"policyid", "schedule", "nat", "logtraffic", "utm-status", "ssl-ssh-profile", "inspection-mode",
		"av-profile", "webfilter-profile", "ips-sensor", "application-list", "profile-type", "profile-group"}
)

// profileFields name the security profiles a policy can have. The first four are the usual ones.
var profileFields = []string{"av-profile", "webfilter-profile", "ips-sensor", "application-list",
	"dnsfilter-profile", "emailfilter-profile", "file-filter-profile", "dlp-profile", "videofilter-profile", "waf-profile", "icap-profile", "voip-profile", "ips-voip-filter",
	"ssh-filter-profile", "cifs-profile", "casb-profile", "sctp-filter-profile", "diameter-filter-profile", "virtual-patch-profile"}

// inspected reports whether a security profile looks at the traffic of the policy.
func (p Policy) inspected() bool { return len(p.SecurityProfiles) > 0 || p.ProfileGroup != "" }

type rawPolicy struct {
	PolicyID       int       `json:"policyid"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	Action         string    `json:"action"`
	SrcIntf        []nameRef `json:"srcintf"`
	DstIntf        []nameRef `json:"dstintf"`
	SrcAddr        []nameRef `json:"srcaddr"`
	DstAddr        []nameRef `json:"dstaddr"`
	SrcAddr6       []nameRef `json:"srcaddr6"`
	DstAddr6       []nameRef `json:"dstaddr6"`
	Service        []nameRef `json:"service"`
	Groups         []nameRef `json:"groups"`
	Users          []nameRef `json:"users"`
	FSSOGroups     []nameRef `json:"fsso-groups"` // groups of a directory such as Active Directory
	Schedule       string    `json:"schedule"`
	NAT            string    `json:"nat"`
	LogTraffic     string    `json:"logtraffic"`
	UTMStatus      string    `json:"utm-status"`
	ProfileType    string    `json:"profile-type"`
	ProfileGroup   string    `json:"profile-group"`
	SSLSSHProfile  string    `json:"ssl-ssh-profile"`
	InspectionMode string    `json:"inspection-mode"`
	Comments       string    `json:"comments"`
}

// Policies lists firewall policies in evaluation order.
func (c *Client) Policies(ctx context.Context) ([]Policy, error) {
	policies, _, err := c.policiesIn(ctx)
	return policies, err
}

// policiesIn is Policies, with the VDOM that they are from.
func (c *Client) policiesIn(ctx context.Context) (all []Policy, vdom string, err error) {
	var raw []entry[rawPolicy]
	env, err := c.get(ctx, PathPolicies, &raw)
	if err != nil {
		return nil, "", err
	}
	all = policiesOf(raw, string(env.Version))
	if ctx.Value(proposesKey{}) != nil {
		for i := range all {
			all[i].handling = handlingIn(raw[i].all)
		}
	}
	return all, env.VDOM, nil
}

// policiesOf reads the rules out of what a FortiGate with this version sends.
func policiesOf(raw []entry[rawPolicy], version string) []Policy {
	needed := slices.Concat(matchFields, showFields, LimitFields(version))
	out := make([]Policy, 0, len(raw))
	for _, e := range raw {
		r := e.raw
		p := Policy{
			NotSent: append(e.without(policyLists...), e.notSent(needed...)...), textLeftOut: e.notSent("name", "comments") != nil,
			ID: r.PolicyID, Name: r.Name, Enabled: r.Status != "disable", Action: r.Action,
			From: names(r.SrcIntf), To: names(r.DstIntf),
			Sources: names(r.SrcAddr), Destinations: names(r.DstAddr),
			Sources6: names(r.SrcAddr6), Destinations6: names(r.DstAddr6),
			Services: names(r.Service), Schedule: r.Schedule,
			NAT: r.NAT == "enable", Logging: r.LogTraffic, Comment: r.Comments,
			SSLInspection: r.SSLSSHProfile, InspectionMode: r.InspectionMode,
		}
		on := func(field string) bool { return e.all[field] == "enable" }
		p.toProxy, p.outbound, p.inbound = on("http-policy-redirect") || on("ssh-policy-redirect") || on("ztna-policy-redirect"), on("outbound"), e.all["inbound"] != "disable"
		if r.Action == "accept" { // it means something only in a policy that blocks
			p.NotSent = slices.DeleteFunc(p.NotSent, func(f string) bool { return f == "match-vip" })
		}
		group := r.ProfileType == "group"
		if group { // the policy's own profiles don't count then
			p.SSLInspection = ""
		}
		if p.Action == "" && !slices.Contains(p.NotSent, "action") {
			p.Action = "deny"
		}
		if p.Logging == "" && !slices.Contains(p.NotSent, "logtraffic") {
			p.Logging = "utm"
		}
		p.Users = append(append(names(r.Users), names(r.Groups)...), names(r.FSSOGroups)...)
		for field, list := range map[string][]nameRef{"users": r.Users, "groups": r.Groups, "fsso-groups": r.FSSOGroups} {
			for _, name := range names(list) {
				p.who = append(p.who, field+": "+name)
			}
		}
		limits(e.all, version, &p)
		if r.UTMStatus == "enable" {
			if group {
				p.ProfileGroup = r.ProfileGroup
			} else {
				for _, f := range profileFields {
					if name, _ := e.all[f].(string); name != "" {
						p.SecurityProfiles = append(p.SecurityProfiles, name)
						p.profiles = append(p.profiles, f+": "+name)
						p.againstAttacks = p.againstAttacks || f == "ips-sensor" || f == "waf-profile"
					}
				}
			}
			p.NoProfileChosen = !p.inspected()
		}
		out = append(out, p)
	}
	return out
}

// PolicyHits are the counters of one policy since the last counter reset.
type PolicyHits struct {
	ID             int        `json:"id"`
	HitCount       *int64     `json:"hit_count,omitempty"` // nil when the FortiGate sent none
	Bytes          *int64     `json:"bytes,omitempty"`
	ActiveSessions *int64     `json:"active_sessions,omitempty"`
	FirstUsed      *time.Time `json:"first_used,omitempty"`
	LastUsed       *time.Time `json:"last_used,omitempty"`
	NotSent        []string   `json:"not_sent,omitempty"` // fields the FortiGate left out
}

// MarshalJSON leaves out the number of a policy that the FortiGate didn't send.
func (h PolicyHits) MarshalJSON() ([]byte, error) {
	type plain PolicyHits
	return json.Marshal(struct {
		ID *int `json:"id,omitempty"`
		plain
	}{known(h.ID, "policyid", h.NotSent), plain(h)})
}

// PolicyHits reads hit counters for all policies.
func (c *Client) PolicyHits(ctx context.Context) ([]PolicyHits, error) {
	var raw []entry[struct {
		PolicyID       flexInt  `json:"policyid"`
		HitCount       maybeInt `json:"hit_count"`
		Bytes          maybeInt `json:"bytes"`
		ActiveSessions maybeInt `json:"active_sessions"`
		FirstUsed      flexInt  `json:"first_used"`
		LastUsed       flexInt  `json:"last_used"`
	}]
	if _, err := c.get(ctx, PathPolicyHits, &raw); err != nil {
		return nil, err
	}
	out := make([]PolicyHits, 0, len(raw))
	for _, e := range raw {
		r, fields := e.raw, []string{"policyid", "hit_count", "bytes", "active_sessions"}
		if r.HitCount.n != nil && *r.HitCount.n > 0 { // a policy without hits has no time either
			fields = append(fields, "first_used", "last_used")
		}
		if max(r.FirstUsed, r.LastUsed) > lastTime {
			return nil, fmt.Errorf("FortiGate %s: GET %s: unexpected results: a time after the year 9999", c.name, PathPolicyHits)
		}
		out = append(out, PolicyHits{
			NotSent: e.notSent(fields...),
			ID:      int(r.PolicyID), HitCount: r.HitCount.n, Bytes: r.Bytes.n, ActiveSessions: r.ActiveSessions.n,
			FirstUsed: unixPtr(int64(r.FirstUsed)), LastUsed: unixPtr(int64(r.LastUsed)),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// lastTime is the last second of the year 9999. JSON has no later times.
const lastTime = 253402300799

func unixPtr(s int64) *time.Time {
	if s <= 0 {
		return nil
	}
	t := time.Unix(s, 0).UTC()
	return &t
}

// Address is one address object or address group. Its name can be any text, such as "Vault-Secrets".
// So the address doesn't stand under "value", where the guard would take it for a secret of that name.
type Address struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Value     string   `json:"address,omitempty"`
	Members   []string `json:"members,omitempty"`
	Excluded  []string `json:"excluded_members,omitempty"` // what the group leaves out again
	Interface string   `json:"interface,omitempty"`
	Comment   string   `json:"comment,omitempty"`
	NotSent   []string `json:"not_sent,omitempty"` // fields the FortiGate left out
	Unsure    bool     `json:"unsure,omitempty"`   // nobody can tell whether the search fits it

	textLeftOut bool // the FortiGate left out the comment or the interface, which only a search needs
}

// Addresses lists IPv4 address objects and address groups.
func (c *Client) Addresses(ctx context.Context) ([]Address, error) {
	var raw []entry[struct {
		Name                string `json:"name"`
		Type                string `json:"type"`
		Subnet              string `json:"subnet"`
		StartIP             string `json:"start-ip"`
		EndIP               string `json:"end-ip"`
		FQDN                string `json:"fqdn"`
		Country             string `json:"country"`
		Wildcard            string `json:"wildcard"`
		AssociatedInterface string `json:"associated-interface"`
		Comment             string `json:"comment"`
	}]
	if _, err := c.get(ctx, PathAddresses, &raw); err != nil {
		return nil, err
	}
	var groups []entry[struct {
		Name          string    `json:"name"`
		Member        []nameRef `json:"member"`
		Exclude       string    `json:"exclude"`
		ExcludeMember []nameRef `json:"exclude-member"`
		Comment       string    `json:"comment"`
	}]
	if _, err := c.get(ctx, PathAddrGroups, &groups); err != nil {
		return nil, err
	}
	out := make([]Address, 0, len(raw))
	for _, e := range raw {
		r := e.raw
		a := Address{Name: r.Name, Kind: r.Type, Interface: r.AssociatedInterface, Comment: r.Comment}
		fields := []string{"name", "type"}
		switch r.Type {
		case "", "ipmask":
			if e.all["type"] == nil {
				break // nobody knows what it is
			}
			fields = append(fields, "subnet")
			a.Kind = "subnet"
			a.Value = ipMaskToPrefix(r.Subnet)
		case "iprange":
			fields = append(fields, "start-ip", "end-ip")
			a.Kind = "range"
			if e.notSent("start-ip", "end-ip") == nil {
				a.Value = r.StartIP + "-" + r.EndIP
			}
		case "fqdn":
			fields = append(fields, "fqdn")
			a.Value = r.FQDN
		case "geography":
			fields = append(fields, "country")
			a.Kind = "country"
			a.Value = r.Country
		case "wildcard":
			fields = append(fields, "wildcard")
			a.Value = r.Wildcard
		}
		a.NotSent, a.textLeftOut = e.notSent(fields...), e.notSent("associated-interface", "comment") != nil
		out = append(out, a)
	}
	for _, g := range groups {
		a := Address{Name: g.raw.Name, Kind: "group", Members: names(g.raw.Member), Comment: g.raw.Comment, NotSent: append(g.notSent("name"), g.without("member")...), textLeftOut: g.notSent("comment") != nil}
		switch g.raw.Exclude {
		case "disable":
		case "enable":
			a.Excluded = names(g.raw.ExcludeMember)
			a.NotSent = append(a.NotSent, g.without("exclude-member")...)
		default: // left out, or a value that nobody knows
			a.NotSent = append(a.NotSent, "exclude")
		}
		out = append(out, a)
	}
	return out, nil
}

// Service is one custom service or service group.
type Service struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Protocol string   `json:"protocol,omitempty"`
	Number   *int64   `json:"protocol_number,omitempty"` // for protocol IP: 0 is every protocol
	ICMPType *int64   `json:"icmp_type,omitempty"`       // nil is every type, 0 is a type of its own
	ICMPCode *int64   `json:"icmp_code,omitempty"`
	TCP      string   `json:"tcp,omitempty"`
	UDP      string   `json:"udp,omitempty"`
	SCTP     string   `json:"sctp,omitempty"`
	UDPLite  string   `json:"udp_lite,omitempty"`       // since FortiOS 7.6
	OnlyTo   []string `json:"only_to,omitempty"`        // the destinations it is limited to: an address, a range or a DNS name
	ByApp    bool     `json:"by_application,omitempty"` // it is only for certain applications
	Members  []string `json:"members,omitempty"`
	Category string   `json:"category,omitempty"`
	Comment  string   `json:"comment,omitempty"`
	NotSent  []string `json:"not_sent,omitempty"` // fields the FortiGate left out
}

// Services lists custom services and service groups.
func (c *Client) Services(ctx context.Context) ([]Service, error) {
	var raw []entry[struct {
		Name     string   `json:"name"`
		Protocol string   `json:"protocol"`
		Number   maybeInt `json:"protocol-number"`
		ICMPType maybeInt `json:"icmptype"`
		ICMPCode maybeInt `json:"icmpcode"`
		TCP      string   `json:"tcp-portrange"`
		UDP      string   `json:"udp-portrange"`
		SCTP     string   `json:"sctp-portrange"`
		UDPLite  string   `json:"udplite-portrange"`
		IPRange  string   `json:"iprange"`
		FQDN     string   `json:"fqdn"`
		AppType  string   `json:"app-service-type"`
		Category string   `json:"category"`
		Comment  string   `json:"comment"`
	}]
	if _, err := c.get(ctx, PathServices, &raw); err != nil {
		return nil, err
	}
	var groups []entry[struct {
		Name    string    `json:"name"`
		Member  []nameRef `json:"member"`
		Comment string    `json:"comment"`
	}]
	if _, err := c.get(ctx, PathServiceGroups, &groups); err != nil {
		return nil, err
	}
	out := make([]Service, 0, len(raw))
	for _, e := range raw {
		r := e.raw
		s := Service{NotSent: e.notSent("name", "protocol"), Name: r.Name, Kind: "service", Protocol: r.Protocol, TCP: r.TCP, UDP: r.UDP, SCTP: r.SCTP, UDPLite: r.UDPLite, Category: r.Category, Comment: r.Comment}
		// Nobody saw yet whether every FortiGate sends these three, so a missing one is no doubt.
		if r.IPRange != "" && r.IPRange != "0.0.0.0" { // Fortinet's reference has 0.0.0.0 as the default
			s.OnlyTo = append(s.OnlyTo, r.IPRange)
		}
		if r.FQDN != "" {
			s.OnlyTo = append(s.OnlyTo, r.FQDN)
		}
		s.ByApp = r.AppType != "" && r.AppType != "disable" || holdsLess(ctx, PathServices, e.all) // both can make it fit less
		// The FortiGate sends these fields for other services too, where they mean nothing.
		switch r.Protocol {
		case "IP":
			s.NotSent = append(s.NotSent, e.notSent("protocol-number")...)
			s.Number = r.Number.n
		case "ICMP", "ICMP6":
			s.NotSent = append(s.NotSent, e.notSent("icmptype")...)
			s.ICMPType, s.ICMPCode = r.ICMPType.n, r.ICMPCode.n
			if s.ICMPType != nil { // for every type there is no code, and FortiOS sends none
				s.NotSent = append(s.NotSent, e.notSent("icmpcode")...)
			}
		default:
			if strings.HasPrefix(r.Protocol, "TCP") {
				s.NotSent = append(s.NotSent, e.notSent("tcp-portrange", "udp-portrange", "sctp-portrange")...)
				if strings.Contains(r.Protocol, "UDP-Lite") {
					s.NotSent = append(s.NotSent, e.notSent("udplite-portrange")...)
				}
			}
		}
		out = append(out, s)
	}
	for _, g := range groups {
		out = append(out, Service{Name: g.raw.Name, Kind: "group", Members: names(g.raw.Member), Comment: g.raw.Comment, NotSent: append(g.notSent("name"), g.without("member")...),
			ByApp: holdsLess(ctx, PathServiceGroups, g.all)})
	}
	return out, nil
}

// Tunnel is one IPsec VPN tunnel with its phase 2 selectors.
type Tunnel struct {
	Name          string           `json:"name"`
	RemoteGateway string           `json:"remote_gateway,omitempty"`
	Status        string           `json:"status"`
	UpSelectors   *int             `json:"up_selectors,omitempty"` // nil when the FortiGate left out the state of one
	Selectors     []TunnelSelector `json:"selectors,omitempty"`
	BytesIn       *int64           `json:"bytes_in,omitempty"`
	BytesOut      *int64           `json:"bytes_out,omitempty"`
	NotSent       []string         `json:"not_sent,omitempty"` // fields the FortiGate left out
}

// TunnelSelector is one phase 2 selector.
type TunnelSelector struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// VPNTunnels lists IPsec tunnels with their state.
func (c *Client) VPNTunnels(ctx context.Context) ([]Tunnel, error) {
	var raw []entry[struct {
		Name     string   `json:"name"`
		RGwy     string   `json:"rgwy"`
		InBytes  maybeInt `json:"incoming_bytes"`
		OutBytes maybeInt `json:"outgoing_bytes"`
		ProxyID  []entry[struct {
			P2Name string `json:"p2name"`
			Status string `json:"status"`
		}] `json:"proxyid"`
	}]
	if _, err := c.get(ctx, PathVPNIPsec, &raw); err != nil {
		return nil, err
	}
	out := make([]Tunnel, 0, len(raw))
	for _, e := range raw {
		r := e.raw
		t := Tunnel{NotSent: e.notSent("name", "rgwy", "incoming_bytes", "outgoing_bytes", "proxyid"), Name: r.Name, RemoteGateway: r.RGwy, BytesIn: r.InBytes.n, BytesOut: r.OutBytes.n, Status: "down"}
		up, strange := 0, false
		for _, p := range r.ProxyID {
			strange = strange || p.raw.Status != "up" && p.raw.Status != "down"
			t.Selectors = append(t.Selectors, TunnelSelector{Name: p.raw.P2Name, Status: p.raw.Status})
			for _, f := range p.notSent("p2name", "status") {
				if !slices.Contains(t.NotSent, f) {
					t.NotSent = append(t.NotSent, f)
				}
			}
			if p.raw.Status == "up" {
				up++
			}
		}
		switch {
		case slices.Contains(t.NotSent, "proxyid") || strange:
			t.Status = "unknown"
		case up > 0 && up == len(r.ProxyID):
			t.Status = "up"
		case up > 0:
			t.Status = "partly up"
		}
		if t.Status != "unknown" {
			t.UpSelectors = &up
		}
		out = append(out, t)
	}
	return out, nil
}

// looksOutside says what makes an interface look like a line to the internet although it has another
// role, or nothing. It is no proof: some companies use public addresses inside.
func (i Interface) looksOutside() string {
	if i.Role == "wan" || slices.Contains(i.NotSent, "role") || i.Status == "down" || slices.Contains([]string{"tunnel", "loopback", "vdom-link"}, i.Type) {
		return ""
	}
	if i.Mode == "pppoe" {
		return "PPPoE"
	}
	if public(i.Address) || slices.ContainsFunc(i.SecondAddresses, func(a SecondAddress) bool { return public(a.Address) }) {
		return "a public address"
	}
	return ""
}

// notPublic are the IPv4 addresses that nobody has on the internet, besides those that netip knows.
var notPublic = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4")}

// public reports whether "192.0.2.1/24" is an IPv4 address of the internet.
func public(address string) bool {
	p, err := netip.ParsePrefix(address)
	ip := p.Addr()
	return err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(notPublic, func(n netip.Prefix) bool { return n.Contains(ip) })
}

// interfaceAddress is ipMaskToPrefix, and empty for an interface without an address.
func interfaceAddress(s string) string {
	if a := ipMaskToPrefix(s); a != "0.0.0.0/0" {
		return a
	}
	return ""
}

// ipMaskToPrefix turns FortiOS "10.0.0.1 255.255.255.0" into "10.0.0.1/24".
// Anything it cannot parse is returned unchanged.
func ipMaskToPrefix(s string) string {
	f := strings.Fields(s)
	if len(f) != 2 {
		return s
	}
	ip, err1 := netip.ParseAddr(f[0])
	mask, err2 := netip.ParseAddr(f[1])
	if err1 != nil || err2 != nil || !ip.Is4() || !mask.Is4() {
		return s
	}
	m := mask.As4()
	bits := 0
	seenZero := false
	for _, b := range m {
		for i := 7; i >= 0; i-- {
			if b&(1<<i) != 0 {
				if seenZero {
					return s // not a contiguous mask
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	return netip.PrefixFrom(ip, bits).String()
}
