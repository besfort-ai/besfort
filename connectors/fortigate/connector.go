// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// deviceType is what the devices of this connector are.
const deviceType = "FortiGate"

// Connector holds the configured FortiGates and offers their tools.
type Connector struct {
	devices map[string]*Client
	order   []string
	now     func() time.Time

	possible checks.Possible // see Proposes
}

// New builds a connector for the given devices.
func New(clients ...*Client) (*Connector, error) {
	c := &Connector{devices: map[string]*Client{}, now: func() time.Time { return time.Now().UTC() }}
	for _, cl := range clients {
		if _, dup := c.devices[cl.Name()]; dup {
			return nil, fmt.Errorf("FortiGate: device name %q used twice", cl.Name())
		}
		c.devices[cl.Name()] = cl
		c.order = append(c.order, cl.Name())
	}
	sort.Strings(c.order)
	return c, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "fortigate" }

// ask is Device for a call, whose record then names the device.
func (c *Connector) ask(ctx context.Context, name string) (*Client, error) {
	d, err := c.Device(name)
	if d != nil {
		sdk.Asks(ctx, d.Name())
	}
	return d, err
}

// Device picks a device by name. An empty name works when exactly one device is configured. For an
// [Unusable] one the error says why.
func (c *Connector) Device(name string) (*Client, error) {
	if name == "" {
		if len(c.order) == 1 {
			d := c.devices[c.order[0]]
			return d, d.unusable
		}
		if len(c.order) == 0 {
			return nil, errors.New("no device is configured")
		}
		return nil, fmt.Errorf("several devices are configured; pass device, one of: %s", strings.Join(c.order, ", "))
	}
	d, ok := c.devices[name]
	if !ok {
		return nil, fmt.Errorf("unknown device %q; configured: %s", name, strings.Join(c.order, ", "))
	}
	return d, d.unusable
}

// DeviceArg is the argument every tool takes.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// PageArgs adds paging to list tools, so large configs fit a model's context.
type PageArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// ReviewArgs adds paging to the review.
type ReviewArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many findings. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many findings. Default 100, at most 200."`
	Check  string `json:"check,omitempty" jsonschema:"Only the findings of this check, by its id, such as FGT-006 on a FortiGate or OPN-004 on an OPNsense, both for rules that never apply. The error for an unknown id names all of them."`
}

// PolicyArgs filters list_firewall_rules.
type PolicyArgs struct {
	Device        string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	PolicyID      int    `json:"rule_id,omitempty" jsonschema:"Return only the rule (policy) with this ID."`
	From          string `json:"from_interface,omitempty" jsonschema:"Only rules for traffic that comes in on this interface or zone."`
	To            string `json:"to_interface,omitempty" jsonschema:"Only rules for traffic that goes out on this interface or zone."`
	SourceIP      string `json:"source_ip,omitempty" jsonschema:"Only rules for traffic from this IP address. Both addresses must be IPv4, or both IPv6."`
	DestinationIP string `json:"destination_ip,omitempty" jsonschema:"Only rules for traffic to this IP address."`
	Search        string `json:"search,omitempty" jsonschema:"Only rules that have this text in a name, a comment, a service, an object or a profile, in upper or lower case. It does not look into groups: for an address use source_ip and destination_ip."`
	Offset        int    `json:"offset,omitempty" jsonschema:"Skip this many rules. Default 0."`
	Limit         int    `json:"limit,omitempty" jsonschema:"Return at most this many rules. Default 100, at most 500."`
}

// Page is a slice of a longer list.
type Page[T any] struct {
	VersionNote string `json:"version_note,omitempty"`
	Device      string `json:"device"`
	Total       int    `json:"total"`
	Offset      int    `json:"offset"`
	Items       []T    `json:"items"`
	More        bool   `json:"more"`
}

func page[T any](device string, all []T, offset, limit int) (*Page[T], error) {
	if offset < 0 || limit < 0 {
		return nil, &sdk.ArgError{Err: fmt.Errorf("offset and limit must not be negative")}
	}
	if limit == 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	p := &Page[T]{Device: device, Total: len(all), Offset: offset, Items: []T{}}
	if offset < len(all) {
		end := min(offset+limit, len(all))
		p.Items = all[offset:end]
		p.More = end < len(all)
	}
	return p, nil
}

// notedPage is a page of what the device just sent, with the note about its version.
func notedPage[T any](d *Client, all []T, offset, limit int) (*Page[T], error) {
	p, err := page(d.name, all, offset, limit)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p.VersionNote = VersionNote(d.version)
	return p, nil
}

// readNotes stands in the text of the tools, because an answer is read by an AI.
const readNotes = "If version_note is there, tell the user: this FortiOS version is not a tested one. not_sent names fields that the FortiGate left out: what depends on them is unknown, not empty, off or 0."

// forFortiGates starts the text of a tool: which kinds of devices it works for.
const forFortiGates = "Works for FortiGate firewalls. "

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return append([]*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			forFortiGates+"Model, hostname, firmware version and serial number of a device, and until when Fortinet makes regular fixes for this line of FortiOS and supports it (firmware_support). These dates come from a list in the relay, not from the FortiGate. They are not about the model. "+devicetls.ForTools+" "+readNotes,
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.SystemStatus(ctx)
			}),
		sdk.MustTool("list_interfaces", "List interfaces",
			forFortiGates+"Interfaces with role (lan, wan, dmz), zones, address, status and which admin access (https, ssh, ping) is allowed on them. A rule that names a zone counts for each interface in it. If zones_note is there, it says for which interfaces the zones are not known. "+readNotes,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.interfacesInZones(ctx, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_firewall_rules", "List firewall rules",
			forFortiGates+"Firewall rules (policies) in the order the FortiGate checks them: interfaces, addresses, services, action, logging, NAT and security profiles. ssl_inspection names the profile for encrypted traffic: with no-inspection or certificate-inspection the FortiGate doesn't look into it, so antivirus and IPS don't see what is inside, for example in HTTPS. With profile_group, that group holds all profiles, and this tool can't say what is in it. A policy applies only when everything in it fits, other_limits included, and only until expires. To find the rules for certain traffic, use the filters: they look into groups, ranges and zones, and keep a rule in doubt with unsure. users can name groups too, and the relay can't read who is in them: say so when somebody asks about one person. "+readNotes,
			sdk.Read, func(ctx context.Context, a PolicyArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				if err := a.check(d.shown(ctx)); err != nil {
					return nil, err
				}
				all, err := d.Policies(ctx)
				if err != nil {
					return nil, err
				}
				if a.filters() {
					return d.rulesFor(ctx, all, a)
				}
				if a.PolicyID != 0 {
					for _, p := range all {
						if p.ID == a.PolicyID {
							return notedPage(d, []Policy{p}, 0, 1)
						}
					}
					if slices.ContainsFunc(all, func(p Policy) bool { return p.missing([]string{"policyid"}) }) {
						return nil, fmt.Errorf("%s left out the numbers of policies, so policy %d can't be found; list all of them instead", d.Name(), a.PolicyID)
					}
					return nil, fmt.Errorf("policy %d not found on %s", a.PolicyID, d.Name())
				}
				return notedPage(d, all, a.Offset, a.Limit)
			}),
		sdk.MustTool("find_deciding_rule", "Which rule decides?",
			forFortiGates+"Says which firewall rule decides about certain traffic: from one IP address to another, to one port, or ping with protocol icmp and no port. Use it for questions such as whether somebody can reach a server or a printer, and why not. "+
				"result is what the rules do with the traffic: accept, deny, ipsec for a rule that sends it into a VPN, or not known. rule is the first one that fits for sure, and place is where it stands in the list. may_come_first are rules above it that can fit: unsure names what nobody can tell from here. "+
				"nearly are rules that fit in all but one thing, or that would fit if they came first. That is often what somebody looks for. Pass on what decision_note says. For the name of a computer, ask for its IP address. "+
				"One answer is for one address and one port only. For a whole network, use list_firewall_rules with from_interface and to_interface. For what the internet can reach, begin with list_nat_rules. "+readNotes,
			sdk.Read, func(ctx context.Context, a TrafficArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.Decide(ctx, a)
			}),
		sdk.MustTool("get_firewall_rule_hits", "Hit counters of firewall rules",
			forFortiGates+"Hit count, bytes and first and last use of each firewall rule (policy) since the counters were last reset. Hits, first and last use count new connections only, allowed or blocked: a rule with active_sessions is in use, and one with bytes but no hits was used. Before FortiOS 7.2.9, 7.4.5 and 7.6.1, what comes in through a rule with action ipsec is not counted. "+readNotes,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				all, err := d.PolicyHits(ctx)
				if err != nil {
					return nil, err
				}
				return notedPage(d, all, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_address_objects", "List address objects",
			forFortiGates+"Address objects and address groups, to resolve the names used in firewall rules. A group with excluded_members holds the addresses of its members without those of the excluded ones. To find a computer or a network by its name, comment or IP address, use search. "+readNotes,
			sdk.Read, func(ctx context.Context, a AddressArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				if err := a.check(d.shown(ctx)); err != nil {
					return nil, err
				}
				all, err := d.Addresses(ctx)
				if err != nil {
					return nil, err
				}
				if a.Search != "" {
					return d.objectsFor(ctx, all, a)
				}
				return notedPage(d, all, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_service_objects", "List service objects",
			forFortiGates+"Custom services and service groups with their ports, to resolve the names used in firewall rules. For protocol IP, protocol_number says which protocol, for example 47 for GRE, and 0 means every protocol and port. An ICMP service without icmp_type allows every type. only_to means that the service is only for these destinations, and by_application only for certain applications. Predefined services such as HTTPS are included when the FortiGate lists them as custom. "+readNotes,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				all, err := d.Services(ctx)
				if err != nil {
					return nil, err
				}
				return notedPage(d, all, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_nat_rules", "List address translation",
			forFortiGates+"Where traffic from outside is forwarded to, and which outside addresses computers inside can get. kind forward (virtual IP): traffic to outside goes to inside. With outside_ports only these ports are forwarded, to inside_ports; without them every port goes to the same port inside, and with protocol icmp only ping and other ICMP. outside 0.0.0.0 is the address of the interface itself. servers are behind a load balancer, whose protocol ip means all traffic; limits of single servers are not shown. inside_ipv6 and inside_ipv4 are targets of the other kind of address. type dns-translation forwards nothing, it changes the address in DNS answers. only_from, only_via and services limit it further; in not_sent, a limit may exist that nobody knows. Without inside, inside_ipv6, inside_ipv4 and servers, or with a server without an address, the relay can't read where it leads. Whether anything answers there, this list doesn't say. kind group: several forwards under one name. kind pool (IP pool): addresses for traffic that goes out. A forward lets nothing in by itself: a firewall rule has to name it, or its group, as destination, so look at list_firewall_rules too. enabled is missing when there is no such switch. An empty list does not mean that no address is changed: a firewall rule with nat gives computers the address of the interface, and central NAT is not in this list. "+readNotes,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				all, err := d.NATRules(ctx)
				if err != nil {
					return nil, err
				}
				return notedPage(d, all, a.Offset, a.Limit)
			}),
		sdk.MustTool("find_object_uses", "Where is an object used?",
			forFortiGates+"Finds the firewall rules, groups and virtual IPs that use an address object, a service, a virtual IP or a group, also through other groups. Use it before somebody changes or deletes an object. It needs the whole name, as list_address_objects, list_service_objects and list_nat_rules show it. This tool only reads and deletes nothing. It does not see every place: VPN, routes, interfaces and more can use an object too. So never say that an object is unused or can be deleted because this list is empty, and pass on what uses_note says. "+readNotes,
			sdk.Read, func(ctx context.Context, a UsesArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.Uses(ctx, a)
			}),
		sdk.MustTool("list_vpn_tunnels", "List VPN tunnels",
			forFortiGates+"IPsec VPN tunnels with remote gateway, state (up, partly up, down, or unknown when the FortiGate leaves it out) and traffic. Answers \"which tunnels are down?\" "+readNotes,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				all, err := d.VPNTunnels(ctx)
				if err != nil {
					return nil, err
				}
				return notedPage(d, all, a.Offset, a.Limit)
			}),
		sdk.MustTool("explain_vpn_tunnel", "Explain a VPN tunnel",
			forFortiGates+"Why is this IPsec VPN tunnel down, or why does nothing come through? It looks at one tunnel step by step: its settings, the interface it goes out on, the rules that let traffic in and out of it, and the connection. result of each step is fine, problem or not known. "+
				"It sees only this side, no log and no routes, and never the key. So it often can't name one reason for sure: say so, and do what next says. settings_to_compare and networks are what somebody has to compare with the other side. "+readNotes,
			sdk.Read, func(ctx context.Context, a TunnelArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.ExplainTunnel(ctx, a)
			}),
		sdk.MustTool("find_hardware_address", "Find a hardware address",
			forFortiGates+"Which hardware address (MAC address) belongs to this IP address or this computer? Use it for questions such as where a computer is plugged in: find_device_port, if there is such a tool, finds the switch port for a hardware address. It is for one computer, and there is no list of all. "+
				"The FortiGate has names only of computers that get their IP address from it, and it takes only a whole name. When it doesn't find one, try it with the domain or without it, or look for the IP address, for example with list_address_objects and search, and ask with that. "+
				"answer is \"found\", \"several\" or \"not found\". Not found does not mean that the computer is not there: say that its hardware address is not known, so its switch port is not known either. Then name no port as a possible place, also not from ports that went down. With several, name them all. Pass on what address_note says, and what stands in not_read. "+readNotes,
			sdk.Read, func(ctx context.Context, a HardwareArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.HardwareAddress(ctx, a)
			}),
		sdk.MustTool("review_firewall", "Review a firewall",
			forFortiGates+"Runs the read-only firewall review: rules that allow everything, services open to the internet, admin access on WAN interfaces, policies without logging or inspection, unused and shadowed policies. Returns findings sorted by severity, in pages: total, counts and counts_by_rule are about all findings, also those on other pages, and more says whether another page follows. When there are many, ask for one check at a time with check: total, findings, checks and not_checked are only about that one then, and the counts still about all. checks says for each id once why it matters and how to fix it. not_checked names the checks that could not be done, or not completely, and why: tell the user, because no finding there does not mean that all is fine. When a finding is about several policies, its field policies has the numbers of all of them. Explain the findings to the user and suggest fixes, but do not claim anything was changed. A server that is open to everybody on a usual port, such as HTTPS, is at most a low finding: name it when somebody asks what is open. If version_note is there, say it first.",
			sdk.Read, func(ctx context.Context, a ReviewArgs) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				if _, err := Checks.Find(a.Check); a.Check != "" && err != nil {
					return nil, err // before the device is asked
				}
				rep, err := c.Review(ctx, d)
				if err != nil {
					return nil, err
				}
				return rep.Page(a.Offset, a.Limit, a.Check)
			}),
	}, anysetting.Tools(forFortiGates, settingsNote, func(ctx context.Context, device string) (anysetting.Source, error) {
		d, err := c.ask(ctx, device)
		if err != nil {
			return nil, err
		}
		return settingsOf{d}, nil
	})...)
}

// Review reads what the review needs from one device and runs it.
func (c *Connector) Review(ctx context.Context, d *Client) (*Report, error) {
	status, err := d.SystemStatus(ctx)
	if err != nil {
		return nil, err
	}
	if c.possible != nil {
		ctx = context.WithValue(ctx, proposesKey{}, true)
	}
	policies, vdom, err := d.policiesIn(ctx)
	if err != nil {
		return nil, err
	}
	interfaces, err := d.Interfaces(ctx)
	unread := noRight(err) // the review goes on without them, and says what it could not check
	if err != nil && !unread {
		return nil, err
	}
	zones, zerr := d.Zones(ctx)
	sdwan, serr := d.SDWANZones(ctx)
	if zones == nil {
		zones = map[string][]string{}
	}
	for zone, members := range sdwan {
		zones[zone] = append(zones[zone], members...)
	}
	// Hit counters are helpful, not required: a profile without monitor access still gets a review.
	hits, herr := d.PolicyHits(ctx)
	if herr != nil {
		hits = nil
	}
	// Without them the review recognizes only some of FortiOS's own risky services by name.
	services, verr := d.Services(ctx)
	if verr != nil {
		services = nil
	}
	// Each object can hold the whole internet, whatever its name is.
	var addresses [2]map[string]AddressObject
	var aerr [2]error
	read := func(i int) {
		if six := i == 1; ownNames(policies, six) {
			addresses[i], aerr[i] = d.AddressObjects(ctx, six)
		}
	}
	read(0)
	if aerr[0] == nil {
		read(1)
	}
	var ends map[string]time.Time
	var times map[string][]string
	var eerr error
	if slices.ContainsFunc(policies, func(p Policy) bool { return p.Schedule != "" && p.Schedule != "always" }) {
		ends, times, eerr = d.schedules(ctx)
	}
	passwords, perr := d.PasswordPolicy(ctx)
	// Not right after a list for IPv4 that didn't come: after two questions in a row without an answer, the relay asks
	// nothing for a minute. Then the schedules would be missing, and a policy that has run out would look open.
	if aerr[0] != nil {
		read(1)
	}
	// Without the role WAN anywhere, and without a member of SD-WAN, the default route shows the way to the internet.
	// When nobody knows whether SD-WAN has members, one interface could hide that the others were not looked at.
	way, members := "", 0
	var werr error
	for _, m := range sdwan {
		members += len(m)
	}
	if d.backup == nil && members == 0 && len(interfaces) > 0 && !slices.ContainsFunc(interfaces, func(i Interface) bool { return i.Role == "wan" }) {
		if serr != nil {
			werr = errors.New("the relay could not read whether SD-WAN has members, so it did not ask for the default route")
		} else {
			way, werr = d.defaultRoute(ctx, interfaces, vdom)
		}
	}
	in := ReviewInput{
		DefaultRoute: way, DefaultRouteUnused: werr,
		VDOM: d.vdom, readVDOM: vdom, FromBackup: d.backup != nil, Admins: d.admins,
		Addresses: addresses[0], Addresses6: addresses[1], AddressesUnread: aerr[0], Addresses6Unread: aerr[1],
		Device: d.Name(), Status: status, Policies: policies, Services: services, ServicesUnread: verr, Hits: hits,
		Interfaces: interfaces, InterfacesUnread: unread, Zones: zones, ZonesUnread: zerr, SDWANUnread: serr, HitsUnread: herr, ScheduleEnds: ends, scheduleTimes: times, SchedulesUnread: eerr, PasswordPolicy: passwords, PasswordsUnread: perr, Now: c.now(), possible: c.possible,
	}
	r, err := review(ctx, in)
	if fingerprint := sdk.Fingerprint(ctx); err == nil && fingerprint != nil {
		// A policy often leads to a virtual IP. Another server behind it makes another finding.
		for i, six := range []bool{false, true} {
			if in.ForwardsUnread == nil && unknownPlaces(policies, six, addresses[i]) {
				in.Forwards[i], in.ForwardsUnread = d.forwards(ctx, six)
			}
		}
		r.objects = in.objects(ctx, fingerprint)
	}
	return r, err
}
