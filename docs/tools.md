# Tools and checks

Which question goes to which device, and which versions it is made for: [devices and versions](devices.md).

**Each review begins with a short `summary`**: how many findings there are, the most severe ones, and
first of all whether something could not be checked. It is about the whole review, also when you ask for one `check`. The
findings follow, and the explanations of the checks and the notes come last. Read the notes too: some limits stand only there,
such as what the review assumed about an address list from the internet. `list_devices` says for each device what it is, such as
a firewall or a backup server.

## FortiGate firewalls

| Tool | Reads | Answers |
|---|---|---|
| `list_devices` | relay config | Which devices can I ask about, and what are they? |
| `list_end_dates` | the question of the status, once for each device. For a FortiGate also `monitor/license/status` and `monitor/system/available-certificates` | [When does which certificate end](#when-a-certificate-ends), over all devices, the first one on top? |
| `get_device_status` | `monitor/system/status` | Model, hostname, firmware, and until when Fortinet makes regular fixes for this line of FortiOS and supports it. These dates come from a list in the relay, not from the FortiGate, and are not about the model. Also [when its certificate ends](#when-a-certificate-ends) |
| `list_interfaces` | `cmdb/system/interface`, `zone`, `sdwan` | Topology, roles, the zones an interface is in, admin access per interface, also over IPv6 and on second addresses |
| `list_firewall_rules` | `cmdb/firewall/policy` | The rule base, in evaluation order, whether a rule looks into encrypted traffic, and everything that limits when a rule applies. With filters: which rules are for traffic from or to this address or interface |
| `get_firewall_rule_hits` | `monitor/firewall/policy` | Which rules are used, and when last |
| `find_deciding_rule` | the policies, interfaces, zones, addresses, services and virtual IPs of the other tools here, `cmdb/system/settings`, and `monitor/router/lookup` when nobody named the way in or out | Which rule decides about traffic from this address to that one, to this port? |
| `list_address_objects` | `cmdb/firewall/address`, `addrgrp` | What the names in rules mean, and which members a group leaves out again. With `search`: which object is this computer or this IP address |
| `list_service_objects` | `cmdb/firewall.service/custom`, `group` | Which ports, IP protocol or ICMP type a service allows, and whether it is only for certain destinations or applications |
| `list_nat_rules` | `cmdb/firewall/vip`, `vipgrp`, `ippool`, and the same for IPv6: `vip6`, `vipgrp6`, `ippool6` | Where traffic from outside is forwarded to, by address and port, and which outside addresses computers inside can get. Central NAT is not in it |
| `find_object_uses` | `cmdb/firewall/policy`, and the names in `address`, `addrgrp`, `vip`, `vipgrp`, the same for IPv6, `cmdb/firewall.service/custom` and `group` | Which rules, groups and virtual IPs use this address object, service, virtual IP or group, also through other groups? It only reads and deletes nothing |
| `list_vpn_tunnels` | `monitor/vpn/ipsec` | Which tunnels are down? |
| `explain_vpn_tunnel` | `monitor/vpn/ipsec`, some fields of `cmdb/vpn.ipsec/phase1-interface` and `phase2-interface`, the policies, interfaces and zones | Why is this tunnel down, or why does nothing come through? |
| `find_hardware_address` | `monitor/network/arp`, `monitor/system/dhcp` | Which hardware address (MAC address) belongs to this IP address or this computer? |
| `list_settings`, `read_settings` | one table of `cmdb`, and its description with `action=schema` | [Any other kind of setting](any-setting.md), in the words of the firewall, without the passwords and keys that the relay recognizes |
| `review_firewall` | the status, interfaces, policies, hits, addresses and services above, `cmdb/firewall/address6`, `addrgrp6` when a policy names one, `cmdb/system/zone`, `cmdb/system/sdwan`, `cmdb/system/password-policy`, `cmdb/firewall.schedule/onetime`, `group`, and `monitor/router/lookup` when no interface has the role WAN and SD-WAN has no member. The virtual IPs of `list_nat_rules` only when a Besfort server asks what a finding is about | The firewall review (below). With `check`: only one kind of finding, such as `FGT-006`. Without it, a long list of policies in `notes` or `not_checked` has the first 20 and how many more there are. |

**`find_hardware_address` is for one computer.** The AI gets its entry, never the whole list. With the hardware address, `find_device_port` can say at which
switch port it is. The FortiGate knows only computers in networks that are connected to it directly and that sent something through
it in the last minutes. It has names only of computers that get their IP address from it (DHCP), and a question needs the whole name. So "not found" doesn't mean that
the computer isn't there. It only works for IPv4.

**`explain_vpn_tunnel` sees one side of the tunnel.** It looks at its settings, the interface it goes out on, the rules in both directions
and the connection, and says of each whether it is fine. Then it lists what has to be the same on the other side, so that two people can
compare it on the phone: encryption, groups, networks. When no rule names the tunnel, that comes
first, because a FortiGate then doesn't build it up. It reads no log, so it doesn't know at which step the two sides stopped, and no routes.
The key of a tunnel stands in the same place on the FortiGate as its settings. So the relay asks for each field by its name, and never for the key. A tunnel can be down only because nobody sends anything
through it, so the tool then says to send something first. Of a tunnel with many networks (phase 2), the answer has 50, those that are down first.
It knows only tunnels with an interface of their own. The older kind, where a rule with the action IPSEC sends traffic into the tunnel, is in the list of tunnels but not explained. For a tunnel that is part of an aggregate, it can't say whether a rule is missing.

**`find_deciding_rule` reads the rules, not the traffic.** It goes through the rules in the order of the FortiGate and names the
first one that fits for sure. Rules above it that can fit too are in `may_come_first`, each with what the relay can't tell: a rule for users, a schedule,
or an address by the name of a computer. The result is `accept` or `deny` only when all of these lead to the same. `ipsec` is a rule
that sends the traffic into a VPN. In all other cases, the result is `not known`.

- It takes one IP address on each side, a port, and TCP or UDP. It also takes `icmp` for ping, without a port (in v0.12.0 and older, ping is not in it).
  A service for ICMP counts when it is for every type or for the echo request. For IPv6, that is a service for ICMP6. When the FortiGate doesn't say
  which type a service has, the answer is `not known`. Whether the FortiGate itself answers a ping is no question of these rules.
- An interface that nobody names is the one with the address in its own network. When no interface has it on
  the way out, the relay asks the FortiGate for its route to this one IPv4 address, and says so. The FortiGate only looks it up and
  sends nothing there. When it names no route, or an interface that the relay doesn't know, somebody has to name the interface. The same when
  more than one interface has the address in its network.
- A policy route, a rule of the SD-WAN or a second route that is as good can lead another way than that answer. When it leads into one zone
  of SD-WAN and another one has members too, the result is `not known`.
- For the way in, the relay asks the FortiGate in the same way for its route back to the source, such as an address from the internet, and
  says so. When that isn't exactly one interface, the relay lists those
  that can be meant, each with its role. It never goes by the role alone, because that is only a label.
- It doesn't see central NAT and DoS rules. A security profile can still stop what a rule allows.
- It says `not known` where other rules can decide: for traffic to or from the FortiGate itself, within one interface or zone, for multicast and broadcast, when a rule
  hands web traffic to the web proxy, and when the FortiGate works with rules by application (NGFW mode).
- For a server behind a virtual IP it doesn't decide. It says so. `virtual_ip_rules` has the first 20 rules that name this virtual IP and can fit, with the
  address inside. A rule that may lead to another interface than this address has `to_interface` in `unsure`. The relay finds the interface by
  the networks of the interfaces, so for a server behind another router it can't tell. `virtual_ip` in `unsure` means that the rule may
  not be able to use this virtual IP, for example because that one is set for another interface.
- When the result is `not known`, `decision_note` begins with that and has the reasons. That no rule fits doesn't mean then that the traffic is blocked.

## Network switches

| Tool | Reads (standard tables over SNMP) | Answers |
|---|---|---|
| `get_device_status` | SNMPv2-MIB, ENTITY-MIB | Name, uptime, and model, software and serial number of each unit |
| `list_interfaces` | IF-MIB, EtherLike-MIB, Q-BRIDGE-MIB | Which ports are down, and for how long? Speed, traffic, errors, VLANs |
| `list_ports_without_link` | IF-MIB, Q-BRIDGE-MIB | Which ports can be free? The ones without a link, the least used first. |
| `list_ports_with_errors` | IF-MIB, EtherLike-MIB | Which ports lose or damage packets, and does it go on now? Looks at the counters twice. |
| `list_vlans` | Q-BRIDGE-MIB | Which ports are in which VLAN, tagged or not? |
| `list_neighbors` | LLDP-MIB | Which switches, access points and phones are connected? |
| `list_mac_addresses` | Q-BRIDGE-MIB, BRIDGE-MIB | Which devices are behind this port? |
| `find_device_port` | the same, LLDP-MIB, IEEE8023-LAG-MIB | Where is this device plugged in? Asks all switches at once |
| `review_switch` | IF-MIB, EtherLike-MIB, Q-BRIDGE-MIB, BRIDGE-MIB, LLDP-MIB, MAU-MIB | What should worry me? [Checks](checks.md) for broken packets, half duplex, ports slower than both ends can, and the relay's own access. Also names ports that went down lately, and ports with many devices |
| `list_power_ports` | POWER-ETHERNET-MIB | Which ports give power over Ethernet? |

`not_offered` names what the switch gave no data for. It is not 0 and not empty: the switch doesn't
have it, or the relay's user may not read it. More in the
[switch guide](switch-setup.md).

**`list_ports_without_link` can't say that a port is free.** A computer that is off, a laptop that is away and a spare cable to another
switch look the same as an empty socket. So look at the socket, or ask, before you use it for something else. What helps: `had_traffic` is false when
nothing went through since the counters began, which is when the switch started or somebody reset them. And `no_link_for_seconds` says for how long at
least there has been no link.

**`list_ports_with_errors` looks twice,** 10 seconds apart, or 5 to 60 if you ask for it. A switch counts since it started or since somebody
reset the counters, so a high number alone can be months old. What goes on now comes first.

- **Errors** are broken packets. Often it is a bad cable or plug, or two ends that don't agree on speed and duplex. **Discards** are whole
  packets that the switch threw away, for example because the port was too full. Some of them can be normal.
- `errors_go_on` is `yes` when new ones came between the two looks, and `no new ones` when there was traffic in the same direction and none
  came. Without traffic it is `not known`, because a broken cable is quiet then, too. `discards_go_on` says the same for discards.
- An error that comes once a minute can be missed in 10 seconds. Ask again with more seconds, best while somebody uses the port.
- `ports_without_any` counts the ports without a single error or discard. When the switch doesn't give all four numbers for a port in
  both looks, it counts in `ports_not_known`, unless one of the others is above 0. So does a port that is only in the second look.
- When a number is missing in one of the looks, nobody can say whether it grew: `errors_go_on` or `discards_go_on` is `not known` then,
  unless the other direction has new ones. A port that is only here for its discards may have no `errors_go_on`. That doesn't mean that
  it has no errors: a number that is missing in the answer is not 0.

**`find_device_port` leaves a port out only when the port leads to another switch of the relay.** Both
switches have to say over LLDP that they are connected to each other there. The other one has to have seen the
device in the same VLANs, and the way has to end at a port where no other switch is heard. When several ports
are left, it names them all. So it also does when a switch doesn't use LLDP or doesn't say the VLAN, and
when it hears the same port of another switch on two of its own ports, because one of them can be wrong. A switch
that gave no full answer in time, or that the relay didn't get to, is named, too.

**It can still name a wrong port in one situation:** the device is on a small unmanaged switch in the cable between
two switches, and this cable is not in use because there is a second way. It happens when the relay can't follow
the second way to its end:

- a switch there is not known, or didn't see the device
- a cable there has no LLDP, or only in one direction
- a switch doesn't say which of its ports or port groups LLDP means

LLDP also has no proof of who speaks: a switch that says something false can appear instead of the right port. In
all these cases, the right port stands under `on_the_way`.

`besfort review --device NAME` prints the whole review of a switch. If a check has no answer for some ports,
the report starts with it, and the command ends with exit code 3. Each of its two questions to the switch ends
after two minutes.

## Any other device with SNMP

General support:** every answer says so in `support`. See the [guide](snmp-device-setup.md).

| Tool | Reads (standard tables over SNMP) | Answers |
|---|---|---|
| `get_device_status` | SNMPv2-MIB, ENTITY-MIB | Name, description, uptime, and model, software and serial number when the device tells them |
| `list_interfaces` | IF-MIB, EtherLike-MIB, Q-BRIDGE-MIB | Which network interfaces are up? Speed, traffic, errors |
| `list_neighbors` | LLDP-MIB | What is it connected to? |
| `get_device_health` | HOST-RESOURCES-MIB, Printer-MIB, UPS-MIB | How full are the disks? What does the printer need? How long does the battery last? |

## Any other device with an API

General support:** every answer says so in `support`. See the [guide](api-device-setup.md).

| Tool | Reads | Answers |
|---|---|---|
| `list_api_paths` | nothing on the device | Which paths gave an answer since the relay started, and the names of their first fields? How many new ones can be tried? |
| `read_api_path` | the path that the AI names, with GET | What the device says there, as JSON |

## The names

The names say what a tool does, not whose device it is. The first sentence of each tool's
description says which kinds of devices it works for. A tool that several kinds have is there once,
and `device` says which one is meant.

## FortiGate answers

If the FortiGate's version of FortiOS is not a tested one, `version_note` says so in each of these
answers except the first. If the FortiGate leaves out a field that the relay counts on, `not_sent`
names it: what depends on it is unknown, not empty, off or 0. The review then skips the checks that
need the field for that policy or interface, and names them under `not_checked`. Before FortiOS 7.4,
`not_sent` does not name missing fields that limit a policy, because some may not exist there.

`list_interfaces` can have a `zones_note`. It says for which interfaces nobody knows whether they
are in a zone, for example those of another VDOM.

A policy field that the relay doesn't know, for example from a newer FortiOS, stands in
`other_limits`, because it may limit when the policy applies.

`list_firewall_rules` can look for the rules that count for certain traffic: `from_interface`, `to_interface`,
`source_ip` and `destination_ip`. The relay looks into groups, ranges and zones for that. A rule is left out only
when it is not for that traffic for sure. Disabled rules stay in the list, and so do those for certain users. A rule
in doubt stays too, and `unsure` names the filter: for example when the rule names a virtual IP, an internet service,
a country or a DNS name. For a server behind a virtual IP, ask for its internal address too. With central NAT the
rules name that one. For groups that leave members out again, the relay doesn't work out what is left, so they
can be in doubt too. For an address the relay
also reads `cmdb/firewall/address` and `addrgrp`, or `address6` and `addrgrp6`, and for an interface
`cmdb/system/interface`, `zone` and `sdwan`. When it can't read them, more rules are in doubt. `filter_note`
says so, what the rules were not compared with, and which traffic needs no rule.

`find_object_uses` helps before you change or delete an object. For each rule it says where the object stands:
as source, destination, service, ZTNA tag or address for RTP. `in_virtual_ips` has the virtual IPs that name
it, and `through` names the groups on the way. `left_out` means that the rule or a group on the way is for
everything but this object. Rules that are switched off are in the list too.

**It doesn't see every place.** VPN, routes, interfaces and other kinds of rules can use an object too, so an
empty list doesn't mean that the object is unused. In the FortiGate, click the number in the column Ref. of
the list of objects: a window then lists the places that use it. `uses_note` says this in every answer, and
what the relay could not read.

Both `list_address_objects` and `list_firewall_rules` take `search`. It looks for a text in names, comments and
everything else that an object or a rule names, in upper or lower case. It does not look at the kind of an object,
or at the action, the status, the logging, the inspection mode and the end date of a rule. A text that the relay
hides can't be found. With the setting for [users and public addresses](fortigate-setup.md#keep-users-and-public-addresses-in-the-company),
it never looks into comments.
In `list_address_objects` it can also be one IPv4 address: then the answer has the objects and groups that hold it,
the one with only this address first. Of some kinds of objects, such as those for a MAC address, the relay shows no
value, so `search` can't find them by it. `search_note` says so. In rules, `search` does not look into groups: to
find the rules for an address, use `source_ip` and `destination_ip`. For an object without a fixed address, first
search for the groups that it is in, and then for their names in the rules. That finds the rules that name it or its
groups. Rules for `all`, or for a network that it is in, count for it too: for those, use its current address.

The review runs in the relay, not in the model, so a small local model gives the
same findings as a large one.

A call may take two minutes. Then the relay stops it and says so. `besfort review` has no such limit.

The AI gets the findings in pages. Every page also says how many findings there
are in all, by severity and by kind, so nobody takes one page for the whole
picture. When a list goes on after an answer, the answer begins with `"more":true`. If a page is too large for the AI, it gets a short note instead that says
to ask for fewer. `besfort review` prints all findings at once, however many there are.

A finding can be about several policies: those for certain sources that allow every port to the internet come as one
finding for each way out. It names the first five, and `policies` has the numbers of all of them.

If the relay can't read the zones, the addresses, the services or the hit counters, or its key may not read
the interfaces, the review runs without them. `not_checked` then names each check that could not be done, or not
completely, and why. The summary and the top of the report give the number of these checks beside the counts by severity.

When no interface has the role WAN and SD-WAN has no member, the review asks the FortiGate which interface its default
route leads out of. It counts that one as the internet, and says in the findings and in a note that this is inferred. A
tunnel, a loopback, a link between VDOMs and an interface that is not up never count this way. When the relay can't read whether
SD-WAN has members, it doesn't ask, and the checks stay in `not_checked`. A note says why the default route didn't help. A backup
file gives no such answer.

If another answer of the FortiGate is cut, holds no results, has fewer entries than the
FortiGate says it has, or is larger than 32 MB, 50,000 entries, 300,000 objects or
1,500,000 values, there is no report but an error, and `besfort review` ends with exit
code 3. For interfaces the relay can't always tell when some are missing, because the
FortiGate's number may include those of other VDOMs. Some hit counters may be missing:
then the report says for how many rules the use was not checked, and doesn't call
them unused. A FortiGate that sends no policies or no interfaces at all, or has no
interface with the role WAN and no default route that shows the way, still gets a report. A note in it says what was not checked
and what to do.

A policy can name a zone in place of an interface. The review looks into the zones of the
firewall and of SD-WAN: a zone with an interface to the internet counts as the internet.
If the relay can't read one of the two, it goes on with the other, and a note says so.

The review also looks into address objects and groups. If those in a list of a policy hold every address together,
the list counts like `all`, whatever they are called. If they hold half of all IPv4 addresses or more, or about half
of the IPv6 addresses in use, or the relay can't tell, `not_checked` names the policy. For some sources something else
decides which addresses they hold, such as a list from the internet or the addresses of a country. They count as a few addresses, and a note names them.
If the groups hold so many names that this would take long, the review doesn't look into all of them. `not_checked` then names the policies that it can't judge because of that.

A policy can apply under a further condition, such as a group of users, a tag or an end date. If it would be a finding
without that condition, or would hide a later policy, the review doesn't decide: `not_checked` names it.
A policy with an end date can still be a finding, because until then it is open.
What a policy with another action than accept and deny lets through, such as `ipsec` into a VPN, isn't judged either. `not_checked`
names it.

Every finding has the ID of its check, such as `FGT-003`, how bad it is, and what it is
about. Why it matters and what to do stand once for each check in the answer.
[All checks](checks.md).

A finding about a server that is open to the internet without protection (`FGT-011`) also says which address the server's
address object has. The review doesn't read virtual IPs, so for one of these the finding says where its address inside is.

### What is open to the internet

The review of a FortiGate and of an OPNsense begins with a short list, `open_to_internet`: what the policies,
rules and port forwards let everybody on the internet reach. Each entry has the name or the address inside, the services or ports,
and the policy, rule or port forward that opens it. It is there so that an AI looks at what these machines are before it says what
to fix first. An old server that is open to the internet comes before everything else, and only the domain knows how old it is.

Everything here about policies goes for the rules of an OPNsense, too.

- It says what the policies allow. It doesn't look whether anything answers.
- **Earlier policies count.** When one of them blocks all of an entry, or several do so together, the entry is not there. When they
  block a part, the entry has the services and machines that are left, or a note that a part is blocked. The relay compares
  addresses, groups, ports and interfaces for this.
- **A policy that nobody can judge for sure is not in the list.** That is one that depends on a schedule, on users or on a list that
  the relay could not read, or one that an earlier policy can block completely, for example until a date. `open_to_internet_note` then says that
  the list is not complete, and names the first five of these policies.
- **A policy of a FortiGate that leads from the internet to another line to the internet counts as not sure,** also through SD-WAN or a zone. Something of
  your own can be behind such a line, such as another office, and the relay can't see that. When the policy also leads to a network of your
  own, the entry for that is there. The policy counts as not sure when more is open behind the line than the entry says.
- `FGT-003` on a FortiGate, and `OPN-002` and `OPN-007` on an OPNsense, can name something although earlier rules block all of its
  traffic together. When the list is empty then, the note says so.
- An earlier policy that blocks some sources, such as a country, changes nothing in the list. The note says so. Policies that
  block 100 countries or more, or half of the internet, count as if they can block everybody.
- **For a virtual IP it has only the name, not the address inside.** The virtual IP itself can be off, or let in only some sources
  and ports. The review doesn't look at that. `list_nat_rules` has all of it: the address inside, `enabled`, `only_from` and the ports.
- **On an OPNsense, a port forward stands there by itself** when it needs no rule or makes its own. One that is off, or only for some
  sources, is not there. When earlier port forwards take the same traffic, it is not there either, or only with the ports that are left.
  An earlier port forward for all addresses but that of the firewall counts as if it can take traffic to that address, too. Then a
  later one for the address is not in the list, because nobody can tell.
- When traffic needs a rule that somebody made, the entry is that rule. The review doesn't look at how the traffic gets there: it
  needs a route or a port forward, and that one can be off or let in only some sources and ports. `list_nat_rules` has it.
- An alias of an OPNsense with a list from the internet counts like a country, because the relay doesn't see what is in it.
- When a service of a FortiGate is only for certain destinations, the entry names these, and not everything behind the interface. In a policy
  for certain servers the entry leaves out what such a service opens, and the policy counts as not sure.
- On an OPNsense, an alias with only addresses of the firewall itself is not in the list. When it has others too, only those count.
- When a port forward has only private addresses of the firewall, such as that of the LAN, or when earlier ones leave it only those, nobody
  on the internet should get there. It then counts as not sure. That goes for a name, an alias and an address that is written out.
- It also has servers that IPS or another protection looks after, and those whose finding somebody accepted in Besfort. So it is
  no list of open work.
- On a FortiGate, only interfaces with the role WAN and SD-WAN count as the internet. Without any such interface, the one of the
  default route counts. On an OPNsense, only those with the default route count.
- Ping, the parts of an IPsec VPN and the firewall itself, with its admin access and its VPN, are not in the list. Admin access is a
  check of its own on a FortiGate (`FGT-010`). On an OPNsense, the ports 500 and 4500 to a machine inside are in the list.
- When the FortiGate works with rules by application (NGFW mode `policy-based`), rules that the relay doesn't read decide too. Then
  the list can be wrong, and it doesn't say so.
- It has at most 20 entries, and fewer when the names are very long. Risky services such as RDP come first. `open_to_internet_more` says
  how many more there are.
- It is only on the first page, and not in an answer with `check`.

`besfort review` prints the same list.

## Active Directory

[Set up the account](active-directory-setup.md) first. All of it is read over LDAPS.

| Tool | Answers |
|---|---|
| `review_directory` | Which common mistakes are there with accounts, administrators, computers and the domain? With `check`: only one kind, such as `AD-006`. |
| `get_directory_domain` | What are the password and lockout rules, and [when does the certificate of the domain controller end](#when-a-certificate-ends)? |
| `list_directory_users` | Who is disabled, locked, never signed in, or hasn't for 90 days? Whose password never expires? |
| `list_directory_groups` | Which groups are there? |
| `get_directory_group_members` | Who is in a group, also through other groups? |
| `list_privileged_accounts` | Who is a domain admin or in another admin group, and through which group? |
| `list_directory_computers` | Which computers run a Windows without updates, or soon without, or haven't signed in for a while? |

Lists come in pages and say how many there are in all. If a part of the domain controller's
answer is missing, there is an error and no list with gaps.

The review runs in the relay as well: `besfort review --device NAME`, or ask your AI client.
[All checks](checks.md) says what it looks for.

A check the relay can't answer is never shown as fine. The report starts with these checks
and the reason, for example that the relay's account may not read something, or that a member of an
admin group belongs to another domain. `besfort review` then ends with exit code 3.

The last sign-in in the directory can be too old, in most domains by up to 14 days. So an account counts as
not used for 90 days only when the directory says 104. When the domain has another number, the relay takes that
one. When the domain doesn't pass on sign-ins, or does so less than once a year, or the relay can't read the
number, these checks have no answer. A description that may hold a password is never shown, only the name of the account.

If a computer gets no more free updates, the first of the notes says that one that a firewall opens to the internet comes first, and
that the review of a FortiGate or an OPNsense [lists what is open](#what-is-open-to-the-internet).

## OPNsense

[Set up the API key](opnsense-setup.md) first.

| Tool | Reads | Answers |
|---|---|---|
| `get_device_status` | `diagnostics/system/system_information`, `routes/gateway/status` | Version, do the gateways work, and [when does its certificate end](#when-a-certificate-ends)? |
| `list_interfaces` | `interfaces/overview/interfaces_info` | Interfaces with addresses, VLAN and state |
| `list_firewall_rules` | `firewall/filter/search_rule` | Which rules are there, in which order, and how many packets did each count? |
| `find_deciding_rule` | version, rules, port forwards, aliases and interfaces, and the state of the gateways when a rule has one | Which rule decides about traffic from one address to another? |
| `list_nat_rules` | `firewall/d_nat/search_rule` | Which port forwards are there, where do they lead, and does one let traffic in without a rule? |
| `list_address_objects` | `firewall/alias/search_item` | What is behind the name of an alias? |
| `find_object_uses` | version, aliases, rules and port forwards | Which rules, port forwards and other aliases use this alias? |
| `list_settings`, `read_settings` | one list or page from a fixed list | [Any other kind of setting](any-setting.md), in the words of the firewall, without the passwords and keys that the relay recognizes |
| `review_firewall` | version, rules, port forwards, aliases and interfaces | Which rules and port forwards are too open, and which rules never apply or do nothing? Seven [checks](checks.md). With `check`: only one of them, such as `OPN-004`. |
| `list_vpn_tunnels` | `ipsec/sessions/search_phase1`, `openvpn/service/search_sessions`, `wireguard/service/show` | Which VPN connections work? |
| `explain_vpn_tunnel` | `ipsec/sessions/search_phase1`, the interfaces and the rules | Why is this IPsec connection down, or why does nothing come through? |

**`explain_vpn_tunnel` sees one side of an IPsec connection.** It looks whether IPsec runs with its settings, whether the firewall has the address that it goes out from,
whether a rule lets in what comes out of IPsec, and whether a tunnel for traffic is there. OPNsense tells an API key that only reads neither the networks nor the encryption of a connection.
So the answer has the addresses, the ids and the IKE version to compare with the other side, and says where the rest stands in OPNsense. It reads no log and no routes.
The rules count for all IPsec connections together.

**`find_deciding_rule` reads the rules, not the traffic.** First it looks whether a port forward gives the traffic another
destination. Then it goes through the rules as OPNsense does: the first one with "quick" that fits decides, and when there is none,
the last one without. The rules that OPNsense makes itself count too. Rules that may fit and would come first are in
`may_come_first`, each with what the relay can't tell. The result is `pass`, `block` or `reject` only when all of these lead to the
same. In all other cases, it is `not known`.

- OPNsense 27.1 has rules with the action `match`, which neither let through nor block. So such a rule never decides, and `decision_note` names it when it
  fits. With "quick", OPNsense looks at no rule below it, and the answer counts that. A rule with an action that the relay doesn't know is in `may_come_first`.
- It takes one IP address on each side, a port, and TCP or UDP. It also takes `icmp` for ping, without a port (in v0.12.0 and older, ping is not in it).
  A rule for ICMP counts when it is for every type or for the echo request. For IPv6, a rule for `IPV6-ICMP` counts, and one for `ICMP` is
  in `may_come_first`, because the relay can't tell whether it is for IPv6 too.
- An interface that nobody names is the one with the address in its own network. For another source,
  the relay takes the interface with the firewall's own route back to it, and says so. The default route counts
  only for an address from the internet, and `decision_note` says that the relay can't see whether it is for IPv4 or IPv6. When that isn't exactly one interface, for the way out to the internet, and for a network behind a
  VPN, somebody has to name the interface. A VPN often has none that somebody assigned. Then the names are
  `IPsec`, `OpenVPN` and `WireGuard`, and each stands for all connections of that kind, as in the rules of OPNsense.
- For an IPsec connection with an interface of its own, the answer is `not known` when a rule for `IPsec` or for that interface can
  fit. By itself OPNsense looks only at the ones for `IPsec` there, but a setting that the relay doesn't see can turn that around.
- When traffic can stay inside a bridge, or somebody asks with an interface in it, the answer is `not known`. Settings that the
  relay doesn't see say which rules count there. For what the firewall routes from a bridge to another interface, those for the
  bridge count. A setting can add those for the interfaces in it, and the answer says so.
- It can't tell whether these rules fit: one for a group of interfaces, with a schedule, a port of the sender, a tag or another
  limit, with an alias whose addresses the relay doesn't know, or with a gateway that is down.
- A rule with a gateway sends the traffic there, whatever the routes say, also when it is for the firewall itself, such as a
  question to its name server. The answer says so.
- A port forward for another interface counts here too when NAT reflection is on. If the port forward leaves that to the setting
  of the whole firewall, which the relay doesn't see, the result is `not known`. The same goes for an interface with a gateway in
  its network, because OPNsense leaves out some of them.
- OPNsense keeps computers out after too many failed sign-ins, with a list of its own. While such a list is empty, the relay
  takes it as empty, and `decision_note` names it. When somebody is in it, the relay can't see who.
- A rule for traffic that leaves the firewall can stop what came in. When there is one that may fit, the result is `not known`.
  Such a rule usually sees the address of the firewall as the sender, so its sources don't decide here.
- It doesn't see one-to-one NAT. Suricata and other programs on the firewall can still stop what a rule allows.
- It counts a change that somebody saved, but didn't apply yet.

`find_object_uses` helps before you change or delete an alias. For each rule and port forward it says where the alias stands: as
source, destination or port, or as the address inside. `through` names the aliases on the way, and `left_out` means that the rule or
one of them is for everything but this alias. Rules that are switched off are in the list too. When a field names many aliases that
hold it, the answer has three of them, and `uses_total` counts all.

**It doesn't see every place.** One-to-one NAT, the translation of traffic that goes out, and other parts of OPNsense can use an alias
too, and OPNsense doesn't send rules in the old form that are switched off. So an empty list doesn't mean that the alias is unused.
`uses_note` says this in every answer.

If the relay isn't made for your version of OPNsense, `version_note` says so in each of these answers, and it stands first.

OPNsense sends at most 9,999 entries of a list. If there are more, the answer is an error and not a shorter list.

`besfort review --device NAME` prints the whole review. If something could not be judged, such as a rule with an
alias whose addresses come from the internet, the report starts with it, and the command ends with exit code 3.
Then it lists [what is open to the internet](#what-is-open-to-the-internet).

## Veeam Backup & Replication

[Set up the application](veeam-setup.md) first.

| Tool | Reads | Answers |
|---|---|---|
| `get_device_status` | `/api/v1/serverTime` | Does the backup server answer, does it take the sign-in of the relay, what does its clock say, and [when does its certificate end](#when-a-certificate-ends)? Nothing about backups |
| `list_backup_jobs` | `/api/v1/jobs/states` | Which backup jobs are there, how did the last run of each end, when was it, and when is the next one? Which are disabled? |
| `list_backup_runs` | `/api/v1/taskSessions`, only the type "Backup" | Did last night's backups run? Each machine with its result, for 2 days or up to 14. Copies, backups of logs and other kinds of runs are counted on their own |
| `list_backed_up_machines` | `/api/v1/backupObjects`, and `/api/v1/restorePoints`: up to 5 parts of the list with the newest copies, and once more for each machine that isn't clear from it | How old is the newest copy of each machine, is it a good one, and which machine has none? |
| `list_backup_storage` | `/api/v1/backupInfrastructure/repositories/states`, and for the newest copies `/api/v1/serverTime`, `/api/v1/backups` and `/api/v1/restorePoints` | How full are the places for backups, which of them is offline, and which is part of a larger one? And how old is the newest copy on it? Not external repositories, and not those for backups of applications |
| `find_machines_without_backup` | `/api/v1/backupObjects` | Which of these computers does Veeam have in no backup? For up to 100 names, for example those of `list_directory_computers` |
| `review_backups` | the lists of jobs, storage, runs of the last 14 days, `/api/v1/backups`, machines with the newest copy of each, and `/api/v1/backupInfrastructure/repositories` when storage is offline | What should worry me? Eight [checks](checks.md#veeam): machines without a good copy, newest copies that are old or have a malware mark, backups that fail again and again, disabled jobs, storage that is nearly full or offline, and machines whose copies are all in one place. |

Before the lists of jobs, runs and machines, the relay reads the clock of the server from `/api/v1/serverTime`.

**A good result doesn't prove that a restore works,** and a machine that nobody added to a job is in none of the lists. "No run
found" doesn't mean that there is no backup. Space that Veeam doesn't name is "not known", which is neither full nor fine. What the relay can't read as a whole is an error and not a shorter list.
[More about the answers](veeam-setup.md#what-the-answers-say)

**With more than a few machines, `review_backups` first reads the list with the newest copies**. For each machine that isn't clear from it, the relay asks once more, up to four at the same time. With many of them, the time for a call can be over
before it has asked for all. Then the answer says for how many it had no time. `besfort review --device NAME` has more time.
Veeam's list of runs doesn't name the job. So runs with the same name count together, and the notes say when some went well and others failed.

**All copies in one place** means one storage of Veeam, or a larger one with all its parts. The relay doesn't see tapes, and no copies that
another program makes. When a larger storage has a part for older copies, the relay can't tell what is in there, and says so. A second place
counts only with a good copy there that isn't older than 8 days.

## UniFi

[Set up the API key](unifi-setup.md) first.

| Tool | Reads | Answers |
|---|---|---|
| `get_device_status` | `info`, `sites`, `devices` of each site | Version, which access points, switches and gateways are not online, and [when does the certificate of the console end](#when-a-certificate-ends)? |
| `list_network_devices` | `devices` | Model, address and firmware of each, and is there a newer one? |
| `list_connected_clients` | `clients`, `devices` | Who and what is connected now, and to which switch or access point? |
| `list_vlans` | `networks`, and `devices` of a site whose network is said to have a gateway | Which networks are there, and with which VLAN number? |
| `list_wifi_networks` | `wifi/broadcasts`, `networks` | Which WiFi networks are on, how are they protected, and where do they lead? |
| `review_wifi` | `info`, `sites`, `devices`, `wifi/broadcasts`, `networks` | What should worry me? Five [checks](checks.md#unifi): a WiFi without a password, guests in a network that others use too, devices that are not online or not supported, and newer firmware. |

**`review_wifi` doesn't read the rules of the gateway.** So it can't say whether a network for guests is really kept apart. It names a
WiFi for guests, which is one without a password or with a page where a guest signs in, when others are in the same network: another WiFi
that isn't for guests, the access points themselves, or whatever hangs on the default network. `besfort review --device NAME` prints the
whole review.

## When a certificate ends

A FortiGate, an OPNsense, a UniFi console, a Veeam backup server and a domain controller show the relay a certificate each
time it connects. `get_device_status`, for a domain `get_directory_domain`, gives its last day (UTC) as `certificate_ends`. The
relay asks the device nothing more for it.

**For all devices at once,** `list_end_dates` asks each one and lists the days, the first one on top. For Microsoft Entra ID and Azure it is the
certificate with which the relay signs in, and the relay asks nobody for that. A device that doesn't answer, a switch, and a
device that has no call left in this minute stand under `not_known` with the reason (in v0.12.0 and older, the limit is only for all devices together). **Look at each reason:** when the relay knows a device by `ca_file` and its certificate has ended, the relay
can't connect any more. Then the reason says so, with the day. A relay with nothing but switches doesn't have this tool.

When 30 days or less are left, `certificate_note` and `besfort check` say so. For a certificate that is made for less than
120 days, it is when a quarter of its time is left. The note also says what happens then:

- **With `pin_sha256`** the relay still connects after that day. But a new certificate has another fingerprint, and
  the relay refuses it until the new one is in the config.
- **Without it** the relay no longer connects after that day.

This is only about the certificate at the address in `url`. A domain can have several domain controllers, and the relay
looks at one.

**What else runs out in a FortiGate** stands under `inside` in `list_end_dates`: its licenses, its support contract,
and the certificates that somebody put there, for example for a VPN. It leaves out those that the FortiGate came with, and the certificates
of other authorities. With virtual domains (VDOMs) it sees the certificates that the VDOM in the config may use. The
[admin profile of the guide](fortigate-setup.md#1-admin-profile) is enough: the relay asks for no new right. What the FortiGate
doesn't say stands under `not_known`, for example when it names no license with an end date.

**Not for the other devices.** On an OPNsense, the right to read the certificates also gives out their private keys. So the relay
doesn't ask for it.

## Microsoft Entra ID

[Set up the app](entra-setup.md) first.

| Tool | Reads | Answers |
|---|---|---|
| `get_device_status` | only the sign-in | Can the relay sign in, what may its app do there as far as the token says it, and when does its certificate end? Not whether Microsoft 365 works |
| `list_entra_users` | `users` | Who is disabled, a guest, or hasn't accepted an invitation? When did somebody last change the password? Does the account come from the office's own domain? |
| `list_entra_groups` | `groups` | Which groups are there, of which kind, and which may have admin roles or get their members by a rule? |
| `get_entra_group_members` | `groups`, and `groups/{id}/members` for the group and each group inside | Who is in a group, also through other groups? |
| `list_entra_admins` | `roleDefinitions`, `roleAssignments` and `roleEligibilityScheduleInstances` of `roleManagement/directory`, and `roleDefinitions/{id}` for a role that the relay doesn't find in the first list. When a group has a role, also `groups` and `groups/{id}/members` | Who has an admin role, directly or through a group, for the whole directory or a part of it? Who may switch one on? |
| `review_entra` | the same, and `users` when the relay can't tell from the roles who is a guest or switched off | What should worry me? Five [checks](checks.md#microsoft-entra-id): guests and switched-off accounts with an admin role, only one global administrator or more than four, and who gets a role through a group |

**`review_entra` doesn't know who has a second factor:** the relay doesn't ask for it. `besfort review --device NAME` prints the whole review. If something
could not be judged, such as who is in a group, it says what and why and ends with exit code 3.

**The last sign-in of a user is not there.** The relay doesn't ask Microsoft for it. For accounts of a
domain, `list_directory_users` has it.

What Microsoft doesn't say is "not known", and never a no. What the relay can't read as a whole is an error and not a shorter list.
[More about the answers](entra-setup.md#what-the-answers-say)

## Microsoft Azure

[Set up the app](azure-setup.md) first.

Each tool first reads `subscriptions`, and the `roleAssignments` of the relay's app in each of them.

| Tool | Reads as well | Answers |
|---|---|---|
| `get_device_status` | nothing more | Which subscriptions can the relay see, may it use each of them, and when does its certificate end? |
| `list_firewall_rules` | `networkSecurityGroups` and `applicationSecurityGroups` | Which rules are there, in which order, and on what does each group hang? |
| `list_public_addresses` | `publicIPAddresses`, `networkInterfaces` and `networkSecurityGroups` | Which public addresses are there, what uses them, and which groups stand in front? |
| `find_deciding_rule` | the same as the two above, `virtualNetworks` and `routeTables` | Do the security groups let traffic from one address to another through, and which rule decides? |
| `review_firewall` | the same as `list_firewall_rules` | What is open to the internet, and which rules never apply? [The checks](checks.md#microsoft-azure) |

[More about the answers](azure-setup.md#what-the-answers-say)

## All devices in one report

`besfort review > review.md` writes one report about every device in the config that has a review, when the config has
several devices. `besfort review --all` does the same, also with only one device. Devices with general support have no
review, and the report names them. First comes a list with the number of findings of each device, and up to 20 of the
serious ones. Then comes the report of each device. A device that didn't answer stands in the list with the reason, and
the command ends with exit code 3. For a report about one device only, use `besfort review --device NAME`.

It reads each device once and keeps nothing, and there is no schedule. The file has names and addresses of your network,
so think of that before you pass it on.

**What is new since the last time?** Keep a report as JSON, and give it to the next one:

```
besfort review --all --json > january.json
besfort review --all --since january.json > february.md
```

The report then says for each device what is new, what has changed, what the relay no longer finds and how much is still
there. "Changed" means: the same check says something else about the same object, and both stand there. Two answers are less
than that:

- **Perhaps new:** the relay didn't look at this the last time, or not completely. So the finding can be older.
- **Not known:** it was there the last time, but now the relay didn't do the check, or not completely.

**"No longer found" doesn't have to mean repaired.** The relay may also not see it any more. When a device has notes in its
report that it didn't have the last time, they stand below. The relay doesn't know who changed something or why.

Two findings belong together when their check and the name of what they are about are the same: a rule with a new name is
no longer found and new. In OPNsense, the place of a rule or a port forward doesn't count, as long as only one finding of
the check has its description. When the place is another one, the report names both. When only an age is different, such as 3 days and then 10, or only the details below the title, the finding
counts as still there. After an update of
the relay, a finding can also be new because a check looks at more.

A device that has no report on one of the two sides is named, and not compared. The devices are compared by their names in
the config. A FortiGate and an Active Directory also say their own name: when that is another one, nothing is compared. For
every other kind the relay can't tell whether another device has the same name in the config now.

## Change a firewall

Only there when an administrator [turned it on](change-rules.md).

| Tool | Reads | Answers |
|---|---|---|
| `change_options` | nothing | What can be changed on this device: the actions, and each field with what it takes |
| `prepare_change` | the rules, the aliases of an OPNsense, and the addresses and services of a FortiGate. Not in v0.12.0 and older: [any other setting](change-rules.md#change-any-other-setting) of a FortiGate, also to add, delete or move an entry, when that is switched on. Before a delete, `monitor/system/object/usage` says what uses the entry | Prepares one change, or undoes one that is done, and gives back its text and its number. It can also end one that waits. In place of the number of a rule it takes the name, when only one rule on the device has it, also counting those that the relay can't change, and one word where a list is expected. The text to approve always has the number. It changes nothing |
| `change_status` | the relay's own files, and the device in two cases. First: nobody knows yet how a change ended. Second: a change of an OPNsense is done, and the relay doesn't know yet whether the firewall really does it. OPNsense shows that only some 5 minutes later. In the second case the relay asks only when you give the number of a change, or when the list also has a change of this device without a known end. Each such look counts as a call for the device. A busy device isn't asked, and the change stays as the relay knows it | What became of this change? Without a number: which of my changes wait, and what became of the others in the last 7 days. A change that waits stands there in full, with who still has to sign it when two people have to, and so does one of which nobody knows for sure how it ended. When so many changes wait that their texts don't fit into one answer, the later ones stand there in short. With a small `max_result_kb` even that can be too much: then `waiting_left_out` says how many are missing. A finished one stands there in short: what, which device, how it ended and why. With its number come also its text, its steps and when it was prepared |

With changes on, some findings of `review_firewall` have one more field. `prepare_change` has the exact values for the tool with this name, for the one change that
repairs the finding. `question` stands there instead when only a person can know what is right. [Which findings have it](change-rules.md#4-ask)

## Safety rules in the code

- **Reading and changing are apart.** The tools that read a firewall send only GET. `prepare_change` sends nothing that changes. An
  [approved change](change-rules.md) goes out over a client of its own, with a key of its own. Besides reading what it needs for them,
  this client sends only these changes.
  The relay refuses to load any tool marked as a write, and the HTTP transport of the FortiGate client that reads refuses every method except GET.
  Use a FortiGate API admin with a read-only profile as the third layer.
  For Active Directory a gate on the connection lets only sign-in, search and sign-out
  through, and only searches for attributes from a fixed list.
  For OPNsense, too, the tools that read send only GET, and only to addresses from a fixed list (nine in v0.8.2 and older). This list
  is what keeps them from changing anything.
  From Veeam, the relay only reads. To sign in there, it sends one request, everything else are GET requests.
  The code allows only this one sign-in, with its address and its content, and only eight addresses to read (seven in v0.7.0 and older).
  For UniFi the requests are GET only, and only for six kinds of addresses. The details of a WiFi, which have its password, are not among them.
  For Microsoft Entra, the relay only reads: one request to sign in, everything else is GET. It doesn't use a directory when it sees that
  the app may write. The code allows seven kinds of addresses to read, each with a fixed query or none: the users, the groups, the members of one group, three lists about admin roles, and one admin role by its ID. The one for members goes out with one more fixed header.
  For Microsoft Azure it is the same: one request to sign in, and GET for eight lists (six in v0.7.1 and older). It uses no subscription in which it sees
  that the app has another role than Reader.
- **Credentials stay local.** Keys and passwords live in the store of the operating system (macOS Keychain,
  Windows DPAPI, systemd credentials), or where you keep them yourself: in a variable, a file, OpenBao or Infisical. The
  config file only says where. A key pasted into it is rejected.
- **SNMP only reads.** The relay's own SNMP code refuses to build anything but Get, GetNext and
  GetBulk. SNMPv3 signs and encrypts. SNMPv2c needs a setting for each switch.
- **Pinned device certificate.** The relay checks the certificate of every device that has one
  against a SHA-256 pin or your own CA. No "ignore certificate errors" switch.
- **Output guard.** Secrets (`ENC` values, keys, passwords) and text that looks
  like instructions to an AI are removed from every result. Error messages are
  checked for `ENC` values, private keys, tokens and such instructions. Both are
  size-capped. Invisible characters are removed from every text. The guard doesn't recognize every password, so
  [write none into comments and names](threat-model.md#what-is-your-part).
- **Audit or nothing.** Every call that reaches a tool is a line in a hash-chained audit file. If
  the line cannot be written, the result is withheld. A call that was canceled
  has a line too, with the outcome `canceled`, also when its question to a FortiGate still goes on. The decision `denied`
  says that the call never reached its tool. In one minute, 20 denied calls get their own line.
  The others are counted, and a line with `left_out` gives their number.
- **Rate limit.** 300 calls a minute by default, and 60 for one person or one device (in v0.12.0 and older, 60 in all). People who ask the same device share its limit. It is more with over [10 devices](fortigate-setup.md#several-fortigates).

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
