# Checks

What the reviews look for. A check runs only when somebody asks for a review.
An ID never gets another meaning. "Why it matters" and "What to do" are the same words as in a report.

<!-- Made from the code by: make docs -->

## FortiGate

### FGT-001: A policy allows everything

- Severity: high
- Example: A policy from `lan` to `servers` with source `all`, destination `all`, service `ALL` and the action ACCEPT. An own address object that holds every address counts like `all`. Services of your own that open every TCP and UDP port together count like `ALL`.
- Why it matters: Everything on one side can reach everything on the other side with any service, an infected computer too.
- What to do: Limit it to the sources, destinations and services that are really needed.
- Where: Policy & Objects > Firewall Policy, edit the policy: Source, Destination and Service. Look at the policy's logs first, so that you know what really uses it.
- Fine to leave: Hardly ever. While two networks are being joined it can be right for some time. Then write into the comment why, and until when.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-002: An outbound policy allows every service to the internet

- Severity: medium
- Example: A policy from `lan` to `wan1` with source `all`, destination `all` and service `ALL`. The interface `wan1` has the role WAN. Policies for certain sources, such as `Office-LAN`, count too. They come as one finding for each way out, because there is often one for each network. It has the numbers of all of them.
- Why it matters: Malware can send data out and get orders over any port. This is common in small offices, and still worth tightening.
- What to do: Allow only the services people need (web, DNS, mail, VPN clients) and keep security profiles on.
- Where: Policy & Objects > Firewall Policy, edit the policy: Service. The policy's logs show which services people use.
- Fine to leave: In a small office whose programs need many different ports, when security profiles are on and all sessions are logged. Then it is a decision and not an accident.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-003: A policy opens a risky service to the whole internet

- Severity: high
- Example: A policy from `wan1` to `servers` with source `all` and service `RDP`. The port counts, whatever the service is called: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.
- Why it matters: RDP, SMB, SSH and Telnet are searched for and attacked all the time, and ALL includes them. One weak password or missing update lets somebody in.
- What to do: Put these services behind the VPN, or restrict the source to known addresses.
- Where: Policy & Objects > Firewall Policy, edit the policy: put the address objects of those who need it into Source in place of `all`. Or switch the policy off once they come in over the VPN.
- Fine to leave: For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-004: A policy does not log allowed traffic

- Severity: medium
- Example: A policy with Log Allowed Traffic switched off. Or one that logs security events only, and has no security profile: then there is nothing to log.
- Why it matters: After an incident nobody can see who reached what.
- What to do: Set Log allowed traffic to All sessions. Security events is enough only when the policy has security profiles, and then logs only what they find.
- Where: Policy & Objects > Firewall Policy, edit the policy: Log Allowed Traffic, All Sessions.
- Fine to leave: For much traffic that nobody will ever look up, such as the nightly backup between two servers of your own, when the logs would get too large.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-005: Internet traffic is not inspected

- Severity: low
- Example: A policy from `lan` to `wan1` without antivirus, web filter, IPS or another security profile. Or one with profiles and with SSL inspection set to `no-inspection`. With `certificate-inspection` there is a note and no finding.
- Why it matters: Without a security profile the firewall looks at addresses and ports only, so it lets known malware and attacks through. And with a profile it sees what is inside encrypted traffic, such as HTTPS, only when the policy also has an SSL inspection profile that decrypts it, such as deep-inspection.
- What to do: Apply at least IPS and web filtering, if your FortiGate has them, together with an SSL inspection profile.
- Where: Policy & Objects > Firewall Policy, edit the policy: Security Profiles, and SSL Inspection below them. Try `deep-inspection` with a few computers first: each needs the FortiGate's certificate, and some programs refuse it.
- Fine to leave: For devices that take no foreign certificate, such as payment terminals, when their policy allows only the addresses they need. Or when something else inspects the same traffic, such as a web proxy.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/889496/security-profiles)

### FGT-006: A policy is hidden by an earlier one

- Severity: medium, high when the earlier policy has the opposite action
- Example: Policy 5 lets `Office-LAN` reach `all` with service `ALL`. Policy 8 stands below it, between the same interfaces, and lets `Office-LAN` reach `File-Server` with `SMB`.
- Why it matters: The policy never applies. Whoever reads or changes it thinks it does something, and it does nothing.
- What to do: Move it above the earlier policy, narrow the earlier one, or delete it.
- Where: Policy & Objects > Firewall Policy: drag the policy above the earlier one. The view By Sequence shows the real order; not every version of 7.4 has it. Before you move a policy, look at what it will allow or block from then on.
- Fine to leave: It does no harm as long as both have the same action, the same security profiles, the same logging and the same NAT. But whoever deletes the earlier policy later switches this one on without knowing.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-007: A policy has no hits

- Severity: low
- Example: A policy that is switched on, its hit counter is 0, no traffic was counted, and no session is open.
- Why it matters: If it allows something, it is an opening that may not be needed. And every extra policy makes the list harder to check.
- What to do: Check whether it is still needed; disable it for a while before deleting.
- Where: Policy & Objects > Firewall Policy, switch the policy off. When nobody has missed it for a while, delete it.
- Fine to leave: When the policy is new, when the counters started again not long ago, for example after a reboot, or when it is for something rare, such as a second internet line.

### FGT-008: A policy had no new connection for 90 days

- Severity: low
- Example: A policy that is switched on, its last new connection was 120 days ago, and no session is open.
- Why it matters: What it was made for may be gone. If it allows something, the opening is still there.
- What to do: Check whether it is still needed.
- Where: Policy & Objects > Firewall Policy, switch the policy off. When nobody has missed it for a while, delete it.
- Fine to leave: When it is for something that happens once or twice a year.

### FGT-009: A policy is disabled or has run out

- Severity: info
- Example: A policy that is switched off. Or one whose own end date, or whose one-time schedule, is over.
- Why it matters: It has no effect now, but it makes the list longer, and somebody can switch it on or change its dates by mistake.
- What to do: Delete it if nobody needs it, or note in its comment why it is kept.
- Where: Policy & Objects > Firewall Policy: select the policy, then Delete. To keep it, edit it and write the reason into Comments.
- Fine to leave: When you switch it on now and then, such as for a supplier who looks after a machine from outside.

### FGT-010: Admin access on an internet interface

- Severity: medium, high for HTTP and Telnet, because they send passwords unencrypted; HTTPS, SSH and SNMP stay medium
- Example: The interface `wan1` has the role WAN, and HTTPS is ticked under Administrative Access: for IPv4, for IPv6 or for a second address.
- Why it matters: Unless trusted hosts limit it, anybody on the internet can try passwords and known bugs on the firewall's own management.
- What to do: Remove these from Administrative access on the WAN interface; manage it from the LAN or over VPN, and set trusted hosts for every admin.
- Where: Network > Interfaces, edit the interface: Administrative Access, IPv4 and IPv6, and each address under Secondary IP Address. First make sure that you reach the FortiGate from the LAN or over VPN, so that you don't lock yourself out. Trusted hosts: System > Administrators, edit each one, Restrict login to trusted hosts. They count from everywhere, so before you save, put in the addresses you work from yourself, also in the LAN, and those of your monitoring.
- Fine to leave: For HTTPS, SSH and SNMP, when every admin has trusted hosts, for IPv6 too if the interface has it. The review doesn't judge them, so the finding stays. A connected FortiGate doesn't show them to the relay. The review of a backup file lists how many each admin has. Never for HTTP and Telnet: trusted hosts don't keep anybody from reading the password on its way.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/555436/hardening)

### FGT-011: A server open to the internet has no protection against attacks

- Severity: low
- Example: A policy from `wan1` to `Web-Server` with source `all` and service `HTTPS`, without IPS and without a web application firewall. Antivirus or a web filter alone doesn't count.
- Why it matters: Everybody on the internet can reach this server, and the firewall looks only at addresses and ports. IPS looks inside the traffic for known attacks and can stop them. In encrypted traffic it sees little, as long as the FortiGate doesn't look into it.
- What to do: Choose an IPS profile in the policy, if your FortiGate has one. Keep the server up to date in any case.
- Where: Policy & Objects > Firewall Policy, edit the policy: Security Profiles, IPS. For HTTPS also SSL Inspection: a profile that is set to `Protecting SSL Server` and has the certificate of your server. Do it at a quiet hour, and then try whether the server still answers.
- Fine to leave: When the policy leads to something that protects the server itself, such as a web proxy of your own. A protection service on the internet is no reason: whoever knows the address of your server goes past it. Allow only the addresses of that service as the source, then this finding goes away too.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/55107/protecting-an-ssl-server)

### FGT-012: No rules for the passwords of the admins

- Severity: low
- Example: The password policy is off. Or it is on, but only for the pre-shared keys of IPsec.
- Why it matters: Then it is up to each admin how long the password is and how easy it is to guess. The review has not looked at any password.
- What to do: Switch the password policy on for the admins, with at least 12 characters. A second factor for each admin helps even more.
- Where: System > Settings, in FortiOS 8.0 under Access: set `Password scope` to `Admin` or `Both`, and set the minimum length. An admin whose password doesn't fit has to choose a new one at the next sign-in, so tell the others first.
- Fine to leave: When all admins sign in through another system that has rules of its own, such as your directory. The password of the local admin for emergencies still has to be a good one.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/364729/password-policy)

### What the FortiGate review does not look at

No finding about these does not mean that they are fine.

- Policies that allow every service to certain destinations only, and those between your own networks that are for certain sources only. FGT-001 needs `all` as the source and as the destination, and FGT-002 as the destination.
- Services that open every port of TCP or of UDP, but not of both. FGT-001 and FGT-002 also pass over a service of your own that the relay can't read completely, or that is limited to certain destinations, applications or source ports. They don't say when somebody limited the service `ALL` itself.
- Whether an SSL inspection profile has the certificate of your server. Without it, IPS sees little of encrypted traffic to the server.
- Interfaces to the internet without the role WAN, when nothing shows it, such as a line that gets its address by DHCP. For FGT-002, FGT-003, FGT-005, FGT-010 and FGT-011 only the role counts, and the SD-WAN zone `virtual-wan-link`. The report asks about an interface with a public IPv4 address or with PPPoE that has another role.
- Services other than those of FGT-003 that are open to the whole internet, such as a website over HTTPS. FGT-011 names them only when nothing protects them against attacks.
- Whether a service that is only for certain destinations leads anywhere, unless the policy is for all destinations, and which ports a service for certain applications opens. The report names such a policy under "not checked" when a port of FGT-003 can be open.
- Services that are open to some addresses of the internet only. That is often right, and only you know whose addresses they are.
- To which computer and port a virtual IP leads.
- IPS for ping and for the parts of an IPsec VPN that are open to the internet, and in a policy that FGT-001 or FGT-003 names already. FGT-011 passes over these.
- The local-in policies, which can limit or open the access to the FortiGate itself.
- The admins: who they are, their trusted hosts, how good their passwords are, and whether they need a second factor. The review of a backup file lists them, without a word about their passwords. FGT-012 only says whether there are rules for passwords, not whether these are strict enough.
- What is set in a security profile, in a profile group, and in an SSL inspection profile of your own.
- Address objects that overlap or lie inside each other. For hidden policies the review compares the names, and sees only whether objects hold every address.
- Policies of other kinds, such as those for the web proxy, for multicast and against floods of traffic (DoS).
- Other virtual domains (VDOMs) than the one that the review reads.
- The hit counters of policies that are hidden by an earlier one. FGT-006 names them already, so FGT-007 and FGT-008 don't.
- The VPN: who can connect, and how strong its encryption is.
- Whether the firmware has known bugs, and whether licenses and signatures are up to date. The report names the version, and says when the relay was not tested with it.
- Logs, attacks that are going on, and how busy the FortiGate is.
- Everything that doesn't pass the FortiGate, such as a second router, or two computers in the same network.

## OPNsense

### OPN-001: A rule allows everything

- Severity: medium, high when the rule is for the side of the internet
- Example: A rule on `GUESTS` with the action Pass, protocol any, source any and destination any. An alias that holds every address counts like any.
- Why it matters: Every computer behind the interface can reach every other network and the internet on every port, an infected one too.
- What to do: Limit each such rule to the sources, destinations and ports that are really needed.
- Where: Firewall > Rules, edit the rule: Source, Destination, Protocol and Destination port. Switch on Log for some days first and look at Firewall > Log Files > Live View, so that you know what uses it.
- Fine to leave: For a network of your own in a small office, when rules above it block the way to the other networks. Never on the side of the internet.
- [Documentation of the maker](https://docs.opnsense.org/manual/firewall.html)

### OPN-002: A rule opens a risky service to the whole internet

- Severity: high
- Example: A rule on `WAN` with the action Pass, source any and destination port 3389. The port counts, also inside an alias or a range: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.
- Why it matters: RDP, SMB, SSH and Telnet are searched for and attacked all the time. One weak password or missing update lets somebody in.
- What to do: Put these services behind a VPN, or restrict the source to known addresses.
- Where: Firewall > Rules, edit the rule: put an alias with the addresses of those who need it into Source. Or switch the rule off once they come in over the VPN.
- Fine to leave: For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet.
- [Documentation of the maker](https://docs.opnsense.org/manual/firewall.html)

### OPN-003: A rule lets the internet in and logs nothing

- Severity: low
- Example: A rule on `WAN` lets everybody reach the web server on port 443, and Log is off.
- Why it matters: After an incident nobody can see who came in, and when.
- What to do: Switch on Log for each such rule.
- Where: Firewall > Rules, edit the rule: Log. The entries stand in Firewall > Log Files.
- Fine to leave: When the server behind it writes its own log of who came in, or when there are so many connections that the log gets too large.
- [Documentation of the maker](https://docs.opnsense.org/manual/firewall.html)

### OPN-004: A rule is hidden by another one

- Severity: medium, high when the other rule does the opposite
- Example: A rule lets the network 10.0.10.0/24 go everywhere. Below it, another one blocks the printer 10.0.10.40 in the same network. The printer still goes everywhere.
- Why it matters: The rule never applies. Whoever reads or changes it thinks it does something, and it does nothing.
- What to do: Move the hidden rule above the other one, narrow the other one, or delete the hidden one.
- Where: Firewall > Rules: select the rule that should come first, and use the arrow at the other one. Before you move a rule, look at what it will allow or block from then on.
- Fine to leave: It does no harm as long as both do the same. But whoever deletes the other rule later switches this one on without knowing.
- [Documentation of the maker](https://docs.opnsense.org/manual/firewall.html)

### OPN-005: A rule is switched off

- Severity: low
- Example: A rule for a test last year, switched off and forgotten.
- Why it matters: Old rules make the list harder to read, and one click switches them on again.
- What to do: Delete each rule that nobody needs any more. Before that, write down what it was for.
- Where: Firewall > Rules: the box in front of the rule, or the bin behind it.
- Fine to leave: For a rule that is needed now and then, such as one for the remote support of a maker. Say so in its description.
- [Documentation of the maker](https://docs.opnsense.org/manual/firewall.html)

### OPN-006: The interface of a rule doesn't exist any more

- Severity: low
- Example: The interface for guests was removed, and its rules are still there.
- Why it matters: OPNsense leaves the rule out. If it was to block something, that is no longer blocked.
- What to do: Give each such rule the right interface, or delete it.
- Where: Firewall > Rules, edit the rule: Interface.
- Fine to leave: While you change the interfaces and the rule gets its new one soon.
- [Documentation of the maker](https://docs.opnsense.org/manual/firewall.html)

### OPN-007: A port forward opens a risky service to the whole internet

- Severity: high
- Example: A port forward on `WAN` with source any leads from port 33389 to port 3389 of a server, and its rule is set to Pass or Register rule. The port inside counts, for the same services as in OPN-002.
- Why it matters: RDP, SMB, SSH and Telnet are searched for and attacked all the time. It needs no rule that somebody made, so whoever reads only the rules doesn't see it.
- What to do: Put these services behind a VPN, or restrict the source to known addresses.
- Where: Firewall > NAT > Destination NAT, edit the port forward: put an alias with the addresses of those who need it into Source. Or switch it off once they come in over the VPN.
- Fine to leave: For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet.
- [Documentation of the maker](https://docs.opnsense.org/manual/nat.html)

### What the OPNsense review does not look at

No finding about these does not mean that they are fine.

- Rules in the old form that are switched off. OPNsense doesn't send them.
- One-to-one NAT, and ports that programs open over UPnP.
- What an exception or another port forward above takes away from a port forward. OPN-007 can name one that gets no traffic because of that. An exception with a rule of its own is looked at, because that rule opens a port.
- Port forwards that log nothing. OPN-003 looks only at rules.
- Several rules that together stop what a port forward with Register rule lets in. OPN-007 leaves such a port forward out only when one rule stops all of it. No rule stops one that is set to Pass.
- Rules that no longer fit any traffic. OPNsense starts its counters again each time the rules are loaded, and doesn't say when that was.
- Rules only for traffic that leaves an interface, in OPN-001. OPNsense lets out everything that it let in.
- A rule that is hidden by several others together. OPN-004 looks for one that is enough. In the same way, OPN-002 can name a rule although a rule before it blocks a part of the traffic. When one rule before it blocks all of it, only OPN-004 names it.
- TCP packets that belong to no connection. A rule that would only decide about those can count as hidden.
- Whether the administration page or SSH of the firewall itself can be reached from the internet on other ports than those in OPN-002.
- The version of OPNsense, its updates, users, plugins, intrusion detection and VPN settings.

## Microsoft Azure

### AZU-001: A rule lets everything in

- Severity: high
- Example: An inbound rule with the action Allow, source Any, destination Any, protocol Any and destination port *. The service tag Internet as the source counts like Any.
- Why it matters: Everybody on the internet can try every port of the machines behind it, also those that nobody meant to open.
- What to do: Limit each such rule to the sources, destinations and ports that are really needed.
- Where: Azure portal > Network security groups > the group > Inbound security rules, edit the rule: Source, Destination and Destination port ranges. The flow logs of the virtual network show what uses it.
- Fine to leave: When a firewall of your own behind it is meant to get all traffic and decide about it.
- [Documentation of the maker](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

### AZU-002: A rule opens a risky service to the whole internet

- Severity: high
- Example: An inbound rule with the action Allow, source Any and destination port 3389. A range that holds the port counts, too: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.
- Why it matters: RDP, SMB, SSH and Telnet are searched for and attacked all the time. One weak password or missing update lets somebody in.
- What to do: Use Azure Bastion or a VPN for these services, or restrict the source to known addresses.
- Where: Azure portal > Network security groups > the group > Inbound security rules, edit the rule: set Source to IP Addresses and enter those who need it. Or change Action to Deny once they come in another way.
- Fine to leave: For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet.
- [Documentation of the maker](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

### AZU-003: A rule is hidden by another one

- Severity: medium, high when the other rule does the opposite
- Example: A rule with priority 100 allows port 443 from Any. A rule with priority 200 denies port 443 from one network. That network still gets in.
- Why it matters: The rule never applies. Whoever reads or changes it thinks it does something, and it does nothing.
- What to do: Give the hidden rule a lower priority number than the other one, narrow the other one, or delete the hidden one.
- Where: Azure portal > Network security groups > the group > the list with the rule, edit the rule: Priority. Before you change it, look at what it will allow or deny from then on.
- Fine to leave: It does no harm as long as both do the same. But whoever deletes the other rule later switches this one on without knowing.
- [Documentation of the maker](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

### What the Microsoft Azure review does not look at

No finding about these does not mean that they are fine.

- Rules of Azure Virtual Network Manager, which come before those of the groups, and the rules of an Azure Firewall.
- Whether a public address leads to the machines behind a rule. A rule can be open and lead nowhere today.
- Both groups together, when the subnet and the network card have one. AZU-001 and AZU-002 can name a rule in one of them although the other one keeps the traffic out.
- Subnets and network cards without a group.
- Rules of a group that hangs at no subnet and no network card. They have no effect, and a note names the group.
- Inbound rules for a service tag of Microsoft, such as AzureFrontDoor.Backend or AzureLoadBalancer. They are no finding, and the relay doesn't look at what others can send through such a service. AzureCloud is different: it holds machines that anybody can rent, so the review names a rule for it as not judged.
- What several earlier rules together keep out, or one of them only in part. AZU-001 and AZU-002 leave a rule out only when one earlier rule keeps the whole internet out.
- Outbound rules that allow everything. A default rule of Azure does that anyway.
- Whether the flow logs are on.
- Which rules are never used, or not for a long time.
- Whether something looks into the allowed traffic for attacks.
- Who may sign in to Azure itself, and from where. For the admins of the directory there is the review of Microsoft Entra ID.
- A rule that is hidden by several others together. AZU-003 looks for one that is enough.
- Rights, storage accounts, databases, web apps and everything else in Azure that is not a network security group.

## Network switch

### SW-001: Many broken packets on a port

- Severity: medium, low below 1 in 100
- Example: Of 200,000 packets that arrived on port 1/1/12 since the switch started, 5,000 were broken. A cable was crushed by a desk.
- Why it matters: What is broken is thrown away and has to be sent again. The device behind the port is slow, or its connection stops now and then. Often it is a bad cable, a dirty fiber, a failing port or something that disturbs the cable.
- What to do: Look whether the counter still grows. In an AI client, list_ports_with_errors does that. Or look at the port on the switch twice, with some minutes in between. If it grows, look whether both ends have the same speed and duplex. Then change the cable, then try another port of the switch, then the network card of the device.
- Where: At the cable and the two ports. After the repair, reset the counters of the port on the switch, so that new errors can be seen.
- Fine to leave: When the counter no longer grows: it counts since the switch started or somebody reset it, so an old fault that is repaired still stands there.

### SW-002: A port runs with half duplex

- Severity: medium
- Example: A printer is set to 100 Mbit/s and full duplex, and its port on the switch is set to automatic. The port finds out the speed but not the duplex, and takes half.
- Why it matters: Then only one side can send at a time. With today's devices this mostly means that the two ends don't agree: one has a fixed speed, and the other looks for the best one. The connection works, but it is slow and loses packets under load.
- What to do: Set both ends to find speed and duplex by themselves. If one end can't do that, set the same speed and full duplex on both.
- Where: The settings of the port on the switch, and those of the network card of the device.
- Fine to leave: For an old device that can only do half duplex, such as an old machine control or door system.

### SW-003: The relay reads this switch without encryption

- Severity: medium
- Example: The entry of the switch in the config of the relay has `allow_unencrypted_snmp_v2c`.
- Why it matters: SNMPv2c sends the community, which works like a password, and every answer readable over the network. Whoever reads along can ask the switch the same questions, and change its settings if this community may write.
- What to do: Make an SNMPv3 user with sign-in and encryption for the relay, change the config of the relay, and remove the community from the switch if no other program needs it.
- Where: The [switch guide](switch-setup.md) shows the user and the entry in the config.
- Fine to leave: When the switch can't do SNMPv3. Then let the community only read, and only from the address of the relay, over a network for management.

### SW-004: The relay signs in to this switch with SHA-1

- Severity: low
- Example: The entry of the switch in the config of the relay has `"auth": "sha1"`.
- Why it matters: SHA-1 is an old method. NIST, the office for standards of the USA, wants it gone by the end of 2030.
- What to do: Look whether a newer software of the switch has SHA-256 for SNMPv3. Then make the user again with it, and take `auth` out of the entry in the config of the relay.
- Where: The [switch guide](switch-setup.md#a-switch-that-has-only-sha-1) shows the entry in the config.
- Fine to leave: When the switch has nothing better. It is still much safer than SNMPv2c, which protects nothing.

### SW-005: A port runs slower than both ends can

- Severity: low
- Example: A PC and port 1/1/12 can both do 1000 Mbit/s and run with 100. One wire in the plug was loose.
- Why it matters: The two ends find the best speed that both can do. When they end up with less, it is often a cable with a broken or a missing pair of wires: 100 Mbit/s needs two pairs, 1000 needs all four. The connection works, only slowly, so nobody looks.
- What to do: Unplug the cable, plug it in again and look at the speed. If it stays, change the cable, then try another port of the switch. Look also whether somebody limited the speed at one of the ends.
- Where: At the cable, the socket in the wall and the two ports.
- Fine to leave: When somebody limited the speed on purpose, or the cable in the wall has only two pairs and 100 Mbit/s is enough there.

### What the Network switch review does not look at

No finding about these does not mean that they are fine.

- Ports with fewer than 100 broken packets, or fewer than 1 in 1,000.
- Whether a port could be faster when somebody set its speed, when the other end doesn't say what it can do, or when the switch doesn't tell it. The report names only ports of the last kind that run with less than 1000 Mbit/s, and ports whose speed the switch doesn't tell. When it tells nothing at all about the ends of its cables, one note says so.
- Counters that are missing on a port that is down. The report names only those of the other ports.
- Whether a counter still grows. The review reads each one once.
- The settings of the switch: users, passwords, communities, time server, and what is protected against loops or strange devices. The standard tables don't have them.
- Whether the software of the switch is current.
- VLANs that are missing or too many on a port. `list_vlans` and `list_interfaces` show them.
- Packets that were thrown away because a port was too busy. `list_interfaces` shows their number.
- Error counters that started again at 0. They do that after about 4 billion errors, and the share is too low then.
- Many devices behind a group of ports.

## Active Directory

Ideas for these checks come from [Maester](https://github.com/maester365/maester) (MIT).

### AD-001: A password never expires

- Severity: low, medium for an administrator
- Example: The account `svc-backup` has "Password never expires" ticked, and its password is from 2017.
- Why it matters: Whoever learns this password can use it for as long as nobody changes it by hand. Service accounts often have it, and their passwords are old and known to many.
- What to do: For a service, use a group managed service account: Windows then changes the password by itself. For a person, turn the option off, or make sure of a second factor and change the password as soon as it may be known.
- Where: Active Directory Users and Computers, the account's Properties, Account tab, Account options: "Password never expires". A group managed service account is made with PowerShell: `New-ADServiceAccount`.
- Fine to leave: For a person with a long password of their own and a second factor. Never for an administrator.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)

### AD-002: An account needs no password

- Severity: medium, high for an administrator
- Example: The account `kiosk` has the option PASSWD_NOTREQD. Older programs that make accounts often leave it behind.
- Why it matters: The password rules don't apply to this account. It can have an empty password, and nobody notices.
- What to do: Set a password first, then turn the option off: Set-ADUser NAME -PasswordNotRequired $false.
- Where: In PowerShell, because the Account tab doesn't show it: `Set-ADUser NAME -PasswordNotRequired $false`.
- Fine to leave: Never. It costs nothing to turn it off, once the account has a password.
- [Documentation of the maker](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

### AD-003: Passwords are stored so that they can be turned back

- Severity: high
- Example: The option is ticked for one account, or it is turned on in the password rules of the whole domain.
- Why it matters: Whoever gets a copy of the directory, for example from a backup, can read these passwords as they are typed.
- What to do: Turn off "Store password using reversible encryption", then change the password. Until then the old one stays stored that way.
- Where: Active Directory Users and Computers, the account's Properties, Account tab, Account options: "Store password using reversible encryption". For the whole domain: Group Policy Management, Default Domain Policy, Password Policy.
- Fine to leave: Only as long as a program needs it that can't sign in any other way, such as an old dial-in with CHAP. Then give those people an account for nothing else.
- [Documentation of the maker](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption)

### AD-004: An account signs in without Kerberos pre-authentication

- Severity: medium, high for an administrator
- Example: The account `svc-old` has "Do not require Kerberos preauthentication" ticked.
- Why it matters: Anybody on the network can ask for data that is encrypted with this password, and then guess the password on their own computer without being seen or locked out.
- What to do: Turn off "Do not require Kerberos preauthentication" and set a long new password. If an old program needs the option, replace the program.
- Where: Active Directory Users and Computers, the account's Properties, Account tab, Account options: "Do not require Kerberos preauthentication".
- Fine to leave: Hardly ever. Only for an old program that can't do it, with a long random password and without any admin rights.
- [Documentation of the maker](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

### AD-005: An account may only use DES encryption

- Severity: medium, high for an administrator
- Example: The account `svc-unix` has the option for DES ticked, from a time when a Unix server needed it.
- Why it matters: DES was broken long ago. What it protects can be read, and new Windows versions refuse it.
- What to do: Turn off "Use only Kerberos DES encryption types for this account", then change the password so that new keys are made.
- Where: Active Directory Users and Computers, the account's Properties, Account tab, Account options: "Use only Kerberos DES encryption types for this account".
- Fine to leave: Never. What still needs DES should be replaced.
- [Documentation of the maker](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

### AD-006: An account was not used for 90 days

- Severity: low, medium for an administrator
- Example: Pat Example left in spring. The account is still enabled, and its last sign-in is from March.
- Why it matters: Often the person has left. Nobody notices when somebody else uses the account.
- What to do: Ask for each account whether somebody still needs it. If not, disable it, and delete it some weeks later.
- Where: Active Directory Users and Computers: right-click the account, Disable Account.
- Fine to leave: For somebody who is away for long, or for an account kept for emergencies that is locked away. Disable the first one until the person is back.
- [Documentation of the maker](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts)

### AD-007: An account is older than 30 days and was never used

- Severity: low, medium for an administrator
- Example: An account made in January for a trainee who never came. It is enabled, and nobody has ever signed in with it.
- Why it matters: It often still has its first password, which more than one person knows.
- What to do: Ask who each account was made for. Disable it if nobody needs it, or give it a new password.
- Where: Active Directory Users and Computers: right-click the account, Disable Account or Reset Password.
- Fine to leave: For an account kept for emergencies, when its password is locked away and somebody checks it once a year. And for one that only stands for a service, such as a storage account of Azure: nobody ever signs in with it, and it is in use.
- [Documentation of the maker](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts)

### AD-008: A description may hold a password

- Severity: medium, high for an administrator
- Example: The description of `scanner` says `Password: Example-2019`.
- Why it matters: Every account of the domain can read descriptions. The relay looks for words such as "password" and for texts that look like one, so it can be wrong.
- What to do: Look at each description in Active Directory Users and Computers. If one is a password, change the password first, then delete the text.
- Where: Active Directory Users and Computers, the account's Properties, General tab, Description. Reset Password is in the menu of the right mouse button.
- Fine to leave: When you have looked and the text is no password.
- [Documentation of the maker](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts)

### AD-009: Domain Admins has more than five members

- Severity: medium
- Example: Domain Admins has nine enabled members, three of them through another group.
- Why it matters: Each of them can do everything in the domain. One stolen password is enough.
- What to do: Keep a few accounts that are used for nothing else. Give everybody else only the rights they need, for example for a part of the domain.
- Where: Active Directory Users and Computers, the group's Properties, Members tab. For smaller rights: right-click a part of the domain, Delegate Control.
- Fine to leave: In a large organization with many administrators, when each of them has an account of its own for this and uses another one for daily work.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory)

### AD-010: A disabled account is still in an admin group

- Severity: low
- Example: A former colleague's account is disabled, and still a member of Domain Admins.
- Why it matters: Whoever enables it again, by mistake or on purpose, gets an administrator at once.
- What to do: Take each disabled account out of the group.
- Where: Active Directory Users and Computers, the account's Properties, Member Of tab: select the group, Remove.
- Fine to leave: For the built-in Administrator, when you disabled it on purpose: it can't leave the group Administrators.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)

### AD-011: An administrator's password is older than a year

- Severity: medium
- Example: The password of `admin-pat` is 700 days old, and the account is in Domain Admins.
- Why it matters: The longer it stays the same, the more places and people may know it: old scripts, notes, former colleagues.
- What to do: Change each such password, and look for scripts and services that still use an old one.
- Where: Active Directory Users and Computers: right-click the account, Reset Password.
- Fine to leave: For an account kept for emergencies, with a long random password that is locked away and was not used since.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)

### AD-012: An administrator has a service name

- Severity: high
- Example: The account that a SQL Server runs with has a service name and is in Domain Admins.
- Why it matters: Every account of the domain can ask for data that is encrypted with the password of an account with a service name (SPN), and then guess the password without being seen or locked out. Here that would make somebody an administrator.
- What to do: Run the service with an account of its own that has no admin rights, best a group managed service account, and remove the service name from the administrator.
- Where: `setspn -L OLD` lists the service names. Give the service the new account. Then take the name from the old one with `setspn -D SPN OLD`, and at once give it to the new one with `setspn -S SPN NEW`. In between, Kerberos sign-ins to the service can fail.
- Fine to leave: Never.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)

### AD-013: The password of krbtgt is older than 180 days

- Severity: medium
- Example: The password of krbtgt is from the day the domain was made.
- Why it matters: All sign-ins of the domain rest on this one password. Whoever once stole it can sign in as anybody until it is changed twice.
- What to do: Change it. Wait until all domain controllers have it, and at least ten hours, or longer when a ticket in your domain is valid for longer. Then change it a second time. Follow Microsoft's guide.
- Where: Active Directory Users and Computers: turn on View, Advanced Features, or krbtgt stays hidden. Then Users: right-click krbtgt, Reset Password. What you type there doesn't matter, Windows makes its own.
- Fine to leave: Never for long. But don't change it twice in a hurry: that breaks all sign-ins until people and services sign in again.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)

### AD-014: A computer runs a Windows without free updates, or soon without

- Severity: medium, high for a server that already gets none
- Example: A file server that runs Windows Server 2012 R2, or one with a version whose free updates end within half a year.
- Why it matters: New security holes in it stay open, and they are public. The directory does not say whether a computer still gets updates in another way.
- What to do: Install a newer Windows, for Windows 11 its next version, or replace the computer. If an old one has to stay, keep it away from the rest of the network.
- Where: On the computer itself. Settings > System > About shows its version.
- Fine to leave: When you buy Microsoft's longer updates for it, or when it can't be replaced, such as the computer of a machine, and it reaches nothing but that machine.
- [Documentation of the maker](https://learn.microsoft.com/en-us/lifecycle/products/)

### AD-015: A computer was not used for 90 days

- Severity: low
- Example: The account of a notebook that was last on the network in May.
- Why it matters: It is probably gone, but its account still works. If it comes back, it misses months of updates.
- What to do: Ask who has each computer. If nobody knows, disable its account, and delete it some weeks later. Before that, save its BitLocker recovery keys if the directory holds them, because they are deleted with it.
- Where: Active Directory Users and Computers: right-click the computer, Disable Account.
- Fine to leave: For a computer that is used only now and then, such as one for training. Start it once a month, so that it gets its updates. And for an account that is no single computer, when you know what it is for. The review leaves out the names of clusters, storage accounts of Azure, AZUREADSSOACC and AzureADKerberos for the sign-in with Microsoft Entra ID, and accounts with a service name that never signed in, such as the one that several Exchange servers share.
- [Documentation of the maker](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts)

### AD-016: Trusted for delegation to every service

- Severity: high
- Example: The account of a web server has "Trust this computer for delegation to any service" chosen.
- Why it matters: Whoever signs in there leaves a ticket that can be used in their name everywhere in the domain. Whoever controls this computer or account can become an administrator that way. Domain controllers need it and are left out.
- What to do: On the Delegation tab, choose "Trust this computer for delegation to specified services only", or turn it off if nothing needs it. Mark admin accounts as "sensitive and cannot be delegated".
- Where: Active Directory Users and Computers, Properties of the computer or account, Delegation tab.
- Fine to leave: Hardly ever. Some old programs need it. Then mark all admin accounts as "sensitive and cannot be delegated" first.
- [Documentation of the maker](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/accounts)

### AD-017: Everybody may add computers to the domain

- Severity: medium
- Example: ms-DS-MachineAccountQuota is 10, as in every new domain.
- Why it matters: Every account can add computers nobody knows about and controls them. This is how Windows sets up a new domain.
- What to do: Give the right to join computers to the people who do it, then set the attribute ms-DS-MachineAccountQuota of the domain to 0.
- Where: In PowerShell: `Set-ADDomain DOMAIN -Replace @{"ms-DS-MachineAccountQuota"="0"}`. First give the right to those who need it: right-click the folder for computers, Delegate Control.
- Fine to leave: When the policy "Add workstations to domain" on the domain controllers names only the people who do it; the relay can't see that. Or when everybody has to be able to join their own computer, and somebody looks at new computers regularly.
- [Documentation of the maker](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/identity-infrastructure)

### AD-018: The password rules of the domain are weak

- Severity: medium, high when passwords can be short and accounts are never locked
- Example: The minimum length is 7, or the number of wrong attempts before a lockout is 0.
- Why it matters: Short passwords are guessed quickly. Without a lockout, somebody can try as many as they like.
- What to do: In the Default Domain Policy, set a minimum length of at least 8, better 14, and lock accounts after about 10 wrong attempts. Microsoft names 8 and 10.
- Where: Group Policy Management, Default Domain Policy, Edit: Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies.
- Fine to leave: When rules of their own for groups are stricter and cover everybody. The review can't see them, so the finding stays.
- [Documentation of the maker](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length)

### AD-019: The recycle bin of Active Directory is off

- Severity: low
- Example: The domain is older than Windows Server 2008 R2, or nobody has ever turned the recycle bin on. It is off in every new domain.
- Why it matters: A user, group or whole department that somebody deletes by mistake comes back only from a backup.
- What to do: Turn it on in the Active Directory Administrative Center. It can't be turned off again, and it takes more room. It doesn't bring back what was deleted before.
- Where: Active Directory Administrative Center: select the domain, Enable Recycle Bin.
- Fine to leave: When a backup program can bring back single users and groups, and you have tried it.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin)

### AD-020: Groups contain each other

- Severity: low, medium when an admin group is one of them
- Example: The group `Office` is in `Sales`, and `Sales` is in `Office`.
- Why it matters: Everybody in one of these groups is in all of them. So nobody sees at a glance who has which rights, and one wrong member counts for all.
- What to do: Decide which group should contain the other, and remove the membership in the other direction.
- Where: Active Directory Users and Computers, the group's Properties, Members and Member Of tabs.
- Fine to leave: When all these groups are meant to have the same members and the same rights. One group would do then.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)

### AD-021: Everybody is in an admin group

- Severity: high
- Example: Authenticated Users is in the group Administrators, because a program did not work without it.
- Why it matters: Windows has built-in identities that stand for many people at once, such as Everyone or Authenticated Users. In an admin group, one of them makes everybody with any account an administrator. The same is true for Domain Users, because every new user is in it. Domain Computers is no better: every user may add computers to a new domain. Domain Guests holds the Guest account, which has no password at first.
- What to do: Take each such identity or group out of the admin group, and give the few people who need these rights accounts of their own for it.
- Where: Active Directory Users and Computers, the group's Properties, Members tab: select the identity or the group, Remove.
- Fine to leave: Never.
- [Documentation of the maker](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)

### What the Active Directory review does not look at

No finding about these does not mean that they are fine.

- Passwords and service names of computers and managed service accounts in an admin group. Windows changes these passwords by itself, so AD-011 and AD-012 look only at users. AD-009 and AD-010 count them all.
- Service names and descriptions that the relay's account may not read. They look empty, so AD-008 and AD-012 find nothing there, and AD-015 can name an account that is no single computer. A group whose members it may not read looks empty, too.
- Rights on single accounts and groups, such as who may reset the password of an administrator. Somebody can be as powerful as an administrator that way without being in an admin group.
- Admin groups of your own, and DnsAdmins. The review knows eleven groups that Windows brings along, such as Domain Admins, Administrators and Backup Operators, with everybody who is in them through other groups.
- Whether a password is easy to guess, or known to others. The relay never sees passwords or their hashes.
- Service names of ordinary accounts. AD-012 looks at administrators only.
- Disabled accounts, except those in an admin group (AD-010).
- The passwords of read-only domain controllers, whose accounts are called krbtgt with a number. AD-013 looks at krbtgt itself.
- Password rules for single groups. Only administrators can read them.
- The certificate service of Windows and its templates.
- Other domains of the same forest, and trust between domains.
- Accounts in Microsoft Entra ID.
- Who signs in when and from where, and attacks that are going on.
- Backups of the domain controllers, and whether they pass changes on to each other.
- Delegation to certain services only, and delegation that is set on the target. AD-016 looks for delegation to every service.
- Updates that are missing on a Windows that still gets them. AD-014 knows the version only. It can't judge systems from other makers, or a Windows 11 that is newer than this relay.
- Group policies, except the password rules of the whole domain. That is also true for who may add computers to the domain.
- Whether passwords need different kinds of characters, and whether the limit for wrong ones is much too high. AD-018 finds short passwords, and domains without any limit.
- The local administrators of each computer, and whether their passwords are the same everywhere.
- Old ways to sign in and to share files, such as NTLM and SMB 1.

## UniFi

### UNI-001: A WiFi without a password

- Severity: medium, low when a page comes first where a guest signs in
- Example: The WiFi "Shop" has the protection Open, and no page comes first.
- Why it matters: Everybody near enough can join, also from the street. And what goes through the air isn't encrypted, so others can read along whatever a website or program doesn't encrypt itself.
- What to do: Give the WiFi a password with WPA2 or WPA3, also the one for guests. A poster on the wall can show it.
- Where: In UniFi Network, in the settings of the WiFi, at its security.
- Fine to leave: For a WiFi for guests that should be without a password, when it leads into a network of its own from which nobody gets to the others.

### UNI-002: Guests get into a network that others use too

- Severity: medium, high when the WiFi has no password and no page comes first
- Example: The WiFi "Guests" leads into the network "Default", where the computers of the office are.
- Why it matters: Somebody in the same network can talk to the computers, printers and cameras there, and no firewall rule stands between them.
- What to do: Make a network of its own for guests, with its own VLAN, and choose it in the settings of the WiFi. Then look whether the rules of the gateway keep it away from the other networks.
- Where: In UniFi Network, first in the settings of the networks, then in those of the WiFi.
- Fine to leave: When UniFi keeps the guests apart in another way. The relay doesn't see such settings.

### UNI-003: A device is not online

- Severity: medium
- Example: The access point "AP meeting room" has the state "connection interrupted".
- Why it matters: UniFi has no connection to it. An access point or a switch can be broken or without power, and whatever hangs on it can be cut off. If it still works, nobody can change its settings, and it gets no updates.
- What to do: Look whether the device has power and its cable is in. If it does, look at the port of the switch it hangs on, and then start the device again.
- Where: At the device itself. UniFi Network shows in its list of devices when it was last there.
- Fine to leave: For a device that is switched off on purpose. One that is gone for good is better removed from UniFi.

### UNI-004: Devices without the newest firmware

- Severity: low
- Example: For the switch "Switch cellar" with 7.2.120, UniFi offers a newer firmware.
- Why it matters: A newer firmware often closes security holes. The relay doesn't know what is in this one.
- What to do: Read what Ubiquiti writes about the new firmware, and update at a quiet time: the device starts again and is away for some minutes. Begin with one device of each model.
- Where: In UniFi Network, in the list of devices. Its settings can also have a time for updates by themselves.
- Fine to leave: For some days, when you wait to hear whether others have trouble with the new one.

### UNI-005: A device that UniFi doesn't support

- Severity: medium
- Example: An old access point is still in the list, and UniFi marks it as not supported.
- Why it matters: UniFi says so itself. Mostly the device is too old. Then it gets no updates any more, and a hole that somebody finds stays open.
- What to do: Look on Ubiquiti's pages what this model still gets, and plan a new device.
- Where: UniFi Network marks it in the list of devices.
- Fine to leave: For a short time, until the new device is there.

### What the UniFi review does not look at

No finding about these does not mean that they are fine.

- The rules of the gateway, port forwards and VPNs. So the review doesn't know whether a network for guests is really kept apart.
- How long or how good the password of a WiFi is. The relay never asks for it.
- What hangs on a cable in a network for guests. The review only sees where the WiFis lead, and which network is the default one.
- A WiFi that is switched off. For a network that is switched off, the review doesn't say so.
- Which network the access points are in. UniFi only says that a WiFi leads into the same one.
- Whether the UniFi Network application and the system of the console are current.
- Who may sign in to the console.
- Which firmware is the newest one, and what it repairs. UniFi only says that there is one.
- Since when a device is away.

## Veeam

### VEE-001: A machine in a backup, but without a good copy

- Severity: high
- Example: The machine "archive" is in a backup, and Veeam has no copy of it.
- Why it matters: When this machine breaks today, there is nothing to bring it back from.
- What to do: Look at the last run of the job that has this machine, repair what it names, and run the job once by hand. Then look whether a copy is there.
- Where: In the Veeam console, in the list of backups on disk, and in the history of the job.
- Fine to leave: For a machine that somebody added today, until its job has run. Or for one that is gone for good: then take it out of the job.

### VEE-002: The newest copy of a machine is not a good one

- Severity: medium, high when Veeam marked it as infected or suspicious
- Example: The newest copy of "printserver" has the mark "Suspicious".
- Why it matters: Veeam says itself that something is wrong with this copy. Who needs it in an emergency learns that too late. A mark for malware can also mean that the machine itself is infected.
- What to do: With a mark for malware, look at the machine first, and keep the older copies until you know more. Otherwise run the job again. Then try to restore something from the new copy.
- Where: In the Veeam console. The properties of the backup list its copies.
- Fine to leave: When somebody looked at the machine and the mark was a false alarm.

### VEE-003: The newest good copy of a machine is old

- Severity: medium, high when it is more than 31 days old
- Example: The newest good copy of "ledger" is 12 days old. The check looks for more than 8 days, so a job that runs once a week is no finding.
- Why it matters: Everything that changed on the machine since then would be lost.
- What to do: Look whether the job of this machine still runs, whether it is disabled, and whether the machine is still in it.
- Where: In the Veeam console, in the settings of the job, at its machines and its schedule.
- Fine to leave: For a machine that is switched off or gone for good, when you keep its last copy on purpose, and for a job that runs once a month on purpose.

### VEE-004: The backup of a machine fails again and again

- Severity: medium
- Example: The backup of "ledger" failed 3 times, first on 22 Dec and last on 24 Dec, and no other one ended well.
- Why it matters: One failed night can happen. When it goes on, the newest copy gets older each day.
- What to do: Read what Veeam says about it in the history of the job, and repair that. Often it is a password that changed, a full disk, or a machine that has another name now.
- Where: In the Veeam console, in the history of the job. Your AI client can also ask for the runs, with their messages.
- Fine to leave: For a machine that is switched off or gone for good. Better take it out of the job, so that a real failure stands out. An accepted finding opens again after a good run in between, but only for 14 days: then the relay doesn't see that run any more.

### VEE-005: A job is disabled

- Severity: low
- Example: The job "Old intranet" has the status Disabled.
- Why it matters: It doesn't run by itself. Often somebody disabled it for a day of work and forgot it, and nothing tells you later: a job that doesn't run doesn't fail.
- What to do: Ask who disabled it and why. Enable it again, or delete it when nobody needs it.
- Where: In the Veeam console, in the list of jobs.
- Fine to leave: For a job that somebody only starts by hand.

### VEE-006: Storage for backups is nearly full

- Severity: medium, high when less than 3 percent are free
- Example: Storage "Second building" has 5 percent of its space free. The check looks for less than 10 percent.
- Why it matters: When the space runs out, no new copy can be saved, and the jobs fail.
- What to do: Look what takes the space: old backups of machines that are gone, or more copies than you need. Otherwise add space, or let a job save somewhere else.
- Where: In the Veeam console, in the list of repositories.
- Fine to leave: When it has been like this for a long time and doesn't grow, or for a part of a larger place whose other parts have enough room. An accepted finding opens again when less than 1 percent is free.

### VEE-007: Storage for backups is offline

- Severity: medium, no finding when the storage is set up for drives that somebody swaps
- Example: Veeam says that the storage "Old disk" isn't online.
- Why it matters: As long as it is offline, nothing can be saved there, and nothing can be restored from there.
- What to do: Did somebody take the disk out on purpose, for example to swap it for another one? Then you can accept this finding. Otherwise look whether the computer or the disk behind it is on, and whether the Veeam server reaches it.
- Where: At the computer or the disk itself. The Veeam console shows the state in the list of repositories.
- Fine to leave: For a disk that you take out on purpose, so that nobody can delete its copies over the network.

### VEE-008: Machines with copies in only one place

- Severity: medium
- Example: 42 machines have all their copies only in the storage "Cellar".
- Why it matters: When this one place burns, breaks or gets encrypted, all copies of these machines are gone at once.
- What to do: Add a backup copy job that saves these machines to a second storage, best in another building and where nobody can change or delete the copies.
- Where: In the Veeam console, with a new job of the kind Backup Copy.
- Fine to leave: When there is a second copy that the relay doesn't see, for example on tape, or one that another program makes of the whole storage. An accepted finding opens again when its list changes: a machine is added or gone, or one is in one more or one fewer backup.

### What the Veeam review does not look at

No finding about these does not mean that they are fine.

- Whether a copy can be restored. Only a trial shows that.
- Whether a disk that somebody can take out is there right now, also when its storage is online and the copies on it are good.
- Machines that nobody added to a job. Your AI client can ask for a list of names, such as those of your domain, whether they are in a backup.
- Which job a run belongs to. Veeam's list of runs doesn't say it, so runs with the same name count together, also when two jobs or two machines have this name. When some go well and others fail on several days, the report says under not checked that it can't tell.
- Whether a copy holds the whole machine, or only some disks or folders.
- Whether two places are really apart, or two disks in one computer, and whether one of them is out of reach for somebody who breaks in.
- Whether the backups are encrypted, and where the password for them is.
- Whether a part of a larger place is in maintenance or sealed.
- Storage that Veeam has in other lists, such as external repositories, and tapes.
- The version of Veeam, and who may sign in to it. Veeam tells both only to its administrators.

## Microsoft Entra ID

### ENT-001: A guest has an admin role

**Not in v0.7.1 and older.** To use this now, [build the relay yourself](start.md#newer-than-the-release).

- Severity: medium, high when Microsoft calls one of the roles privileged and it counts for the whole directory
- Example: Somebody from a service company was invited as a guest and got the role User Administrator. The work ended last year, and the role is still there.
- Why it matters: Another organization decides how well this account is protected, and whether it still belongs to somebody who works there.
- What to do: Give the person an account of your own directory for this work, or take the role away.
- Where: Microsoft Entra admin center > Entra ID > Roles & admins, open the role, Assignments. For somebody who has it through a group: Groups > the group > Members.
- Fine to leave: When this company looks after your directory by contract, only for the roles that it needs, and somebody checks the list from time to time.
- [Documentation of the maker](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices)

### ENT-002: A switched-off account still has an admin role

**Not in v0.7.1 and older.** To use this now, [build the relay yourself](start.md#newer-than-the-release).

- Severity: low
- Example: Somebody left. The account can't sign in any more, and it is still Exchange Administrator.
- Why it matters: Whoever switches it on again, by mistake or on purpose, gets an administrator at once.
- What to do: Take the roles away from each switched-off account, also those that it has through a group.
- Where: Microsoft Entra admin center > Entra ID > Users > the user > Assigned roles. For a role through a group: Groups > the group > Members.
- Fine to leave: For a short time, while somebody is away and comes back to the same work.
- [Documentation of the maker](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices)

### ENT-003: Only one person is global administrator

**Not in v0.7.1 and older.** To use this now, [build the relay yourself](start.md#newer-than-the-release).

- Severity: medium
- Example: The owner of the office is the only global administrator, and the phone with the second factor breaks.
- Why it matters: When this account is locked, lost or its owner is away, nobody can repair the directory any more.
- What to do: Make a second account for emergencies, with a long password and a second factor of its own, both kept in a safe place.
- Where: Microsoft Entra admin center > Entra ID > Users, make the account. Then Entra ID > Roles & admins > Global Administrator > Add assignments.
- Fine to leave: Never for long. Even a small office needs a second way in.
- [Documentation of the maker](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)

### ENT-004: More than 4 people are global administrators

**Not in v0.7.1 and older.** To use this now, [build the relay yourself](start.md#newer-than-the-release).

- Severity: medium
- Example: Nine people of the IT team have the role, because it was the quickest way when they started.
- Why it matters: Each of them can do everything in the directory. One stolen sign-in is enough.
- What to do: Keep a few, and give everybody else only the role for their work, such as User Administrator or Exchange Administrator.
- Where: Microsoft Entra admin center > Entra ID > Roles & admins > Global Administrator. Give the smaller role first, then remove this one.
- Fine to leave: In a large organization, when each of them has an account of its own for this and uses another one for daily work.
- [Documentation of the maker](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices)

### ENT-005: A group gives an admin role to everybody in it

**Not in v0.7.1 and older.** To use this now, [build the relay yourself](start.md#newer-than-the-release).

- Severity: info
- Example: The group IT Support has the role Helpdesk Administrator, and somebody who changed the department two years ago is still in it.
- Why it matters: Whoever may add somebody to the group makes an administrator. That is easy to overlook.
- What to do: Look at who is in the group, and who may change that. Take out everybody who doesn't need the role.
- Where: Microsoft Entra admin center > Groups > the group > Members and Owners.
- Fine to leave: This is a good way to give a role when somebody looks at the group regularly.
- [Documentation of the maker](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept)

### What the Microsoft Entra ID review does not look at

No finding about these does not mean that they are fine.

- Whether an administrator has a second factor, and which one. The relay doesn't ask Microsoft for it.
- When an administrator signed in last. The relay doesn't ask Microsoft for it.
- The rules for signing in (Conditional Access) and the security defaults.
- Apps with permissions that make them as powerful as an administrator. ENT-001 to ENT-004 look only at people.
- Who may switch on the membership in a group with a role for a time.
- Rights in Azure, and roles that exist only inside a service such as Exchange.
- The staff of a Microsoft partner who looks after the directory.
- What the roles of your own may do. The review takes over from Microsoft whether a role is privileged.
