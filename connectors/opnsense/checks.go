// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import "github.com/besfort-ai/besfort/internal/checks"

const docsRules = "https://docs.opnsense.org/manual/firewall.html"

// The checks of the OPNsense review. An ID never gets another meaning.
var (
	checkEverything = &checks.Check{ID: "OPN-001", LeavesTo: []string{"OPN-004"}, Title: "A rule allows everything", Severity: checks.Medium, Unless: "high when the rule is for the side of the internet", Docs: docsRules,
		Reason:  "Every computer behind the interface can reach every other network and the internet on every port, an infected one too.",
		Fix:     "Limit each such rule to the sources, destinations and ports that are really needed.",
		Example: "A rule on `GUESTS` with the action Pass, protocol any, source any and destination any. An alias that holds every address counts like any.",
		Repair:  "Firewall > Rules, edit the rule: Source, Destination, Protocol and Destination port. Switch on Log for some days first and look at Firewall > Log Files > Live View, so that you know what uses it.",
		Ask:     "Which sources, destinations and ports does this rule really have to let through?",
		Leave:   "For a network of your own in a small office, when rules above it block the way to the other networks. Never on the side of the internet."}
	checkOpens = &checks.Check{ID: "OPN-002", LeavesTo: []string{"OPN-004"}, Title: "A rule opens a risky service to the whole internet", Severity: checks.High, Docs: docsRules,
		Reason:  "RDP, SMB, SSH and Telnet are searched for and attacked all the time. One weak password or missing update lets somebody in.",
		Fix:     "Put these services behind a VPN, or restrict the source to known addresses.",
		Example: "A rule on `WAN` with the action Pass, source any and destination port 3389. The port counts, also inside an alias or a range: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.",
		Repair:  "Firewall > Rules, edit the rule: put an alias with the addresses of those who need it into Source. Or switch the rule off once they come in over the VPN.",
		Ask:     "Who needs this service from outside, and from which addresses? Or can they come in over the VPN?",
		Leave:   "For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet."}
	checkNoLog = &checks.Check{ID: "OPN-003", LeavesTo: []string{"OPN-004"}, Title: "A rule lets the internet in and logs nothing", Severity: checks.Low, Docs: docsRules,
		Reason:  "After an incident nobody can see who came in, and when.",
		Fix:     "Switch on Log for each such rule.",
		Example: "A rule on `WAN` lets everybody reach the web server on port 443, and Log is off.",
		Repair:  "Firewall > Rules, edit the rule: Log. The entries stand in Firewall > Log Files.",
		Leave:   "When the server behind it writes its own log of who came in, or when there are so many connections that the log gets too large."}
	checkHidden = &checks.Check{ID: "OPN-004", Title: "A rule is hidden by another one", Severity: checks.Medium, Unless: "high when the other rule does the opposite", Docs: docsRules,
		Reason:  "The rule never applies. Whoever reads or changes it thinks it does something, and it does nothing.",
		Fix:     "Move the hidden rule above the other one, narrow the other one, or delete the hidden one.",
		Example: "A rule lets the network 10.0.10.0/24 go everywhere. Below it, another one blocks the printer 10.0.10.40 in the same network. The printer still goes everywhere.",
		Repair:  "Firewall > Rules: select the rule that should come first, and use the arrow at the other one. Before you move a rule, look at what it will allow or block from then on.",
		Ask:     "Which of the two rules is right for this traffic?",
		Leave:   "It does no harm as long as both do the same. But whoever deletes the other rule later switches this one on without knowing."}
	checkOff = &checks.Check{ID: "OPN-005", Title: "A rule is switched off", Severity: checks.Low, Docs: docsRules,
		Reason:  "Old rules make the list harder to read, and one click switches them on again.",
		Fix:     "Delete each rule that nobody needs any more. Before that, write down what it was for.",
		Example: "A rule for a test last year, switched off and forgotten.",
		Repair:  "Firewall > Rules: the box in front of the rule, or the bin behind it.",
		Leave:   "For a rule that is needed now and then, such as one for the remote support of a maker. Say so in its description."}
	checkGone = &checks.Check{ID: "OPN-006", Title: "The interface of a rule doesn't exist any more", Severity: checks.Low, Docs: docsRules,
		Reason:  "OPNsense leaves the rule out. If it was to block something, that is no longer blocked.",
		Fix:     "Give each such rule the right interface, or delete it.",
		Example: "The interface for guests was removed, and its rules are still there.",
		Repair:  "Firewall > Rules, edit the rule: Interface.",
		Ask:     "Does anybody still need this rule, and on which interface?",
		Leave:   "While you change the interfaces and the rule gets its new one soon."}
	checkForward = &checks.Check{ID: "OPN-007", Title: "A port forward opens a risky service to the whole internet", Severity: checks.High, Docs: "https://docs.opnsense.org/manual/nat.html",
		Reason:  "RDP, SMB, SSH and Telnet are searched for and attacked all the time. It needs no rule that somebody made, so whoever reads only the rules doesn't see it.",
		Fix:     "Put these services behind a VPN, or restrict the source to known addresses.",
		Example: "A port forward on `WAN` with source any leads from port 33389 to port 3389 of a server, and its rule is set to Pass or Register rule. The port inside counts, for the same services as in OPN-002.",
		Repair:  "Firewall > NAT > Destination NAT, edit the port forward: put an alias with the addresses of those who need it into Source. Or switch it off once they come in over the VPN.",
		Leave:   "For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet."}
)

// Checks are all checks of the OPNsense review.
var Checks = checks.System{Name: "OPNsense", Checks: []*checks.Check{checkEverything, checkOpens, checkNoLog, checkHidden, checkOff, checkGone, checkForward}, NotLookedAt: []string{
	"Rules in the old form that are switched off. OPNsense doesn't send them.",
	"One-to-one NAT, and ports that programs open over UPnP.",
	"What an exception or another port forward above takes away from a port forward. OPN-007 can name one that gets no traffic because of that. An exception with a rule of its own is looked at, because that rule opens a port.",
	"Port forwards that log nothing. OPN-003 looks only at rules.",
	"Several rules that together stop what a port forward with Register rule lets in. OPN-007 leaves such a port forward out only when one rule stops all of it. No rule stops one that is set to Pass.",
	"Rules that no longer fit any traffic. OPNsense starts its counters again each time the rules are loaded, and doesn't say when that was.",
	"Rules only for traffic that leaves an interface, in OPN-001. OPNsense lets out everything that it let in.",
	"A rule that is hidden by several others together. OPN-004 looks for one that is enough. In the same way, OPN-002 can name a rule although a rule before it blocks a part of the traffic. When one rule before it blocks all of it, only OPN-004 names it.",
	"TCP packets that belong to no connection. A rule that would only decide about those can count as hidden.",
	"Whether the administration page or SSH of the firewall itself can be reached from the internet on other ports than those in OPN-002.",
	"The version of OPNsense, its updates, users, plugins, intrusion detection and VPN settings.",
}}
