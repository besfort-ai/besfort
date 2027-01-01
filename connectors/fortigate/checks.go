// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// Where Fortinet describes these things.
const (
	docsPolicy     = "https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy"
	docsProfiles   = "https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/889496/security-profiles"
	docsAdmin      = "https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/555436/hardening"
	docsAdminRules = "https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/364729/password-policy"
	docsServer     = "https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/55107/protecting-an-ssl-server"
)

var (
	allowsEverything = &checks.Check{ID: "FGT-001", Title: "A policy allows everything", Severity: checks.High,
		Reason:  "Everything on one side can reach everything on the other side with any service, an infected computer too.",
		Fix:     "Limit it to the sources, destinations and services that are really needed.",
		Docs:    docsPolicy,
		Example: "A policy from `lan` to `servers` with source `all`, destination `all`, service `ALL` and the action ACCEPT. An own address object that holds every address counts like `all`. Services of your own that open every TCP and UDP port together count like `ALL`.",
		Repair:  "Policy & Objects > Firewall Policy, edit the policy: Source, Destination and Service. Look at the policy's logs first, so that you know what really uses it.",
		Ask:     "Which sources, destinations and services does this policy really have to let through?",
		Leave:   "Hardly ever. While two networks are being joined it can be right for some time. Then write into the comment why, and until when."}
	allowsAllOutbound = &checks.Check{ID: "FGT-002", LeavesTo: []string{"FGT-001"}, Title: "An outbound policy allows every service to the internet", Severity: checks.Medium,
		Reason:  "Malware can send data out and get orders over any port. This is common in small offices, and still worth tightening.",
		Fix:     "Allow only the services people need (web, DNS, mail, VPN clients) and keep security profiles on.",
		Docs:    docsPolicy,
		Example: "A policy from `lan` to `wan1` with source `all`, destination `all` and service `ALL`. The interface `wan1` has the role WAN. Policies for certain sources, such as `Office-LAN`, count too. They come as one finding for each way out, because there is often one for each network. It has the numbers of all of them.",
		Repair:  "Policy & Objects > Firewall Policy, edit the policy: Service. The policy's logs show which services people use.",
		Ask:     "Which services do people need on the internet through this policy?",
		Leave:   "In a small office whose programs need many different ports, when security profiles are on and all sessions are logged. Then it is a decision and not an accident."}
	opensService = &checks.Check{ID: "FGT-003", Title: "A policy opens a risky service to the whole internet", Severity: checks.High,
		Reason:  "RDP, SMB, SSH and Telnet are searched for and attacked all the time, and ALL includes them. One weak password or missing update lets somebody in.",
		Fix:     "Put these services behind the VPN, or restrict the source to known addresses.",
		Docs:    docsPolicy,
		Example: "A policy from `wan1` to `servers` with source `all` and service `RDP`. The port counts, whatever the service is called: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.",
		Repair:  "Policy & Objects > Firewall Policy, edit the policy: put the address objects of those who need it into Source in place of `all`. Or switch the policy off once they come in over the VPN.",
		Ask:     "Who needs this service from outside, and from which addresses? Or can they come in over the VPN?",
		Leave:   "For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet."}
	noLogging = &checks.Check{ID: "FGT-004", Title: "A policy does not log allowed traffic", Severity: checks.Medium,
		Reason:  "After an incident nobody can see who reached what.",
		Fix:     "Set Log allowed traffic to All sessions. Security events is enough only when the policy has security profiles, and then logs only what they find.",
		Docs:    docsPolicy,
		Example: "A policy with Log Allowed Traffic switched off. Or one that logs security events only, and has no security profile: then there is nothing to log.",
		Repair:  "Policy & Objects > Firewall Policy, edit the policy: Log Allowed Traffic, All Sessions.",
		Leave:   "For much traffic that nobody will ever look up, such as the nightly backup between two servers of your own, when the logs would get too large."}
	notInspected = &checks.Check{ID: "FGT-005", Title: "Internet traffic is not inspected", Severity: checks.Low,
		Reason:  "Without a security profile the firewall looks at addresses and ports only, so it lets known malware and attacks through. And with a profile it sees what is inside encrypted traffic, such as HTTPS, only when the policy also has an SSL inspection profile that decrypts it, such as deep-inspection.",
		Fix:     "Apply at least IPS and web filtering, if your FortiGate has them, together with an SSL inspection profile.",
		Docs:    docsProfiles,
		Example: "A policy from `lan` to `wan1` without antivirus, web filter, IPS or another security profile. Or one with profiles and with SSL inspection set to `no-inspection`. With `certificate-inspection` there is a note and no finding.",
		Repair:  "Policy & Objects > Firewall Policy, edit the policy: Security Profiles, and SSL Inspection below them. Try `deep-inspection` with a few computers first: each needs the FortiGate's certificate, and some programs refuse it.",
		Ask:     "Which security profiles are right for this traffic? And does every computer behind this policy have the certificate of the FortiGate, if one of them opens encrypted traffic?",
		Leave:   "For devices that take no foreign certificate, such as payment terminals, when their policy allows only the addresses they need. Or when something else inspects the same traffic, such as a web proxy."}
	neverApplies = &checks.Check{ID: "FGT-006", Title: "A policy is hidden by an earlier one", Severity: checks.Medium,
		Unless:  "high when the earlier policy has the opposite action",
		Reason:  "The policy never applies. Whoever reads or changes it thinks it does something, and it does nothing.",
		Fix:     "Move it above the earlier policy, narrow the earlier one, or delete it.",
		Docs:    docsPolicy,
		Example: "Policy 5 lets `Office-LAN` reach `all` with service `ALL`. Policy 8 stands below it, between the same interfaces, and lets `Office-LAN` reach `File-Server` with `SMB`.",
		Repair:  "Policy & Objects > Firewall Policy: drag the policy above the earlier one. The view By Sequence shows the real order; not every version of 7.4 has it. Before you move a policy, look at what it will allow or block from then on.",
		Ask:     "Which of the two policies is right for this traffic?",
		Leave:   "It does no harm as long as both have the same action, the same security profiles, the same logging and the same NAT. But whoever deletes the earlier policy later switches this one on without knowing."}
	neverUsed = &checks.Check{ID: "FGT-007", LeavesTo: []string{"FGT-006"}, Title: "A policy has no hits", Severity: checks.Low,
		Reason:  "If it allows something, it is an opening that may not be needed. And every extra policy makes the list harder to check.",
		Fix:     "Check whether it is still needed; disable it for a while before deleting.",
		Example: "A policy that is switched on, its hit counter is 0, no traffic was counted, and no session is open.",
		Repair:  "Policy & Objects > Firewall Policy, switch the policy off. When nobody has missed it for a while, delete it.",
		Ask:     "Does anybody still need this policy, also for something rare?",
		Leave:   "When the policy is new, when the counters started again not long ago, for example after a reboot, or when it is for something rare, such as a second internet line."}
	longUnused = &checks.Check{ID: "FGT-008", LeavesTo: []string{"FGT-006"}, Title: "A policy had no new connection for 90 days", Severity: checks.Low,
		Reason:  "What it was made for may be gone. If it allows something, the opening is still there.",
		Fix:     "Check whether it is still needed.",
		Example: "A policy that is switched on, its last new connection was 120 days ago, and no session is open.",
		Repair:  "Policy & Objects > Firewall Policy, switch the policy off. When nobody has missed it for a while, delete it.",
		Ask:     "Does anybody still need this policy, also for something rare?",
		Leave:   "When it is for something that happens once or twice a year."}
	switchedOff = &checks.Check{ID: "FGT-009", Title: "A policy is disabled or has run out", Severity: checks.Info,
		Reason:  "It has no effect now, but it makes the list longer, and somebody can switch it on or change its dates by mistake.",
		Fix:     "Delete it if nobody needs it, or note in its comment why it is kept.",
		Example: "A policy that is switched off. Or one whose own end date, or whose one-time schedule, is over.",
		Repair:  "Policy & Objects > Firewall Policy: select the policy, then Delete. To keep it, edit it and write the reason into Comments.",
		Leave:   "When you switch it on now and then, such as for a supplier who looks after a machine from outside."}
	adminFromInternet = &checks.Check{ID: "FGT-010", Title: "Admin access on an internet interface", Severity: checks.Medium,
		Unless:  "high for HTTP and Telnet, because they send passwords unencrypted; HTTPS, SSH and SNMP stay medium",
		Reason:  "Unless trusted hosts limit it, anybody on the internet can try passwords and known bugs on the firewall's own management.",
		Fix:     "Remove these from Administrative access on the WAN interface; manage it from the LAN or over VPN, and set trusted hosts for every admin.",
		Docs:    docsAdmin,
		Example: "The interface `wan1` has the role WAN, and HTTPS is ticked under Administrative Access: for IPv4, for IPv6 or for a second address.",
		Repair:  "Network > Interfaces, edit the interface: Administrative Access, IPv4 and IPv6, and each address under Secondary IP Address. First make sure that you reach the FortiGate from the LAN or over VPN, so that you don't lock yourself out. Trusted hosts: System > Administrators, edit each one, Restrict login to trusted hosts. They count from everywhere, so before you save, put in the addresses you work from yourself, also in the LAN, and those of your monitoring.",
		Leave:   "For HTTPS, SSH and SNMP, when every admin has trusted hosts, for IPv6 too if the interface has it. The review doesn't judge them, so the finding stays. A connected FortiGate doesn't show them to the relay. The review of a backup file lists how many each admin has. Never for HTTP and Telnet: trusted hosts don't keep anybody from reading the password on its way."}
	unprotected = &checks.Check{ID: "FGT-011", LeavesTo: []string{"FGT-001", "FGT-003"}, Title: "A server open to the internet has no protection against attacks", Severity: checks.Low,
		Reason:  "Everybody on the internet can reach this server, and the firewall looks only at addresses and ports. IPS looks inside the traffic for known attacks and can stop them. In encrypted traffic it sees little, as long as the FortiGate doesn't look into it.",
		Fix:     "Choose an IPS profile in the policy, if your FortiGate has one. Keep the server up to date in any case.",
		Docs:    docsServer,
		Example: "A policy from `wan1` to `Web-Server` with source `all` and service `HTTPS`, without IPS and without a web application firewall. Antivirus or a web filter alone doesn't count.",
		Repair:  "Policy & Objects > Firewall Policy, edit the policy: Security Profiles, IPS. For HTTPS also SSL Inspection: a profile that is set to `Protecting SSL Server` and has the certificate of your server. Do it at a quiet hour, and then try whether the server still answers.",
		Ask:     "Which IPS profile is right for this server?",
		Leave:   "When the policy leads to something that protects the server itself, such as a web proxy of your own. A protection service on the internet is no reason: whoever knows the address of your server goes past it. Allow only the addresses of that service as the source, then this finding goes away too."}
	noPasswordRules = &checks.Check{ID: "FGT-012", Title: "No rules for the passwords of the admins", Severity: checks.Low,
		Reason:  "Then it is up to each admin how long the password is and how easy it is to guess. The review has not looked at any password.",
		Fix:     "Switch the password policy on for the admins, with at least 12 characters. A second factor for each admin helps even more.",
		Docs:    docsAdminRules,
		Example: "The password policy is off. Or it is on, but only for the pre-shared keys of IPsec.",
		Repair:  "System > Settings, in FortiOS 8.0 under Access: set `Password scope` to `Admin` or `Both`, and set the minimum length. An admin whose password doesn't fit has to choose a new one at the next sign-in, so tell the others first.",
		Leave:   "When all admins sign in through another system that has rules of its own, such as your directory. The password of the local admin for emergencies still has to be a good one."}
)

// ofDevice are the checks that don't look at the policies.
var ofDevice = []*checks.Check{adminFromInternet, noPasswordRules}

// Checks are all checks of the firewall review.
var Checks = checks.System{Name: "FortiGate", Checks: []*checks.Check{
	allowsEverything, allowsAllOutbound, opensService, noLogging, notInspected,
	neverApplies, neverUsed, longUnused, switchedOff, adminFromInternet, unprotected, noPasswordRules,
}, NotLookedAt: []string{
	"Policies that allow every service to certain destinations only, and those between your own networks that are for certain sources only. FGT-001 needs `all` as the source and as the destination, and FGT-002 as the destination.",
	"Services that open every port of TCP or of UDP, but not of both. FGT-001 and FGT-002 also pass over a service of your own that the relay can't read completely, or that is limited to certain destinations, applications or source ports. They don't say when somebody limited the service `ALL` itself.",
	"Whether an SSL inspection profile has the certificate of your server. Without it, IPS sees little of encrypted traffic to the server.",
	"Interfaces to the internet without the role WAN, when nothing shows it, such as a second line that gets its address by DHCP. For FGT-002, FGT-003, FGT-005, FGT-010 and FGT-011 the role counts, and the SD-WAN zone `virtual-wan-link`. Only when no interface has the role WAN and SD-WAN has no member, the interface of the default route counts instead. That needs the FortiGate itself, not a backup file. The report asks about an interface with a public IPv4 address or with PPPoE that has another role.",
	"Services other than those of FGT-003 that are open to the whole internet, such as a website over HTTPS. FGT-011 names them only when nothing protects them against attacks.",
	"Whether a service that is only for certain destinations leads anywhere, unless the policy is for all destinations, and which ports a service for certain applications opens. The report names such a policy under \"not checked\" when a port of FGT-003 can be open.",
	"Services that are open to some addresses of the internet only. That is often right, and only you know whose addresses they are.",
	"To which computer and port a virtual IP leads.",
	"IPS for ping and for the parts of an IPsec VPN that are open to the internet, and in a policy that FGT-001 or FGT-003 names already. FGT-011 passes over these.",
	"The local-in policies, which can limit or open the access to the FortiGate itself.",
	"The admins: who they are, their trusted hosts, how good their passwords are, and whether they need a second factor. The review of a backup file lists them, without a word about their passwords. FGT-012 only says whether there are rules for passwords, not whether these are strict enough.",
	"What is set in a security profile, in a profile group, and in an SSL inspection profile of your own.",
	"Address objects that overlap or lie inside each other. For hidden policies the review compares the names, and sees only whether objects hold every address.",
	"Policies of other kinds, such as those for the web proxy, for multicast and against floods of traffic (DoS).",
	"Other virtual domains (VDOMs) than the one that the review reads.",
	"The hit counters of policies that are hidden by an earlier one. FGT-006 names them already, so FGT-007 and FGT-008 don't.",
	"The VPN: who can connect, and how strong its encryption is.",
	"Whether the firmware has known bugs, and whether licenses and signatures are up to date. The report names the version, and says when the relay is made for another one.",
	"Logs, attacks that are going on, and how busy the FortiGate is.",
	"Everything that doesn't pass the FortiGate, such as a second router, or two computers in the same network.",
}}

// ruleChecks are those that look at a single policy in the common form of a rule.
var ruleChecks = rules.Checks{
	AllowsEverything: allowsEverything, AllowsAllOutbound: allowsAllOutbound, OpensService: opensService, NoLogging: noLogging,
	NeverApplies: neverApplies, NeverUsed: neverUsed, LongUnused: longUnused, SwitchedOff: switchedOff,
}

// reportOrder is the order of findings with the same severity about one policy.
var reportOrder = []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected, noLogging, notInspected, neverApplies, neverUsed, longUnused}

// ruleNames are the names of the checks from before they had an ID. Answers keep them.
var ruleNames = map[string]string{
	"FGT-001": "any_any_accept",
	"FGT-002": "any_any_accept",
	"FGT-003": "internet_exposed_service",
	"FGT-004": "logging_off",
	"FGT-005": "no_security_profiles",
	"FGT-006": "shadowed_policy",
	"FGT-007": "unused_policy",
	"FGT-008": "stale_policy",
	"FGT-009": "disabled_policy",
	"FGT-010": "admin_access_on_wan",
	"FGT-011": "server_without_ips",
	"FGT-012": "no_rules_for_admins",
}
