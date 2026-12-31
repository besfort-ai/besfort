// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import "github.com/besfort-ai/besfort/internal/checks"

const docsGroups = "https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview"

// The checks of the Azure review. An ID never gets another meaning.
var (
	checkEverything = &checks.Check{ID: "AZU-001", LeavesTo: []string{"AZU-003"}, Title: "A rule lets everything in", Severity: checks.High, Docs: docsGroups,
		Reason:  "Everybody on the internet can try every port of the machines behind it, also those that nobody meant to open.",
		Fix:     "Limit each such rule to the sources, destinations and ports that are really needed.",
		Example: "An inbound rule with the action Allow, source Any, destination Any, protocol Any and destination port *. The service tag Internet as the source counts like Any.",
		Repair:  "Azure portal > Network security groups > the group > Inbound security rules, edit the rule: Source, Destination and Destination port ranges. The flow logs of the virtual network show what uses it.",
		Leave:   "When a firewall of your own behind it is meant to get all traffic and decide about it."}
	checkOpens = &checks.Check{ID: "AZU-002", LeavesTo: []string{"AZU-003"}, Title: "A rule opens a risky service to the whole internet", Severity: checks.High, Docs: docsGroups,
		Reason:  "RDP, SMB, SSH and Telnet are searched for and attacked all the time. One weak password or missing update lets somebody in.",
		Fix:     "Use Azure Bastion or a VPN for these services, or restrict the source to known addresses.",
		Example: "An inbound rule with the action Allow, source Any and destination port 3389. A range that holds the port counts, too: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.",
		Repair:  "Azure portal > Network security groups > the group > Inbound security rules, edit the rule: set Source to IP Addresses and enter those who need it. Or change Action to Deny once they come in another way.",
		Leave:   "For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet."}
	checkHidden = &checks.Check{ID: "AZU-003", Title: "A rule is hidden by another one", Severity: checks.Medium, Unless: "high when the other rule does the opposite", Docs: docsGroups,
		Reason:  "The rule never applies. Whoever reads or changes it thinks it does something, and it does nothing.",
		Fix:     "Give the hidden rule a lower priority number than the other one, narrow the other one, or delete the hidden one.",
		Example: "A rule with priority 100 allows port 443 from Any. A rule with priority 200 denies port 443 from one network. That network still gets in.",
		Repair:  "Azure portal > Network security groups > the group > the list with the rule, edit the rule: Priority. Before you change it, look at what it will allow or deny from then on.",
		Leave:   "It does no harm as long as both do the same. But whoever deletes the other rule later switches this one on without knowing."}
)

// Checks are all checks of the Azure review.
var Checks = checks.System{Name: "Microsoft Azure", Checks: []*checks.Check{checkEverything, checkOpens, checkHidden}, NotLookedAt: []string{
	"Rules of Azure Virtual Network Manager, which come before those of the groups, and the rules of an Azure Firewall.",
	"Whether a public address leads to the machines behind a rule. A rule can be open and lead nowhere today.",
	"Both groups together, when the subnet and the network card have one. AZU-001 and AZU-002 can name a rule in one of them although the other one keeps the traffic out.",
	"Subnets and network cards without a group.",
	"Rules of a group that hangs at no subnet and no network card. They have no effect, and a note names the group.",
	"Inbound rules for a service tag of Microsoft, such as AzureFrontDoor.Backend or AzureLoadBalancer. They are no finding, and the relay doesn't look at what others can send through such a service. AzureCloud is different: it holds machines that anybody can rent, so the review names a rule for it as not judged.",
	"What several earlier rules together keep out, or one of them only in part. AZU-001 and AZU-002 leave a rule out only when one earlier rule keeps the whole internet out.",
	"Outbound rules that allow everything. A default rule of Azure does that anyway.",
	"Whether the flow logs are on.",
	"Which rules are never used, or not for a long time.",
	"Whether something looks into the allowed traffic for attacks.",
	"Who may sign in to Azure itself, and from where. For the admins of the directory there is the review of Microsoft Entra ID.",
	"A rule that is hidden by several others together. AZU-003 looks for one that is enough.",
	"Rights, storage accounts, databases, web apps and everything else in Azure that is not a network security group.",
}}
