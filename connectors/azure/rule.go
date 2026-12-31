// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/rules"
)

const longestName = 80 // of a rule, by Microsoft's guide

// tags are the service tags in Microsoft's guide, in small letters. True: it can have the name of a region behind a dot.
var tags = func() map[string]bool {
	all := map[string]bool{}
	for name := range strings.FieldsSeq(`ActionGroup ApplicationInsightsAvailability AppConfiguration AppServiceManagement AzureActiveDirectory AzureActiveDirectoryDomainServices AzureAdvancedThreatProtection
		AzureArcInfrastructure AzureAttestation AzureBackup AzureBotService AzureCognitiveSearch AzureDatabricks AzureDataExplorerManagement AzureDeviceUpdate AzureDigitalTwins AzureEventGrid AzureHealthcareAPIs
		AzureInformationProtection AzureLoadBalancer AzureMachineLearningInference AzureManagedGrafana AzureMonitor AzureOpenDatasets AzurePlatformDNS AzurePlatformIMDS AzurePlatformLKM AzureResourceManager
		AzureSentinel AzureSignalR AzureSiteRecovery AzureSphere AzureSpringCloud AzureStack AzureTrafficManager AzureUpdateDelivery ChaosStudio CognitiveServicesFrontend CognitiveServicesManagement
		DataFactoryManagement DevOpsInfrastructure Dynamics365BusinessCentral EOPExternalPublishedIPs GatewayManager GuestAndHybridManagement Internet KustoAnalytics LogicApps LogicAppsManagement
		MicrosoftAzureFluidRelay MicrosoftCloudAppSecurity MicrosoftDefenderForEndpoint PowerQueryOnline Scuba SerialConsole ServiceFabric SqlManagement StorageSyncService VideoIndexer VirtualNetwork
		WindowsAdminCenter WindowsVirtualDesktop`) {
		all[strings.ToLower(name)] = false
	}
	for name := range strings.FieldsSeq(`AgentFabric ApiManagement AppService AzureCloud AzureConnectors AzureContainerRegistry AzureCosmosDB AzureDevOps AzureFrontDoor.Frontend AzureFrontDoor.Backend AzureFrontDoor.FirstParty
		AzureFrontDoor.MicrosoftSecurity AzureIoTHub AzureKeyVault AzureWebPubSub BatchNodeManagement DataFactory Dynamics365ForMarketingEmail EventHub HDInsight M365ManagementActivityApi
		M365ManagementActivityApiWebhook PowerBI PowerPlatformInfra PowerPlatformPlex ServiceBus Sql Storage StorageMover SystemServiceAzureSpringAppsResourceProvider`) {
		all[strings.ToLower(name)] = true
	}
	return all
}()

// isTag reports whether a text in small letters is a service tag that the relay knows.
func isTag(text string) bool {
	if _, whole := tags[text]; whole {
		return true
	}
	dot := strings.LastIndexByte(text, '.')
	return dot > 0 && tags[text[:dot]] && strings.Trim(text[dot+1:], "abcdefghijklmnopqrstuvwxyz0123456789") == "" && dot+1 < len(text)
}

// address is one source or destination: a network, an application security group, * or a word.
type address struct {
	name  string       // two with the same name are the same: in small letters
	shown string       // for a sentence
	net   netip.Prefix // only of a network
	known bool         // the relay knows what it stands for
}

const (
	every    = "*"
	internet = "internet"
	nearby   = "virtualnetwork"
)

func readAddress(text string) address {
	a := address{name: strings.ToLower(text), shown: text, known: true}
	if a.name == "any" { // Microsoft's guide has both
		a.name = every
	}
	if ip, err := netip.ParseAddr(text); err == nil && ip.Zone() == "" {
		a.net = netip.PrefixFrom(ip, ip.BitLen())
	} else if p, err := netip.ParsePrefix(text); err == nil && p == p.Masked() {
		a.net = p
	}
	if a.net.IsValid() && !a.net.Addr().Is4In6() {
		a.name = a.net.String()
		return a
	}
	a.net, a.known = netip.Prefix{}, a.name == every || isTag(a.name)
	return a
}

// rule is one with what the relay understands of it.
type rule struct {
	Rule
	from, to           []address
	fromPorts, toPorts []rules.Ports // those that the relay can read
	portsUnread        bool          // one of the destination ports is not in there
	unread             []string      // what nobody knows of who gets where
	unsure             bool          // Azure doesn't say that its last change has succeeded
	tied               bool          // nobody knows whether it comes before another one
}

// note says what is odd about a rule, once.
func (r *rule) note(text string, args ...any) {
	if text = fmt.Sprintf(text, args...); !slices.Contains(r.Notes, text) {
		r.Notes = append(r.Notes, text)
	}
}

// word is one of a few that a field can have. Microsoft's guide says nothing about capitals.
func word(text string, all ...string) string {
	for _, one := range all {
		if strings.EqualFold(text, one) {
			return one
		}
	}
	return notKnown
}

// read brings a rule into the relay's form. Without a direction and a priority, nobody knows its place.
func (s securityRule) read(byAzure bool, apps map[string]bool) (*rule, bool) {
	p := s.Properties
	r := &rule{Rule: Rule{Name: s.Name, Default: byAzure, Direction: word(p.Direction, "Inbound", "Outbound"), Access: word(p.Access, "Allow", "Deny"), Protocol: word(p.Protocol, "Tcp", "Udp", "Icmp", "Esp", "Ah", every)}}
	if p.Priority == nil || r.Direction == notKnown {
		return nil, false
	}
	r.Priority = *p.Priority
	if r.unsure = !strings.EqualFold(p.State, "Succeeded"); r.unsure {
		r.note("Azure doesn't say that the last change of this rule has succeeded. So it may not be in force like this.")
	}
	if r.Name == "" || len(r.Name) > longestName {
		r.Name = ""
		r.note("Microsoft sends no name for this rule, or one with more than %d characters, which is more than its guide allows.", longestName)
	}
	low, high := 100, 4096
	if byAzure {
		low, high = 65000, 65500
	}
	if r.Priority < low || r.Priority > high {
		r.note("The priority is not one from %d to %d, as Microsoft's guide says for such a rule.", low, high)
	}
	for _, field := range [][2]string{{"access", r.Access}, {"protocol", r.Protocol}} {
		if field[1] == notKnown {
			r.unread = append(r.unread, field[0])
			r.note("The relay doesn't know the word that Microsoft sends as %s of this rule.", field[0])
		}
	}
	r.from, r.Sources = r.side("sources", p.From, p.Froms, p.FromApps, apps)
	r.to, r.Destinations = r.side("destinations", p.To, p.Tos, p.ToApps, apps)
	var odd bool
	if r.fromPorts, r.SourcePorts, odd = r.ports("source_ports", p.FromPort, p.FromPorts); odd {
		r.unread = append(r.unread, "source_ports")
	}
	r.toPorts, r.DestinationPorts, r.portsUnread = r.ports("destination_ports", p.ToPort, p.ToPorts)
	return r, true
}

// entries are those of a single field and of a list. Microsoft's guide has the two as different ways to say it, so it is odd
// when both are there, or none.
func (r *rule) entries(field, single string, several []string, forms int) []string {
	all := slices.Clone(several)
	if single != "" {
		all = append([]string{single}, all...)
		forms++
	}
	if len(several) > 0 {
		forms++
	}
	switch {
	case forms == 0:
		r.note("Microsoft sends no %s for this rule, so nobody knows for which ones it is.", field)
	case forms > 1:
		r.note("Microsoft sends %s for this rule in more than one way. All of them are here, but nobody knows which ones count.", field)
	}
	if forms != 1 {
		r.unread = append(r.unread, field)
	}
	return all
}

func (r *rule) side(field, single string, several []string, groups []resource, apps map[string]bool) (all []address, shown []string) {
	forms := min(len(groups), 1)
	unknown := false
	for _, text := range r.entries(field, single, several, forms) {
		a := readAddress(text)
		all, unknown = append(all, a), unknown || !a.known
		shown = append(shown, text)
	}
	for _, one := range groups {
		n, ok := one.parts(appGroups)
		a := address{name: strings.ToLower(one.ID), shown: n.Group, known: ok}
		if !ok {
			a.shown = notKnown
			shown = append(shown, notKnown)
		} else {
			shown = append(shown, one.ID)
		}
		all, unknown = append(all, a), unknown || !ok
		if ok && !apps[a.name] {
			r.note("In %s stands an application security group that is not in the list of this subscription.", field)
		}
	}
	if unknown {
		r.note("In %s stands something that the relay doesn't know. It can stand for any address.", field)
	}
	return all, r.shorten(field, shown)
}

func (r *rule) ports(field, single string, several []string) (all []rules.Ports, shown []string, odd bool) {
	texts := r.entries(field, single, several, 0)
	for _, text := range texts {
		if p, ok := readPorts(text); ok {
			all = append(all, p)
		} else {
			odd = true
		}
	}
	if odd {
		r.note("In %s stands something that is no port from 0 to 65535 and no range of them. It can stand for any port.", field)
	}
	return all, r.shorten(field, texts), odd
}

func readPorts(text string) (p rules.Ports, ok bool) {
	if text == every {
		return rules.Ports{From: 0, To: 65535}, true
	}
	low, high, ranged := strings.Cut(text, "-")
	if !ranged {
		high = low
	}
	from, err1 := strconv.ParseUint(low, 10, 16)
	to, err2 := strconv.ParseUint(high, 10, 16)
	return rules.Ports{From: int(from), To: int(to)}, err1 == nil && err2 == nil && from <= to
}

// shorten keeps a list and its texts so short that one large rule still fits into an answer.
func (r *rule) shorten(field string, all []string) []string {
	out := []string{}
	for _, text := range all[:min(len(all), mostShown)] {
		if text == "" || len(text) > longestID {
			text = notKnown
		}
		out = append(out, text)
	}
	if more := len(all) - len(out); more > 0 {
		r.note("%d more %s are not shown here.", more, field)
	}
	return out
}
