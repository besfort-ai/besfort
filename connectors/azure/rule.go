// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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

// knownAddress reports whether the relay knows what a source or destination stands for. A network with a wrong end, such as
// 192.0.2.7/24, could mean two things.
func knownAddress(text string) bool {
	if ip, err := netip.ParseAddr(text); err == nil {
		return ip.Zone() == "" && !ip.Is4In6()
	}
	if p, err := netip.ParsePrefix(text); err == nil {
		return p == p.Masked() && !p.Addr().Is4In6()
	}
	low := strings.ToLower(text)
	return text == every || low == "any" || isTag(low) // Microsoft's guide has both words for every address
}

const every = "*"

// note says what is odd about a rule, once.
func (r *Rule) note(text string, args ...any) {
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
func (s securityRule) read(byAzure bool, apps map[string]bool) (*Rule, bool) {
	p := s.Properties
	r := &Rule{Name: s.Name, Default: byAzure, Direction: word(p.Direction, "Inbound", "Outbound"), Access: word(p.Access, "Allow", "Deny"), Protocol: word(p.Protocol, "Tcp", "Udp", "Icmp", "Esp", "Ah", every)}
	if p.Priority == nil || r.Direction == notKnown {
		return nil, false
	}
	r.Priority = *p.Priority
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
			r.note("The relay doesn't know the word that Microsoft sends as %s of this rule.", field[0])
		}
	}
	r.Sources = r.side("sources", p.From, p.Froms, p.FromApps, apps)
	r.Destinations = r.side("destinations", p.To, p.Tos, p.ToApps, apps)
	r.SourcePorts = r.ports("source_ports", p.FromPort, p.FromPorts)
	r.DestinationPorts = r.ports("destination_ports", p.ToPort, p.ToPorts)
	return r, true
}

// entries are those of a single field and of a list. Microsoft's guide has the two as different ways to say it, so it is odd
// when both are there, or none.
func (r *Rule) entries(field, single string, several []string, forms int) []string {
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
	return all
}

func (r *Rule) side(field, single string, several []string, groups []resource, apps map[string]bool) []string {
	all := r.entries(field, single, several, min(len(groups), 1))
	unknown := slices.ContainsFunc(all, func(text string) bool { return !knownAddress(text) })
	for _, one := range groups {
		id := one.known(appGroups)
		if all = append(all, id); id == "" {
			unknown = true
		} else if !apps[strings.ToLower(id)] {
			r.note("In %s stands an application security group that is not in the list of this subscription.", field)
		}
	}
	if unknown {
		r.note("In %s stands something that the relay doesn't know. It can stand for any address.", field)
	}
	return r.shorten(field, all)
}

func (r *Rule) ports(field, single string, several []string) []string {
	all := r.entries(field, single, several, 0)
	if slices.ContainsFunc(all, func(text string) bool { return !knownPorts(text) }) {
		r.note("In %s stands something that is no port from 0 to 65535 and no range of them. It can stand for any port.", field)
	}
	return r.shorten(field, all)
}

func knownPorts(text string) bool {
	low, high, ranged := strings.Cut(text, "-")
	if !ranged {
		high = low
	}
	from, err1 := strconv.ParseUint(low, 10, 16)
	to, err2 := strconv.ParseUint(high, 10, 16)
	return text == every || err1 == nil && err2 == nil && from <= to
}

// shorten keeps a list and its texts so short that one large rule still fits into an answer.
func (r *Rule) shorten(field string, all []string) []string {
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
