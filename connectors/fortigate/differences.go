// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/pkg/secret"
)

// Differences says what is different between two backup files of a FortiGate, in the order of the new one.
type Differences struct {
	Old, New BackupFile
	Parts    []PartDifference `json:",omitempty"`
	// NotCompared counts the stored passwords and keys that both files have. A FortiGate writes most of
	// them differently in each backup, so nobody can tell from the files whether one changed.
	NotCompared int
}

// BackupFile is what the beginning of a file says about it.
type BackupFile struct {
	Hostname, Model, Version, VDOM string
	Build, Mode                    string // Mode is 1 for a transparent one
}

// PartDifference is one part of the file, such as "firewall policy".
type PartDifference struct {
	Part    string
	Changed []EntryDifference `json:",omitempty"`
	// Order says that the entries which both files have stand in another order. For the rules of the firewall, each one says it.
	Order bool `json:",omitempty"`
	// Added, Removed, Other and Lines are for a part whose entries the relay doesn't know well enough to name them.
	Added, Removed, Other int   `json:",omitempty"`
	Lines                 []int `json:",omitempty"` // of the first ones in the new file
}

// EntryDifference is one entry, such as a rule, or the part itself when it has no entries.
type EntryDifference struct {
	What     string              // added, removed, changed or moved
	Name     string              `json:",omitempty"`
	Label    string              `json:",omitempty"` // the name of a rule, which has a number
	Settings []SettingDifference `json:",omitempty"`
	Inside   []string            `json:",omitempty"` // parts of the entry that are different
	Moved    bool                `json:",omitempty"`
	After    string              `json:",omitempty"` // the rule before it in the new file, empty for the first
}

// SettingDifference is one setting. Old and New are empty when the setting isn't in that file.
type SettingDifference struct {
	Name     string
	What     string // added, removed or changed
	Old, New string `json:",omitempty"`
	// Came and Went take the place of Old and New for a list whose order means nothing.
	Came, Went []string `json:",omitempty"`
	Hidden     string   `json:",omitempty"` // why there are no values: unknown or stored
}

// Reasons for a setting without its values.
const (
	unknown = "unknown" // the relay doesn't know this setting or the form of the value, so it could be a secret
	stored  = "stored"  // it holds a password or a key
)

// Limits for one file, beside those of the review.
const (
	maxFileEntries  = 150_000
	maxFileSettings = 600_000
	maxFileWords    = 2_000_000
	shownLines      = 5
)

// moreShown are parts and settings whose values are shown, besides those that the review reads. What stands in
// neither is only named: it could be a secret.
var moreShown = map[string][]string{
	"system global":               {"hostname", "timezone", "admintimeout", "admin-sport", "admin-ssh-port", "admin-port", "admin-telnet", "admin-https-redirect", "admin-maintainer", "strong-crypto", "alias"},
	"system dns":                  {"primary", "secondary", "protocol"},
	"system interface":            {"interface", "vlanid", "mtu", "mtu-override", "member", "device-identification", "distance", "defaultgw", "dns-server-override"},
	adminPart:                     append([]string{"accprofile", "vdom", "two-factor", "remote-auth", "remote-group", "wildcard", "peer-auth", "accprofile-override"}, trustedHosts...),
	apiPart:                       {"accprofile", "vdom"},
	profilePart:                   {"secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp", "fwgrp", "vpngrp", "utmgrp", "wanoptgrp", "wifi"},
	passwordPart:                  passwordFields,
	"firewall address":            {"fqdn", "country", "interface", "associated-interface", "comment", "allow-routing", "sub-type"},
	"firewall address6":           {"fqdn", "country", "comment"},
	"firewall addrgrp":            {"exclude-member", "comment", "allow-routing", "type", "category"},
	"firewall addrgrp6":           {"exclude-member", "comment"},
	"firewall schedule onetime":   {"start", "end", "start-utc", "expiration-days"},
	"firewall schedule recurring": {"start", "end", "day"},
	"firewall vip":                {"type", "extip", "extintf", "extport", "mappedip", "mappedport", "portforward", "protocol", "status", "comment", "nat-source-vip", "src-filter", "service", "arp-reply"},
	"firewall vipgrp":             {"interface", "member", "comments"},
	"firewall ippool":             {"type", "startip", "endip", "comments", "arp-reply", "arp-intf"},
	"firewall policy":             {"ippool", "poolname", "fixedport", "natip", "logtraffic-start", "dnsfilter-profile", "file-filter-profile", "voip-profile", "waf-profile", "traffic-shaper", "per-ip-shaper", "global-label"},
	"router static":               {"status", "dst", "gateway", "device", "distance", "priority", "weight", "blackhole", "sdwan-zone", "comment", "dstaddr", "dynamic-gateway"},
	"vpn ipsec phase1-interface":  {"type", "interface", "ike-version", "authmethod", "mode", "peertype", "remote-gw", "net-device", "proposal", "dhgrp", "keylife", "dpd", "nattraversal", "comments", "mode-cfg", "xauthtype", "authusrgrp"},
	"vpn ipsec phase2-interface":  {"phase1name", "proposal", "pfs", "dhgrp", "keylifeseconds", "auto-negotiate", "src-addr-type", "dst-addr-type", "src-subnet", "dst-subnet", "src-name", "dst-name", "comments"},
}

var trustedHosts = func() (all []string) {
	for i := 1; i <= 10; i++ {
		all = append(all, "trusthost"+strconv.Itoa(i), "ip6-trusthost"+strconv.Itoa(i))
	}
	return all
}()

// Settings of moreShown with two words, and those with any number of them.
var (
	twoMore  = regexp.MustCompile(`^(dst|src-subnet|dst-subnet|defaultgw|start|end|natip)$`)
	manyMore = regexp.MustCompile(`^(member|exclude-member|poolname|dstaddr|remote-gw|mappedip|proposal|dhgrp|day|src-filter|service|vdom|sdwan-zone|authusrgrp|apply-to|fixedport)$`)
)

// What the first lines of a backup say about the model and the virtual domain.
var (
	backupModel = regexp.MustCompile(`^#config-version=([A-Za-z0-9_-]{1,40})-\d{1,3}\.\d{1,3}\.\d{1,3}-`)
	backupBuild = regexp.MustCompile(`-build(\d{1,6})-\d{1,8}:opmode=(\d):`)
	backupVDOM  = regexp.MustCompile(`(?m)^#global_vdom=0:vd_name=([A-Za-z0-9_-]{1,31})\b`)
)

// hiddenName stands for the name of a part or setting that only one file has and that isn't on the list. In a damaged file,
// it can be the rest of a password.
const hiddenName = "(a name that the relay doesn't show)"

// knownNames are the parts and settings that the relay names when only one file has them. A name counts only as a whole.
var knownNames = func() map[string]bool {
	all := map[string]bool{}
	for part, fields := range moreShown {
		all[part] = true
		for _, field := range fields {
			all[field] = true
		}
	}
	for part, p := range backupParts {
		all[part] = true
		for field := range p.fields {
			all[field] = true
		}
		for _, field := range slices.Concat(p.lists, backupValues[part]) {
			all[field] = true
		}
	}
	for name := range strings.SplitSeq(`antivirus profile, application list, application custom, authentication rule, authentication scheme, authentication setting,
		certificate ca, certificate local, certificate remote, dlp sensor, dlp profile, dnsfilter profile, dnsfilter domain-filter, emailfilter profile,
		endpoint-control fctems, file-filter profile, firewall DoS-policy, firewall DoS-policy6, firewall access-proxy, firewall central-snat-map,
		firewall interface-policy, firewall internet-service-custom, firewall internet-service-group, firewall ippool6, firewall ldb-monitor,
		firewall local-in-policy, firewall local-in-policy6, firewall multicast-address, firewall multicast-policy, firewall profile-group,
		firewall profile-protocol-options, firewall proxy-address, firewall proxy-policy, firewall security-policy, firewall service category,
		firewall shaper per-ip-shaper, firewall shaper traffic-shaper, firewall shaping-policy, firewall shaping-profile, firewall sniffer,
		firewall ssl-ssh-profile, firewall vip6, firewall wildcard-fqdn custom, icap profile, icap server, ips custom, ips global, ips sensor, ips settings,
		log disk setting, log eventfilter, log fortianalyzer setting, log fortianalyzer-cloud setting, log fortiguard setting, log memory setting,
		log setting, log syslogd setting, log syslogd2 setting, log threat-weight, router access-list, router bfd, router bgp, router community-list,
		router isis, router key-chain, router multicast, router ospf, router ospf6, router policy, router policy6, router prefix-list, router rip,
		router route-map, router static6, switch-controller global, switch-controller managed-switch, switch-controller security-policy 802-1X,
		system alarm, system alias, system auto-install, system automation-action, system automation-stitch, system automation-trigger, system autoupdate schedule,
		system central-management, system csf, system custom-language, system ddns, system dhcp server, system dhcp6 server, system dns-database, system dns-server,
		system email-server, system external-resource, system fortiguard, system gre-tunnel, system ha, system link-monitor, system lldp network-policy,
		system netflow, system npu, system ntp, system object-tagging, system physical-switch, system probe-response, system proxy-arp, system replacemsg-group,
		system saml, system sdwan, system session-helper, system session-ttl, system settings, system sflow, system sms-server, system snmp community,
		system snmp sysinfo, system snmp user, system sso-admin, system storage, system switch-interface, system vdom-exception, system virtual-switch,
		system virtual-wire-pair, system vxlan, user adgrp, user device-category, user fortitoken, user fsso, user fsso-polling, user group, user krb-keytab,
		user ldap, user local, user password-policy, user peer, user peergrp, user quarantine, user radius, user saml, user setting, user tacacs+,
		voip profile, vpn certificate ca, vpn certificate crl, vpn certificate local, vpn certificate ocsp-server, vpn certificate remote, vpn certificate setting,
		vpn ipsec concentrator, vpn ipsec manualkey, vpn ipsec phase1, vpn ipsec phase2, vpn l2tp, vpn pptp, vpn ssl settings, vpn ssl web portal,
		waf profile, web-proxy explicit, web-proxy global, web-proxy profile, webfilter content, webfilter ftgd-local-rating, webfilter profile, webfilter urlfilter,
		wireless-controller global, wireless-controller setting, wireless-controller vap, wireless-controller wtp, wireless-controller wtp-profile,
		ipv6, secondaryip, members, health-check, neighbor, network, redistribute, area, ospf-interface, realservers, rule, rules, entries, filters, match,
		ip-range, reserved-address, options, hosts, servers, fortiguard-wf, web, override, tagging, vrrp, dns-entry, bookmark-group, authentication-rule, gui-dashboard,
		api-key, auth-pwd, auto-install-config, auto-install-image, email-to, force-password-change, guest-auth, gui-ignore-release-overview-version, key, keepalive,
		last-login, local-gw, localid, localid-type, monitor, password, passwd, passphrase, peerid, private-key, psksecret, psksecret-remote, sae-password, secret, server,
		secondary-secret, snmp-index, sms-phone, source-ip, ssh-public-key1, tertiary-secret, url, username, uuid`, ",") {
		all[strings.TrimSpace(name)] = true
	}
	return all
}()

func whichFile(second bool) string {
	if second {
		return "second"
	}
	return "first"
}

// shownName is a name as the report has it. both says that the other file has it in the same place, so it is no rest of
// something else. line is where it stands, for a name that isn't shown.
func shownName(name string, both bool, line int, file string) string {
	if both || knownNames[name] {
		return name
	}
	return fmt.Sprintf("%s, line %d of the %s file", hiddenName, line, file)
}

var shortNumber = regexp.MustCompile(`^\d{1,5}$`)

// valueForms say how a value of FortiOS without quotes looks, for settings that hold more than its words. No other setting
// shows a number.
var valueForms = []struct{ field, value *regexp.Regexp }{
	{regexp.MustCompile(`^(admin-(sport|ssh-port|port)|admintimeout|vlanid|vlan-filter|mtu|distance|priority|weight|protocol-number|icmptype|icmpcode|reputation-minimum6?|expiration-days|dhgrp|sgt)$`), shortNumber},
	{regexp.MustCompile(`^(ext|mapped)port$`), regexp.MustCompile(`^\d{1,5}(-\d{1,5})?$`)},
	{regexp.MustCompile(`^(tcp|udp|udplite|sctp)-portrange$`), regexp.MustCompile(`^\d{1,5}(-\d{1,5})?(:\d{1,5}(-\d{1,5})?)?$`)},
	{regexp.MustCompile(`^ike-version$`), regexp.MustCompile(`^[12]$`)},
	{regexp.MustCompile(`^keylife(seconds)?$`), regexp.MustCompile(`^\d{1,6}$`)},
	{regexp.MustCompile(`^(start|end|policy-expiry-date(-utc)?)$`), regexp.MustCompile(`^(\d\d:\d\d(:\d\d)?|\d{4}[-/]\d\d[-/]\d\d)$`)},
	{regexp.MustCompile(`^tos(-mask)?$`), regexp.MustCompile(`^0x[0-9a-fA-F]{2}$`)},
	{regexp.MustCompile(`^timezone$`), regexp.MustCompile(`^(\d\d|(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Brazil|Canada|Chile|Etc|Europe|Indian|Mexico|Pacific|US)/[A-Za-z_/+-]{2,30}\d{0,2})$`)},
	{regexp.MustCompile(`^country$`), regexp.MustCompile(`^[A-Z]{2}$`)},
	{regexp.MustCompile(`^proposal$`), regexp.MustCompile(`^(null|des|3des|aes(128|192|256)(gcm)?|aria(128|192|256)|seed|chacha20poly1305)(-(null|md5|(prf)?sha(1|256|384|512)))?$`)},
}

// inForm reports whether a word has the form of a setting that holds more than words.
func inForm(field, w string) bool {
	for _, f := range valueForms {
		if f.field.MatchString(field) {
			return f.value.MatchString(w)
		}
	}
	return false
}

// plainWords are the words that it writes so. One that isn't here is not shown: in a damaged file, the rest of a
// password can stand in its place.
var plainWords = func() map[string]bool {
	all := map[string]bool{}
	for word := range strings.FieldsSeq(`enable disable accept deny ipsec up down main aggressive psk signature any one peer dialup dynamic static ddns
		ipmask iprange fqdn geography wildcard wildcard-fqdn mac interface-subnet route-tag default folder group ztna-ems-tag ztna-geo-tag
		sunday monday tuesday wednesday thursday friday saturday none read read-write custom all utm
		tcp udp udp-lite sctp icmp icmp6 ip ping https ssh snmp http telnet fgfm radius-acct probe-response fabric ftm speed-test dhcp pppoe
		physical vlan aggregate redundant tunnel vap-switch wl-mesh fext-wan vxlan loopback switch hard-switch lan wan dmz undefined
		load-balance server-load-balance static-nat dns-translation access-proxy overload one-to-one fixed-port-range port-block-allocation
		on-idle on-demand forced allow client server auto pap chap fortitoken fortitoken-cloud email sms subnet name range
		automatic specify cleartext dot doh proxy flow and or TCP/UDP/SCTP TCP/UDP/UDP-Lite/SCTP ICMP ICMP6 IP ALL always once recurring source destination negotiate
		admin-password ipsec-preshared-key single peergrp subnet6 range6 ip6 name6 ipprefix template emac-vlan vdom-link geneve
		sdn clearpass-spt fsso rsso ems-tag fortivoice-tag fortinac-tag fortipolicy-tag swc-tag device-identification external-resource obsolete`) {
		all[word] = true
	}
	return all
}()

// What a setting holds decides how its value has to look.
var (
	// Names and texts of people. FortiOS puts them in quotes, and anything can stand in them.
	freeText = regexp.MustCompile(`^(accprofile|alias|application-list|arp-intf|associated-interface|authusrgrp|category|comments?|description|device|(src|dst)-name|dstaddr|exclude-member|extintf|fqdn|global-label|hostname|interface|ips-sensor|member|name|per-ip-shaper|phase1name|poolname|profile-group|remote-group|schedule|sdwan-zone|service|traffic-shaper|vdom|zone|([a-z-]+-)?profile|voip-profile)$`)
	// Addresses, networks and ranges. Some have quotes.
	addressOnly = regexp.MustCompile(`^(ip6?|subnet|(ip6-)?trusthost\d+|start-?ip|end-?ip|extip|mappedip|iprange|remote-gw|gateway|dst|(src|dst)-subnet|natip|primary|secondary|src-filter)$`)
)

// holdsAddress reports whether a setting holds addresses and nothing else.
func holdsAddress(part, field string) bool {
	return addressOnly.MatchString(field) || field == "wildcard" && strings.HasPrefix(part, "firewall address")
}

// showable reports whether the words of the last line from this one on have the form that this setting has. In a damaged
// file, the rest of a password can stand behind any "set".
func (r *backupLines) showable(part, field string, words []string, first int) bool {
	free, address := freeText.MatchString(field) || slices.Contains(backupParts[part].lists, field), holdsAddress(part, field)
	for i := first; i < len(words); i++ {
		switch w := words[i]; {
		case w == "":
		case strings.ContainsAny(w, "\r\n") || strings.Contains(w, "-----"):
			return false
		case address && isAddress(w), !address && plainWords[w], free && !r.plain[i], inForm(field, w):
		default:
			return false
		}
	}
	return true
}

// isAddress is for an address, a mask, a network, and a range of addresses.
func isAddress(w string) bool {
	if _, err := netip.ParsePrefix(w); err == nil {
		return true
	}
	from, to, ranged := strings.Cut(w, "-")
	_, err := netip.ParseAddr(from)
	if ranged && err == nil {
		_, err = netip.ParseAddr(to)
	}
	return err == nil && !strings.Contains(w, "%")
}

// shownPart reports whether the entries of a part are named.
func shownPart(part string) bool {
	_, read := backupParts[part]
	_, more := moreShown[part]
	return read || more
}

// shows reports whether the value of a setting is shown.
func shows(part, field string) bool {
	p := backupParts[part]
	_, read := p.fields[field]
	return read || slices.Contains(p.lists, field) || slices.Contains(backupValues[part], field) || slices.Contains(moreShown[part], field)
}

// isList reports whether the order of the words means nothing.
func isList(part, field string) bool {
	return slices.Contains(backupParts[part].lists, field) || field == "member" || field == "exclude-member" || field == "poolname" || field == "allowaccess" || field == "ip6-allowaccess"
}

// settings are those of an entry, or of a part without entries.
type settings struct {
	line   int
	values map[string]value
	inside map[string]*filePart
	odd    bool // the name of the entry has no quotes and is no short number either
}

// value is what stands behind a "set". An "unset" has no words.
type value struct {
	words []string
	line  int
	odd   bool // not in a form that may be shown
}

// filePart is one "config" with what is in it.
type filePart struct {
	name    string // the whole one, only of an outer part
	line    int
	own     *settings
	entries map[string]*settings
	order   []string
}

func newSettings(line int) *settings {
	return &settings{line: line, values: map[string]value{}, inside: map[string]*filePart{}}
}

func newPart(name string, line int) *filePart {
	return &filePart{name, line, newSettings(line), map[string]*settings{}, nil}
}

// wholeFile is everything in a backup file.
type wholeFile struct {
	BackupFile
	parts map[string]*filePart
	order []string
}

// readWhole reads a file for a comparison. Like ReadBackup it refuses everything that isn't in the form of a
// backup, and an error never holds text from the file.
func readWhole(file io.Reader) (*wholeFile, error) {
	text, err := io.ReadAll(io.LimitReader(file, maxResponseBytes+1))
	if err != nil {
		return nil, badBackup("reading it failed")
	}
	if len(text) > maxResponseBytes {
		return nil, badBackup("it is larger than %d MB, the most the relay reads", maxResponseBytes>>20)
	}
	text = bytes.ReplaceAll(bytes.TrimPrefix(text, []byte("\ufeff")), []byte("\r\n"), []byte("\n"))
	head := headOf(text)
	switch {
	case head == nil:
		return nil, badBackup("it doesn't begin like a backup of a FortiGate. %s", howToSave)
	case string(head[3]) != "0" && !oneVDOM.Match(comments(text)):
		return nil, badBackup("it holds several virtual domains (VDOMs), and the relay reads one. Save the backup of a single VDOM")
	}
	f := &wholeFile{BackupFile: BackupFile{Version: string(head[1])}, parts: map[string]*filePart{}}
	if model := backupModel.FindSubmatch(text); model != nil {
		f.Model = string(model[1])
	}
	if build := backupBuild.FindSubmatch(head[0]); build != nil {
		f.Build, f.Mode = string(build[1]), string(build[2])
	}
	if vdom := backupVDOM.FindSubmatch(comments(text)); vdom != nil {
		f.VDOM = string(vdom[1])
	}

	type level struct {
		part  *filePart
		entry *settings // nil outside of an "edit"
	}
	var open []level
	r := backupLines{text: text, line: 1, most: maxFileWords}
	entries, sets := 0, 0
	for {
		words, line, err := r.next()
		if err != nil {
			return nil, err
		}
		if words == nil {
			break
		}
		wrong := badBackup("line %d is not in the form of a backup. %s", line, howToSave)
		var top level
		outer := "" // the outer part
		if len(open) > 0 {
			top, outer = open[len(open)-1], open[0].part.name
		}
		here := top.entry
		if here == nil && top.part != nil {
			here = top.part.own
		}
		if r.twice {
			return nil, wrong
		}
		switch verb := words[0]; {
		case verb == "config" && len(words) > 1 && !slices.ContainsFunc(words[1:], func(w string) bool { return !fieldName.MatchString(w) || len(w) > 60 }) && !joined(words[1:]):
			name := strings.Join(words[1:], " ")
			all := f.parts
			switch {
			case len(open) == maxDepth:
				return nil, badBackup("its parts lie too deep in each other, at line %d", line)
			case here != nil:
				all = here.inside
			case name == "vdom":
				return nil, badBackup("it holds several virtual domains (VDOMs), and the relay reads one. Save the backup of a single VDOM")
			default:
				f.order = append(f.order, name)
			}
			if all[name] != nil {
				return nil, badBackup("it holds a part twice, at line %d", line)
			}
			if entries++; entries > maxFileEntries {
				return nil, tooMuch(line, "it has", maxFileEntries, "entries")
			}
			all[name] = newPart(name, line)
			open = append(open, level{part: all[name]})
		case verb == "end" && len(words) == 1 && top.part != nil && top.entry == nil:
			open = open[:len(open)-1]
		case verb == "edit" && len(words) == 2 && top.part != nil && top.entry == nil:
			name := words[1]
			if len(open) == 1 && shownPart(outer) && (!r.isName(words, 1) || len(name) > maxValue || r.plain[1] && strings.HasPrefix(outer, "system ")) {
				return nil, wrong
			}
			if top.part.entries[name] != nil {
				return nil, badBackup("it holds an entry twice, at line %d", line)
			}
			if entries++; entries > maxFileEntries {
				return nil, tooMuch(line, "it has", maxFileEntries, "entries")
			}
			e := newSettings(line)
			e.odd = r.plain[1] && !shortNumber.MatchString(name)
			top.part.entries[name], top.part.order = e, append(top.part.order, name)
			open = append(open, level{top.part, e})
		case verb == "next" && len(words) == 1 && top.entry != nil:
			open = open[:len(open)-1]
		case verb == "set" && len(words) > 2 && here != nil && fieldName.MatchString(words[1]) && len(words[1]) <= 60,
			verb == "unset" && len(words) == 2 && here != nil && fieldName.MatchString(words[1]) && len(words[1]) <= 60:
			field, set := words[1], words[2:]
			if _, twice := here.values[field]; twice {
				return nil, badBackup("it holds a setting twice in the same place, at line %d", line)
			}
			if sets++; sets > maxFileSettings {
				return nil, tooMuch(line, "it has", maxFileSettings, "settings")
			}
			if top.part == open[0].part && shows(outer, field) {
				named := outer == "system global" && field == "hostname" || slices.Contains(backupParts[outer].lists, field) || nameFields.MatchString(field)
				if !fitsShown(outer, field, set) || named && !r.isName(words, 2) {
					return nil, wrong
				}
			}
			here.values[field] = value{slices.Clone(set), line, !r.showable(outer, field, words, 2)}
		default:
			return nil, wrong
		}
	}
	if len(open) > 0 {
		return nil, badBackup("it is cut off: the last part has no end")
	}
	for _, needed := range []string{"system interface", "firewall policy"} {
		if f.parts[needed] == nil {
			return nil, badBackup("it has no part \"config %s\". It is cut off, or a backup of only some parts", needed)
		}
	}
	if global := f.parts["system global"]; global != nil {
		if f.Hostname = strings.Join(global.own.values["hostname"].words, " "); global.own.values["hostname"].odd {
			f.Hostname = hiddenName
		}
	}
	return f, nil
}

// fitsShown reports whether a value that would be shown has no more words than it can have, see level.fits.
func fitsShown(part, field string, value []string) bool {
	if slices.ContainsFunc(value, func(w string) bool { return w == "ENC" || len(w) > maxValue }) || len(value) > maxWords {
		return false
	}
	return len(value) <= 1 || slices.Contains(backupParts[part].lists, field) || manyWords.MatchString(field) || manyMore.MatchString(field) ||
		len(value) == 2 && (twoWords.MatchString(field) || twoMore.MatchString(field) || strings.HasPrefix(field, "trusthost")) ||
		part == "system dns" && field == "protocol"
}

// isSecret reports whether a value is a stored password or key. FortiOS writes them behind ENC. In a backup that was
// saved with masked passwords, the same words stand in the place of each.
func isSecret(value []string) bool {
	return len(value) > 0 && (value[0] == "ENC" || secret.PrivateKey(value[0]) || value[0] == "FortinetPasswordMask")
}

// Compare reads two backup files and says what is different.
func Compare(before, after io.Reader) (*Differences, error) {
	from, err := readWhole(before)
	if err != nil {
		return nil, notCompared("first", err)
	}
	to, err := readWhole(after)
	if err != nil {
		return nil, notCompared("second", err)
	}
	d := &Differences{Old: from.BackupFile, New: to.BackupFile}
	for _, name := range inOrder(from.order, to.order) {
		if p := d.part(name, from.parts[name], to.parts[name]); p != nil {
			d.Parts = append(d.Parts, *p)
		}
	}
	return d, nil
}

// notCompared says which file is the reason.
func notCompared(which string, err error) error {
	return fmt.Errorf("the %s file can't be compared: %s", which, strings.TrimPrefix(err.Error(), ErrBackup.Error()+": "))
}

// inOrder has the names of after, and those that only before has behind the one that they followed there.
func inOrder(before, after []string) []string {
	there := map[string]bool{}
	for _, name := range after {
		there[name] = true
	}
	gone, last := map[string][]string{}, ""
	for _, name := range before {
		if there[name] {
			last = name
		} else {
			gone[last] = append(gone[last], name)
		}
	}
	out := slices.Clone(gone[""])
	for _, name := range after {
		out = append(append(out, name), gone[name]...)
	}
	return out
}

func (d *Differences) part(name string, before, after *filePart) *PartDifference {
	p := &PartDifference{Part: name}
	if before == nil || after == nil {
		p.Part = shownName(name, false, cmp.Or(after, before).line, whichFile(after != nil))
	}
	before, after = cmp.Or(before, newPart(name, 0)), cmp.Or(after, newPart(name, 0))
	shown := shownPart(name)
	if e := d.entry(name, shown, before.own, after.own); e != nil {
		p.Changed = append(p.Changed, *e)
	}
	moved := movedRules(before.order, after.order)
	if name != "firewall policy" {
		p.Order = len(moved) > 0
		moved = nil
	}
	for _, entry := range inOrder(before.order, after.order) {
		was, is := before.entries[entry], after.entries[entry]
		e := &EntryDifference{}
		switch {
		case was == nil:
			e = d.entry(name, shown, newSettings(0), is)
			e = cmp.Or(e, &EntryDifference{})
			e.What = "added"
		case is == nil:
			e.What = "removed"
		default:
			e = d.entry(name, shown, was, is)
			if behind, ok := moved[entry]; ok {
				e = cmp.Or(e, &EntryDifference{What: "moved"})
				e.Moved, e.After = true, behind
			}
		}
		switch {
		case e == nil:
		case shown:
			e.Name = entry
			// FortiOS puts names in quotes. A policy has a number, which can be a long one.
			if of := cmp.Or(is, was); of.odd && (was == nil || is == nil) && name != "firewall policy" {
				e.Name = fmt.Sprintf("%s, line %d of the %s file", hiddenName, of.line, whichFile(is != nil))
			}
			if name == "firewall policy" {
				if label := cmp.Or(is, was).values["name"]; !label.odd {
					e.Label = strings.Join(label.words, " ")
				}
			}
			p.Changed = append(p.Changed, *e)
		default:
			switch e.What {
			case "added":
				p.Added++
			case "removed":
				p.Removed++
			default:
				p.Other++
			}
			if is != nil && len(p.Lines) < shownLines {
				p.Lines = append(p.Lines, is.line)
			}
		}
	}
	if len(p.Changed) == 0 && p.Added+p.Removed+p.Other == 0 && !p.Order {
		return nil
	}
	return p
}

// entry compares the settings of one entry. It returns nil when there is no difference.
func (d *Differences) entry(part string, shown bool, before, after *settings) *EntryDifference {
	e := &EntryDifference{What: "changed"}
	for _, field := range sortedKeys(before.values, after.values) {
		was, had := before.values[field]
		is, has := after.values[field]
		s := SettingDifference{Name: shownName(field, had && has, max(was.line, is.line), whichFile(has)), What: "changed"}
		if isSecret(was.words) || isSecret(is.words) {
			s.Hidden = stored
		}
		list := isList(part, field)
		switch {
		case had && !has:
			s.What = "removed"
		case !had:
			s.What = "added"
		case isSecret(was.words) && isSecret(is.words):
			d.NotCompared++
			continue
		case slices.Equal(was.words, is.words), list && slices.Equal(slices.Sorted(slices.Values(was.words)), slices.Sorted(slices.Values(is.words))):
			continue
		}
		switch {
		case s.Hidden == stored:
		case !shows(part, field), was.odd, is.odd:
			s.Hidden = unknown
		default:
			if had && has && list {
				s.Came, s.Went = without(is.words, slices.Concat(was.words, empty)), without(was.words, slices.Concat(is.words, empty))
			}
			if s.Came == nil && s.Went == nil { // also a list that was unset and is empty now
				s.Old, s.New = written(part, field, was.words), written(part, field, is.words)
			}
		}
		e.Settings = append(e.Settings, s)
	}
	for _, name := range sortedKeys(before.inside, after.inside) {
		was, is := before.inside[name], after.inside[name]
		if d.part("", was, is) != nil || (was == nil) != (is == nil) {
			e.Inside = append(e.Inside, shownName(name, was != nil && is != nil, cmp.Or(is, was).line, whichFile(is != nil)))
		}
	}
	if e.Settings == nil && e.Inside == nil {
		return nil
	}
	return e
}

// written is a value as a person reads it. Several names stand in quotes, or nobody could tell where one ends.
func written(part, field string, value []string) string {
	switch {
	case len(value) == 0:
		return "unset"
	case len(value) == 1 && value[0] == "":
		return "empty"
	case isList(part, field) || manyMore.MatchString(field) || manyWords.MatchString(field):
		return quotedNames(value)
	}
	return strings.Join(value, " ")
}

func quotedNames(all []string) string {
	if len(all) == 1 {
		return all[0]
	}
	return `"` + strings.Join(all, `", "`) + `"`
}

// empty is no name in a list, so nobody hears that it came or went.
var empty = []string{""}

// without returns what is in all and not in others. Something that is there twice counts twice.
func without(all, others []string) (left []string) {
	n := map[string]int{}
	for _, one := range others {
		n[one]++
	}
	for _, one := range all {
		if n[one]--; n[one] < 0 {
			left = append(left, one)
		}
	}
	return left
}

func sortedKeys[V any](a, b map[string]V) []string {
	var all []string
	for k := range a {
		all = append(all, k)
	}
	for k := range b {
		if _, both := a[k]; !both {
			all = append(all, k)
		}
	}
	slices.Sort(all)
	return all
}

// movedRules finds the fewest rules that have to move to get from one order to the other, among those that both
// files have. For each it says which rule stands before it now.
func movedRules(before, after []string) map[string]string {
	place := map[string]int{}
	for i, name := range before {
		place[name] = i
	}
	var both []string
	for _, name := range after {
		if _, ok := place[name]; ok {
			both = append(both, name)
		}
	}
	// The longest row of rules that stand in the same order in both files stays.
	ends, back := []int{}, make([]int, len(both))
	for i, name := range both {
		n, _ := slices.BinarySearchFunc(ends, place[name], func(j, want int) int { return cmp.Compare(place[both[j]], want) })
		if back[i] = -1; n > 0 {
			back[i] = ends[n-1]
		}
		if n == len(ends) {
			ends = append(ends, i)
		} else {
			ends[n] = i
		}
	}
	stay := map[string]bool{}
	if len(ends) > 0 {
		for i := ends[len(ends)-1]; i >= 0; i = back[i] {
			stay[both[i]] = true
		}
	}
	moved, last := map[string]string{}, ""
	for _, name := range after {
		if _, ok := place[name]; ok && !stay[name] {
			moved[name] = last
		}
		last = name
	}
	return moved
}

// Markdown writes the differences for a person.
func (d *Differences) Markdown() string {
	var b strings.Builder
	b.WriteString("# What is different between two backup files\n\n")
	about := func(f BackupFile) string {
		text := "no name in the file"
		if f.Hostname != "" {
			text = checks.InMarkdown(f.Hostname)
		}
		if f.Model != "" {
			text += ", model " + checks.InMarkdown(f.Model)
		}
		if text += ", FortiOS " + f.Version; f.VDOM != "" {
			text += ", VDOM " + checks.InMarkdown(f.VDOM)
		}
		return text
	}
	fmt.Fprintf(&b, "- First file: %s\n- Second file: %s\n\n", about(d.Old), about(d.New))
	if d.Old.Hostname != d.New.Hostname {
		b.WriteString("**The names differ.** Are these files of the same FortiGate?\n\n")
	}
	if d.Old.Model != d.New.Model {
		b.WriteString("**The models differ.** Another model has other interfaces and other settings.\n\n")
	}
	if d.Old.VDOM != d.New.VDOM {
		b.WriteString("**These are backups of different virtual domains (VDOMs).** Each has rules of its own.\n\n")
	}
	switch {
	case d.Old.Version != d.New.Version:
		b.WriteString("**The versions differ.** With an update, FortiOS changes some settings by itself.\n\n")
	case d.Old.Build != d.New.Build:
		fmt.Fprintf(&b, "**The builds differ,** %s and %s. With an update, FortiOS changes some settings by itself.\n\n", d.Old.Build, d.New.Build)
	}
	if d.Old.Mode != d.New.Mode {
		fmt.Fprintf(&b, "**The operation modes differ,** opmode=%s and opmode=%s in the first line. With 0 the FortiGate is a router, with 1 it is transparent.\n\n", d.Old.Mode, d.New.Mode)
	}
	if len(d.Parts) == 0 {
		b.WriteString("The relay found no difference in the settings.\n\n")
	}
	for _, p := range d.Parts {
		fmt.Fprintf(&b, "## %s\n\n", checks.InMarkdown(p.Part))
		for _, e := range p.Changed {
			e.markdown(&b, p.Part)
		}
		if p.Order {
			b.WriteString("- The entries that both files have stand in another order now. In some parts the first one that fits decides.\n")
		}
		var counts []string
		for _, c := range []struct {
			n    int
			what string
		}{{p.Added, "added"}, {p.Removed, "removed"}, {p.Other, "changed"}} {
			if c.n > 0 {
				counts = append(counts, fmt.Sprintf("%d %s", c.n, c.what))
			}
		}
		if counts != nil {
			fmt.Fprintf(&b, "- Entries: %s. The relay doesn't show the names of this part.", strings.Join(counts, ", "))
			if len(p.Lines) > 0 {
				fmt.Fprintf(&b, " See the second file from line %s.", strings.Trim(strings.ReplaceAll(fmt.Sprint(p.Lines), " ", ", "), "[]"))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("## What this can't tell\n\n")
	b.WriteString("- Who changed something, and when. What was changed and changed back isn't here.\n")
	b.WriteString("- What else stands in the first lines, those with #. Of them the relay compares the model, the version, the build, the operation mode and the VDOM.\n")
	b.WriteString("- What a setting does that isn't in a file. FortiOS leaves out most settings that have their default.\n")
	b.WriteString("- An entry with a new name stands here as one removed and one added.\n")
	if d.NotCompared > 0 {
		fmt.Fprintf(&b, "- **Whether a stored password or key changed.** Settings that hold one in both files: %d. They are not compared, because a FortiGate writes them differently in each backup.\n", d.NotCompared)
	}
	return b.String()
}

func (e *EntryDifference) markdown(b *strings.Builder, part string) {
	name := checks.InMarkdown(e.Name)
	switch {
	case e.Name == "":
	case part == "firewall policy":
		if name = "Rule " + name; e.Label != "" {
			name += " (" + checks.InMarkdown(e.Label) + ")"
		}
		fallthrough
	default:
		fmt.Fprintf(b, "- **%s:** %s", name, e.What)
		if e.Moved {
			if e.What != "moved" {
				b.WriteString(" and moved")
			}
			if e.After == "" {
				b.WriteString(", now the first rule")
			} else {
				b.WriteString(", now behind rule " + checks.InMarkdown(e.After))
			}
		}
		b.WriteString("\n")
	}
	indent := "  "
	if e.Name == "" {
		indent = ""
	}
	for _, s := range e.Settings {
		fmt.Fprintf(b, "%s- %s: ", indent, checks.InMarkdown(s.Name))
		was, is := checks.InMarkdown(s.Old), checks.InMarkdown(s.New)
		switch {
		case s.Hidden == stored && s.What == "changed":
			b.WriteString("changed. Only one of the files holds a password or a key there")
		case s.Hidden == stored:
			b.WriteString(s.What + ". It holds a password or a key")
		case s.Came != nil || s.Went != nil:
			var both []string
			if s.Came != nil {
				both = append(both, "new in it: "+checks.InMarkdown(quotedNames(s.Came)))
			}
			if s.Went != nil {
				both = append(both, "no longer in it: "+checks.InMarkdown(quotedNames(s.Went)))
			}
			b.WriteString(strings.Join(both, "; "))
		case s.Hidden == unknown:
			b.WriteString(s.What + ". The relay doesn't show this value")
		case e.What == "added":
			b.WriteString(is)
		case s.What == "added":
			b.WriteString(is + " (before: not in the file)")
		case s.What == "removed":
			b.WriteString("not in the file any more (before: " + was + ")")
		default:
			b.WriteString(is + " (before: " + was + ")")
		}
		b.WriteString("\n")
	}
	for _, name := range e.Inside {
		fmt.Fprintf(b, "%s- something in its part %s\n", indent, checks.InMarkdown(name))
	}
}
