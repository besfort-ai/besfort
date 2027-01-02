// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"regexp"
	"slices"
	"strings"

	reader "github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/anysetting"
)

// A change of any table goes by this file first. What it refuses, the relay never changes, whatever somebody approves.

// Why the relay leaves something alone.
const (
	noAccounts = "it is about accounts, sign-in or rights on the FortiGate"
	noHA       = "it is about high availability, and a mistake there can stop both firewalls"
	noCerts    = "it is about certificates and their keys"
	noLicense  = "it is about the license, the firmware or a restart"
	noCommand  = "it is a command, or it runs one"
	noWay      = "it decides who reaches the FortiGate itself, and so the relay's own access"
	noTunnel   = "the relay reads only a part of a VPN tunnel, because its key is there, so it couldn't compare the whole entry"
	noSecret   = "it is a secret, or the relay can't tell it apart from one"
)

type never struct {
	names *regexp.Regexp
	why   string
}

func named(names string) *regexp.Regexp { return regexp.MustCompile(`(?i)^(` + names + `)$`) }

// neverTables are tables, with what an older or newer FortiOS calls them. The first one that fits says why. The servers for mail and SMS
// are among them because the FortiGate can send sign-in codes through them.
var neverTables = []never{
	{named(`vpn\.ipsec/.*`), noTunnel},
	{named(`system/(ha|ha-monitor|standalone-cluster|cluster-sync|session-sync|vdom-exception|auto-scale|elbc|link-sync-group)|wireless-controller/inter-controller`), noHA},
	{named(`(vpn\.)?certificate/.*|system/acme|firewall\.ss[hl]/.*|[^/]*/[^/]*certificate[^/]*|vpn/(kmip-server|qkd)`), noCerts},
	{named(`system/(fortiguard|federated-upgrade|device-upgrade.*|auto-install|fips-cc|vdom|vdom-property)|system\.autoupdate/.*|[^/]*/[^/]*(licen[cs]e|firmware|upgrade)[^/]*`), noLicense},
	{named(`system/alias|automation/.*|[^/]*(script|automation|command)[^/]*/.*|[^/]*/[^/]*(script|automation|command)[^/]*|switch-controller\.(auto-config|initial-config)/.*`), noCommand},
	{named(`firewall/local-in-policy6?|system/(console|dedicated-mgmt|management-tunnel|ssh-config|cwmp|central-management|csf|cloud-service)|switch-controller\.security-policy/local-access`), noWay},
	{named(`system/(sdn-connector|vdom-radius-server|ftm-push|sms-server|email-server)|user(\..*)?/.*|authentication/.*|credential-store/.*|system\.snmp/(user|community)|switch-controller/snmp-(user|community)|` +
		`switch-controller\.security-policy/.*|endpoint-control/.*|wanopt/auth-group|vpn/(l2tp|pptp)|vpn\.ssl.*/.*|firewall/(access-proxy.*|auth-portal)|ztna/.*|extender-controller/.*|extension-controller/.*|` +
		`[^/]*/[^/]*(admin|accprofile|api-user|radius|tacacs|ldap|saml|oidc|openid|kerberos|krb|password|passwd|sso)[^/]*`), noAccounts},
}

// neverTable says why the relay never changes this table, or nothing.
func neverTable(name string) string {
	for _, one := range neverTables {
		if one.names.MatchString(name) {
			return one.why
		}
	}
	if !reader.TableName(name) || reader.AboutPeople(name) {
		return noAccounts
	}
	return ""
}

// neverFields are fields in every table, and neverIn more of them in one, by its name in small letters.
var (
	neverFields = []never{
		{named(`(ip6-?)?allow-?access|trust-?(ed-?)?(host|ip).*|admin.*|management.*|mgmt.*|dedicated-to|manageip6?|access-config|fortiexplorer.*`), noWay},
		{named(`(.*-)?ha(-.*)?`), noHA},
		{named(`.*acc-?profile.*|authusr.*|.*usr-?grp.*|(.*-)?user-?groups?|remoteauth.*|auth-.*|(multi|two)-factor.*|.*fortitoken.*|.*lockout.*|login(-.*)?`), noAccounts},
		{named(`.*(firmware|upgrade|reboot|factory|licen[cs]e).*|(daily-)?restart(-time)?|cfg-.*|revision-.*`), noLicense},
		{named(`.*(script|command).*|(.*-)?(cli|exec|execute)(-.*)?`), noCommand},
		{named(`.*certificate.*|(.*-)?certs?(-.*)?`), noCerts},
	}
	neverIn = map[string][]never{
		"system/global": {
			{named(`vdom-mode|split-port.*|(internal|virtual)-switch-.*|hw-switch-.*|gui-(auto|firmware).*`), noLicense},
			{named(`private-data-.*|ssh-.*|ssl-.*|strong-crypto|(gui-)?rest-.*|user-.*|dh-params|.*-ca`), noWay},
		},
		"system/settings": {{named(`opmode|vdom-type`), noLicense}},
	}
	// pointsToNever are the tables that a field may not name an entry of: with another group or certificate, somebody else comes in.
	pointsToNever = regexp.MustCompile(`(?i)^(user(\.|$)|system\.(admin|accprofile|api-user|saml|sso|automation|auto-script|ha)|(vpn\.)?certificate\.|authentication\.|firewall\.ss[hl]\.)`)
)

// neverField says why the relay never changes this field of a table, or nothing.
func neverField(table string, f *anysetting.Field) string {
	if f.Hidden() {
		return noSecret
	}
	if why := neverNamed(table, f); why != "" {
		return why
	}
	for i := range f.Fields {
		if why := neverField(table, &f.Fields[i]); why != "" {
			return why
		}
	}
	return ""
}

// neverNamed is neverField for the field alone, by its name and by what it points to.
func neverNamed(table string, f *anysetting.Field) string {
	for _, one := range slices.Concat(neverFields, neverIn[strings.ToLower(table)]) {
		if one.names.MatchString(f.Name) {
			return one.why
		}
	}
	if slices.ContainsFunc(f.PointsTo, pointsToNever.MatchString) {
		return noAccounts
	}
	return ""
}

// ordered are the tables where the FortiGate goes by the first entry that fits. Only there, a place says something.
var ordered = named(`firewall/(acl6?|DoS-policy6?|interface-policy6?|multicast-policy6?|security-policy|shaping-policy|proxy-policy|central-snat-map|ttl-policy)|router/policy6?`)

// harmless are the tables whose change can't take the relay the way to the FortiGate or to its server. For every other one, the
// preview warns.
var harmless = named(`log(\..*)?/.*|report/.*|alertemail/.*|system/(ntp|snmp.*|custom-language|object-tagging)|system\.(snmp|replacemsg)/.*`)
