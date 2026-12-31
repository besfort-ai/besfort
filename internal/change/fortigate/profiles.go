// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"errors"
	"slices"

	"github.com/besfort-ai/besfort/internal/change"
)

// profiles are the fields with a security profile. "none" takes it out.
var profiles = []string{"antivirus", "web_filter", "ips", "application_control"}

const (
	noProfile    = "none"
	noInspection = "no-inspection"
	inUse        = "a profile that a rule has already, or one that FortiOS brings along"
	aProfile     = inUse + ". none takes it out. It only works with security_profiles yes"
)

// builtIn are the profiles that FortiOS 7.4 brings along. The relay doesn't ask the device for its own ones, because the
// keys would need one more right. One that somebody deleted, the device refuses, and nothing changes.
var builtIn = map[string][]string{
	"antivirus profile":      {noProfile, "default", "wifi-default"},
	"web filter profile":     {noProfile, "default", "monitor-all", "wifi-default"},
	"IPS sensor":             {noProfile, "default", "all_default", "all_default_pass", "high_security", "protect_client", "protect_email_server", "protect_http_server", "wifi-default"},
	"application list":       {noProfile, "default", "block-high-risk", "wifi-default"},
	"SSL inspection profile": {noInspection, "certificate-inspection", "custom-deep-inspection", "deep-inspection"},
}

const orLess = ". It can also protect less than the one before"

// inspects is what a security profile does to traffic. off is the word for none.
func inspects(off string) func(before, after []string) string {
	return func(before, after []string) string {
		if slices.Equal(after, []string{off}) {
			return "THIS PROTECTS LESS. The rule looks less into the traffic that it lets through"
		}
		const says = "THIS CAN BLOCK TRAFFIC. The profile looks at what this rule lets through, and blocks what it is set to block"
		if off == noProfile && !slices.Equal(before, []string{off}) {
			return says + orLess
		}
		return says
	}
}

func opensTLS(before, after []string) string {
	first := slices.Equal(before, []string{noInspection})
	switch {
	case slices.Equal(after, []string{noInspection}):
		return "THIS PROTECTS LESS. The security profiles of this rule don't see what is in encrypted traffic"
	case slices.Equal(after, []string{"certificate-inspection"}) && first:
		return "THIS CAN BLOCK TRAFFIC. The profiles see the name and the certificate of an encrypted connection, not what is in it"
	case slices.Equal(after, []string{"certificate-inspection"}):
		return "THIS CAN PROTECT LESS. The profiles see the name and the certificate of an encrypted connection, not what is in it. It can also block traffic"
	case first:
		return tlsOpens
	}
	return tlsOpens + orLess
}

const tlsOpens = "THIS CAN BLOCK TRAFFIC. With a profile that opens encrypted traffic, programs that don't trust the certificate of the firewall stop working"

// fitsProfiles refuses what a FortiGate ignores or answers by changing other fields on its own.
func fitsProfiles(s change.Step, rule map[string]any) error {
	after := func(word string) string {
		for _, v := range s.Values {
			if v.Field == word && len(v.After) == 1 {
				return v.After[0]
			}
		}
		if v, ok := ours(word, rule[table[s.Object].Fields[word].Name]); ok && len(v) == 1 {
			return v[0]
		}
		return ""
	}
	sets := func(word string) bool {
		return slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field == word })
	}
	if s.Back || !sets("security_profiles") && !sets("ssl_inspection") && !slices.ContainsFunc(profiles, sets) {
		return nil
	}
	if after("action") == "deny" {
		return errors.New("a rule that denies has no security profiles")
	}
	if rule["profile-type"] == "group" {
		return errors.New("this rule uses a profile group. Change it on the device")
	}
	on := after("security_profiles") == "yes"
	for _, word := range profiles {
		has := after(word) != "" && after(word) != noProfile
		if has && !on && sets("security_profiles") {
			return errors.New("without security profiles, the rule can't keep one. Name each that it has in the same step, with the value none")
		}
		if has && !on {
			return errors.New("a profile only works in a rule with security_profiles yes. Put that into the same step")
		}
	}
	if !on && sets("security_profiles") && otherProfiles(rule) {
		return errors.New("this rule has a security profile that the relay doesn't change. Change it on the device")
	}
	return nil
}

// otherProfiles says whether a rule has a profile of a kind that the relay doesn't change.
func otherProfiles(rule map[string]any) bool {
	return slices.ContainsFunc([]string{
		"dnsfilter-profile", "emailfilter-profile", "file-filter-profile", "dlp-profile", "videofilter-profile", "waf-profile", "icap-profile",
		"voip-profile", "ips-voip-filter", "ssh-filter-profile", "cifs-profile", "casb-profile", "sctp-filter-profile", "diameter-filter-profile", "virtual-patch-profile",
	}, func(f string) bool { return isSet(f, rule[f]) != "" })
}
