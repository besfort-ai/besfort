// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	reader "github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/change"
)

var versionText = regexp.MustCompile(`^v?([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})$`)

// madeFor is the FortiOS that the relay is made for, from firstPatch on.
const madeFor, firstPatch = "7.4", 14

// noteVersion tells the person who approves that the relay is made for another version. made says that it is made for this one. It
// refuses a version that it can't read.
func noteVersion(version string) (made bool, notes []string, err error) {
	m := versionText.FindStringSubmatch(version)
	if m == nil {
		return false, nil, change.ErrVersion
	}
	patch, _ := strconv.Atoi(m[3])
	switch same := m[1]+"."+m[2] == madeFor; {
	case same && patch >= firstPatch:
		return true, nil, nil
	case same:
		return false, []string{change.VersionNote(fmt.Sprintf("FortiOS %s from %s.%d on", madeFor, madeFor, firstPatch), strings.TrimPrefix(version, "v"))}, nil
	}
	return false, []string{change.VersionNote("FortiOS "+madeFor, strings.TrimPrefix(version, "v"))}, nil
}

// ruleFields are those of FortiOS 7.4.14. A model can have more of them, and the reader knows what those do.
//
//nolint:misspell // one name has the British spelling, and it is FortiOS's own
var ruleFields = change.NewFields(map[string]string{
	change.Number: `policyid q_origin_key reputation-minimum reputation-minimum6 tcp-mss-receiver tcp-mss-sender uuid-idx vlan-cos-fwd vlan-cos-rev`,
	change.List: `
custom-log-fields dstaddr dstaddr6 dstintf fsso-groups groups internet-service-custom internet-service-custom-group internet-service-group
internet-service-name internet-service-src-custom internet-service-src-custom-group internet-service-src-group internet-service-src-name
internet-service6-custom internet-service6-custom-group internet-service6-group internet-service6-name internet-service6-src-custom
internet-service6-src-custom-group internet-service6-src-group internet-service6-src-name network-service-dynamic network-service-src-dynamic
ntlm-enabled-browsers pcp-poolname poolname poolname6 rtp-addr service sgt src-vendor-mac srcaddr srcaddr6 srcintf users ztna-ems-tag
ztna-ems-tag-secondary ztna-geo-tag`,
	change.Text: `
action anti-replay application-list auth-cert auth-path auth-redirect-addr auto-asic-offload av-profile block-notification captive-portal-exempt
capture-packet casb-profile cifs-profile comments decrypted-traffic-mirror delay-tcp-npu-session diameter-filter-profile diffserv-copy
diffserv-forward diffserv-reverse diffservcode-forward diffservcode-rev disclaimer dlp-profile dnsfilter-profile dsri dstaddr-negate dstaddr6-negate
dynamic-shaping email-collect emailfilter-profile fec file-filter-profile firewall-session-dirty fixedport fsso-agent-for-ntlm geoip-anycast
geoip-match global-label http-policy-redirect icap-profile identity-based-route inbound inspection-mode internet-service internet-service-negate
internet-service-src internet-service-src-negate internet-service6 internet-service6-negate internet-service6-src internet-service6-src-negate
ip-version-type ippool ips-sensor ips-voip-filter label logtraffic logtraffic-start match-vip match-vip-only name nat nat46 nat64 natinbound natip
natoutbound ntlm ntlm-guest outbound passive-wan-health-measurement pcp-inbound pcp-outbound per-ip-shaper permit-any-host permit-stun-host
policy-behaviour-type policy-expiry policy-expiry-date-utc port-preserve profile-group profile-protocol-options profile-type radius-mac-auth-bypass
redirect-url replacemsg-override-group reputation-direction reputation-direction6 rtp-nat schedule schedule-timeout sctp-filter-profile
send-deny-packet service-negate session-ttl sgt-check srcaddr-negate srcaddr6-negate ssh-filter-profile ssh-policy-redirect ssl-ssh-profile status
tcp-session-without-syn timeout-send-rst tos tos-mask tos-negate traffic-shaper traffic-shaper-reverse utm-status uuid videofilter-profile
virtual-patch-profile vlan-filter voip-profile vpntunnel waf-profile wanopt wanopt-detection wanopt-passive-opt wanopt-peer wanopt-profile wccp
webcache webcache-https webfilter-profile webproxy-forward-server webproxy-profile ztna-device-ownership ztna-policy-redirect ztna-status
ztna-tags-match-logic`,
}, func(name string) string {
	if reader.KnownPolicyField(name) {
		return change.Known
	}
	return ""
}).Needs(`policyid name comments status action srcintf dstintf srcaddr dstaddr service schedule users groups fsso-groups
srcaddr-negate dstaddr-negate service-negate internet-service internet-service-src nat ippool logtraffic
utm-status profile-type profile-group av-profile webfilter-profile ips-sensor application-list ssl-ssh-profile inspection-mode`)

// KnowsField says whether the relay knows this field in the objects behind a path of the API. It says yes for a path of which it
// changes nothing.
func KnowsField(path, field string) bool {
	for object, fields := range objectFields {
		if paths[object] == path {
			return fields.Knows(field) || slices.Contains(aboutEntry, field)
		}
	}
	return true
}

const setByIt, stays = "FortiOS sets it by itself", "It stays as it is"

// inLists looks at everything that a change goes by. It refuses when a field is missing that the relay needs in any rule or object:
// each rule can be the one that lets the relay itself in, and each group can hold the object that changes.
func inLists(ctx context.Context, all lists) error {
	for _, object := range slices.Sorted(maps.Keys(all)) {
		for _, one := range all[object] {
			if _, err := objectFields[object].Check(ctx, one, false); err != nil {
				return fmt.Errorf("%s: %w", object, err)
			}
		}
	}
	return nil
}

// unknownIn names for one step what the relay doesn't know of the object, and refuses one that it can't read for sure. FortiOS keeps
// what an edit doesn't send. A deleted object goes back whole, and a new one gets what FortiOS sets.
func unknownIn(ctx context.Context, s change.Step, is map[string]any, now lists, made bool) ([]string, error) {
	fields, of := objectFields[s.Object], "this "+strings.ReplaceAll(s.Object, "_", " ")
	if s.Object == change.RuleObject && s.ID != "" {
		of = "rule " + s.ID
	}
	switch {
	case s.Action != change.Add:
		unknown, err := fields.Check(ctx, is, made)
		if err != nil {
			return nil, err
		}
		then := stays
		if s.Action == change.Delete {
			then = "It goes and comes back with it"
		}
		return change.UnknownNote(unknown, of, then), nil
	case s.All != nil:
		goes := func(name string) bool { return !slices.Contains(notSent, name) }
		unknown, notes, err := fields.CameBack(ctx, s.All, now[s.Object], goes, of, setByIt)
		return append(change.UnknownNote(unknown, of, "It comes back as it was"), notes...), err
	}
	var names []string
	for _, one := range now[s.Object] {
		for name := range one {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	unknown, err := fields.Unknown(ctx, names)
	return change.UnknownNote(unknown, "such a "+strings.ReplaceAll(s.Object, "_", " "), setByIt), err
}
