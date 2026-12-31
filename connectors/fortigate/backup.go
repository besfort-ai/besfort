// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
)

// A backup with more than this is refused, so that no file can keep the relay busy for ever.
const (
	maxDepth   = 16      // how deep the parts may lie in each other, FortiOS needs four
	maxEntries = 20_000  // in one part
	maxWords   = 5_000   // names in one line that the relay keeps
	maxNames   = 500_000 // in all lists of names together
	maxValue   = 4_096   // bytes of a name or value that the relay keeps
)

// A part of the backup that the review reads, and where the FortiGate's API has the same.
type backupPart struct {
	path     string
	key      string            // the field that holds the name behind "edit"
	fields   map[string]string // what the relay reads, with FortiOS's default. A backup leaves defaults out.
	lists    []string          // fields that hold names
	optional bool              // the review goes on without it when it is too large
	allNames bool              // the names of all other fields count too, never their values
}

// The defaults are from Fortinet's command reference for FortiOS 7.4 and from the answers of a
// FortiGate 7.4.14, which sends them. Where the two don't have one, it isn't filled in, and the
// review says that it is missing. match-vip has another one before 7.2.4, see add.
var backupParts = map[string]backupPart{
	"system interface": {path: PathInterfaces, key: "name", fields: map[string]string{
		"vdom": "", "alias": "", "description": "", "type": "vlan", "role": "undefined", "status": "up", "mode": "static", "ip": "0.0.0.0 0.0.0.0", "allowaccess": "", secondaryIP: "disable"}},
	"system zone":               {path: PathZones, key: "name", lists: []string{"interface"}},
	"firewall address":          {path: PathAddresses, key: "name", optional: true, fields: map[string]string{"type": "ipmask", "subnet": "0.0.0.0 0.0.0.0", "start-ip": "0.0.0.0", "end-ip": "0.0.0.0", "wildcard": "0.0.0.0 0.0.0.0"}},
	"firewall address6":         {path: PathAddresses6, key: "name", optional: true, fields: map[string]string{"type": "ipprefix", "ip6": "::/0", "start-ip": "::", "end-ip": "::", "wildcard": ""}},
	"firewall addrgrp":          {path: PathAddrGroups, key: "name", optional: true, lists: []string{"member"}, fields: map[string]string{"exclude": "disable"}},
	"firewall addrgrp6":         {path: PathAddrGroups6, key: "name", optional: true, lists: []string{"member"}, fields: map[string]string{"exclude": "disable"}},
	"firewall service custom":   {path: PathServices, key: "name", fields: map[string]string{"protocol": "TCP/UDP/SCTP", "protocol-number": "0", "icmptype": "", "icmpcode": "", "tcp-portrange": "", "udp-portrange": "", "udplite-portrange": "", "sctp-portrange": "", "iprange": "0.0.0.0", "fqdn": "", "app-service-type": "disable"}},
	"firewall service group":    {path: PathServiceGroups, key: "name", lists: []string{"member"}},
	"firewall schedule onetime": {path: PathSchedules, key: "name", fields: map[string]string{"end-utc": "0"}},
	"firewall schedule group":   {path: PathScheduleGroups, key: "name", lists: []string{"member"}},
	"firewall policy": {path: PathPolicies, key: "policyid", allNames: true, lists: policyNames, fields: map[string]string{
		"name": "", "comments": "", "status": "enable", "action": "deny", "schedule": "", "nat": "disable", "logtraffic": "utm", "inspection-mode": "flow",
		"utm-status": "disable", "ssl-ssh-profile": "no-inspection", "profile-type": "single", "profile-group": "", "av-profile": "", "webfilter-profile": "", "ips-sensor": "", "application-list": "",
		"internet-service": "disable", "internet-service-src": "disable", "internet-service6": "disable", "internet-service6-src": "disable",
		"srcaddr-negate": "disable", "dstaddr-negate": "disable", "service-negate": "disable", "srcaddr6-negate": "disable", "dstaddr6-negate": "disable",
		"internet-service-negate": "disable", "internet-service-src-negate": "disable", "internet-service6-negate": "disable", "internet-service6-src-negate": "disable",
		"match-vip": "enable", "match-vip-only": "disable", "policy-expiry": "disable", "sgt-check": "disable", "tos-mask": "0x00", "reputation-minimum": "0", "reputation-minimum6": "0",
		"vlan-filter": "", "nat46": "disable", "nat64": "disable", "ztna-status": "disable", "ztna-device-ownership": "disable", "ztna-tags-match-logic": "or"}},
}

// policyNames are the fields of a policy that hold names.
var policyNames = []string{"srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "users", "groups", "fsso-groups",
	"ztna-ems-tag", "ztna-ems-tag-secondary", "ztna-ems-tag6", "ztna-geo-tag", "ztna-destination", "src-vendor-mac", "sgt",
	"internet-service-name", "internet-service-group", "internet-service-custom", "internet-service-custom-group", "internet-service-fortiguard", "network-service-dynamic",
	"internet-service-src-name", "internet-service-src-group", "internet-service-src-custom", "internet-service-src-custom-group", "internet-service-src-fortiguard", "network-service-src-dynamic",
	"internet-service6-name", "internet-service6-group", "internet-service6-custom", "internet-service6-custom-group", "internet-service6-fortiguard",
	"internet-service6-src-name", "internet-service6-src-group", "internet-service6-src-custom", "internet-service6-src-custom-group", "internet-service6-src-fortiguard"}

// ErrBackup is behind every reason why a file is not reviewed.
var ErrBackup = errors.New("this file can't be reviewed")

const howToSave = "Save the backup on the FortiGate as a normal file: without a password, and in the format FortiOS, not YAML"

func badBackup(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBackup, fmt.Sprintf(format, args...))
}

// fieldName is how FortiOS writes the name of a setting. A few have capital letters, such as
// secondary-IP of an interface.
var fieldName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// otherLetters reports whether this is a name that the relay knows, but with capital letters.
// FortiOS writes none of them so. The reader of the relay's own form ignores the case, so such a
// name could take the place of the real one.
func otherLetters(name string, known func(string) bool) bool {
	small := strings.ToLower(name)
	return small != name && known(small)
}

// partName reports whether the relay looks into the part of a backup with this name.
func partName(name string) bool {
	_, ok := backupParts[name]
	return ok || name == "system global" || name == "system sdwan" || name == passwordPart || name == profilePart || name == samlPart || slices.Contains(adminParts, name)
}

var backupHead = regexp.MustCompile(`^#config-version=[A-Za-z0-9_-]{1,40}-(\d{1,3}\.\d{1,3}\.\d{1,3})-[A-Za-z0-9]{1,20}-build(\d{1,6})-\d{1,8}:opmode=\d:vdom=(\d):user=`)

// otherHead is the same for a version of a form that the relay doesn't know, such as one of a special build.
var otherHead = regexp.MustCompile(`^#config-version=[A-Za-z0-9_-]{1,40}?-([A-Za-z0-9._]{1,40})-(?:[A-Za-z0-9._-]{1,40}-)?build(\d{1,6})-\d{1,8}:opmode=\d:vdom=(\d):user=`)

// headOf finds the version, the build and whether there are several VDOMs. It is nil for a file that begins in another way.
func headOf(text []byte) [][]byte {
	if head := backupHead.FindSubmatch(text); head != nil {
		return head
	}
	return otherHead.FindSubmatch(text)
}

// oneVDOM is in the head of a backup of a single VDOM, when the FortiGate has several.
var oneVDOM = regexp.MustCompile(`(?m)^#global_vdom=0:vd_name=`)

// passwordPart holds the rules for passwords. FortiOS leaves out what is at its default.
const passwordPart = "system password-policy"

var passwordFields = []string{"status", "apply-to"}

// passwordPolicy fills in the defaults. The policy is off by default up to 7.6.4, and on in the
// command reference for 7.6.5. The guide for 7.6.5 says it too: "Starting in FortiOS 7.6.5, the password policy is enabled by default".
func passwordPolicy(set map[string]string, version string) map[string]string {
	out := map[string]string{"status": "enable", "apply-to": "admin-password"}
	if before(version, "7.6", 5) {
		out["status"] = "disable"
	}
	if !versionText.MatchString(version) { // nobody knows what it does by itself
		delete(out, "status")
	}
	maps.Copy(out, set)
	return out
}

// ReadBackup reads the backup of one FortiGate. The Client answers from the file and has no
// connection. An error never holds text from the file, only the number of a line.
func ReadBackup(name string, file io.Reader) (*Client, error) {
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
	version, build := "v"+string(head[1]), string(head[2])

	b := backup{version: version, answers: map[string][]map[string]any{}, accounts: map[string][]map[string]any{}, profiles: map[string]bool{}, switches: map[string]string{}}
	if err := b.read(text); err != nil {
		return nil, err
	}
	for _, needed := range []string{"system interface", "firewall policy"} {
		if !b.seen[needed] {
			return nil, badBackup("it has no part \"config %s\". It is cut off, or a backup of only some parts", needed)
		}
	}

	if len(b.sdwanZones) == 0 { // FortiOS always has this zone
		b.sdwanZones = []map[string]any{{"name": sdwanZone}}
	}

	results := map[string]any{PathSystemStatus: map[string]any{"hostname": b.hostname}, PathSDWAN: map[string]any{"zone": b.sdwanZones, "members": b.sdwanMembers}}
	for _, part := range backupParts {
		list := b.answers[part.path]
		if list == nil {
			list = []map[string]any{} // FortiOS leaves out a part without entries
		}
		results[part.path] = list
	}
	results[PathAdminRules] = passwordPolicy(b.passwords, version)
	unread := map[string]error{PathPolicyHits: errors.New("a backup file has no hit counters")}
	if string(head[3]) != "0" && !b.seen[passwordPart] {
		unread[PathAdminRules] = errors.New("it belongs to the whole FortiGate, and this is the backup of a single VDOM")
	}
	for name, part := range backupParts {
		switch {
		case b.tooLarge[name]:
			unread[part.path] = fmt.Errorf("the part \"config %s\" is larger than the relay reads", name)
		case len(b.answers[part.path]) == 0 && (part.path == PathAddresses || part.path == PathAddresses6): // FortiOS always has objects of its own
			unread[part.path] = fmt.Errorf("the backup file has nothing in a part \"config %s\"", name)
		}
	}
	number, _ := strconv.Atoi(build)
	answers := map[string][]byte{}
	for path, r := range results {
		if answers[path], err = json.Marshal(map[string]any{"status": "success", "version": version, "build": number, "results": r}); err != nil {
			return nil, badBackup("its content can't be put into the relay's own form")
		}
	}
	return &Client{name: name, now: time.Now, backup: answers, unread: unread, admins: adminsFrom(b.accounts, b.profiles, b.sso())}, nil
}

// comments are the lines before the first setting.
func comments(text []byte) []byte {
	end := 0
	for bytes.HasPrefix(text[end:], []byte("#")) {
		n := bytes.IndexByte(text[end:], '\n')
		if n < 0 {
			return text
		}
		end += n + 1
	}
	return text[:end]
}

// backup is what the relay keeps of a file. Everything else is dropped while reading.
type backup struct {
	version                  string
	names                    int                         // in all lists
	members                  int                         // in those of address groups
	tooLarge                 map[string]bool             // parts that the review goes on without
	second                   int                         // how many second addresses all interfaces have
	trusted                  int                         // how many trusted addresses all keys have
	accounts                 map[string][]map[string]any // by the part, see adminParts
	profiles                 map[string]bool             // the names in profilePart
	switches                 map[string]string           // what stands in samlPart, and cloudSSO
	answers                  map[string][]map[string]any
	seen                     map[string]bool
	hostname                 string
	passwords                map[string]string // what stands in passwordPart
	sdwanZones, sdwanMembers []map[string]any
}

// level is one "config" or "edit" that isn't closed yet.
type level struct {
	name  string         // of the part, empty when nobody needs it
	entry map[string]any // of the "edit", when it is needed
	edit  bool
	names map[string]bool // the entries that were there already
	owner map[string]any  // what is around interfaceSecond or apiTrusted
	once  map[string]bool // in an account, the settings that were there already
	in    *inPolicy       // set in a part of a policy, and in what is in that part
}

// inPolicy is a part of a policy that the relay doesn't read. It counts as a field with a value as soon as
// something in it is set or taken back, because an empty one limits nothing.
type inPolicy struct {
	policy map[string]any
	name   string
}

func (p *inPolicy) filled() {
	if p != nil {
		p.policy[p.name] = notShown
	}
}

func (b *backup) read(text []byte) error {
	b.seen, b.tooLarge, b.passwords = map[string]bool{}, map[string]bool{}, map[string]string{}
	b.sdwanZones, b.sdwanMembers = []map[string]any{}, []map[string]any{}
	r := backupLines{text: text, line: 1}
	var open []level
	for {
		words, line, err := r.next()
		if err != nil {
			return err
		}
		if words == nil {
			break
		}
		wrong := badBackup("line %d is not in the form of a backup. %s", line, howToSave)
		var top level
		if len(open) > 0 {
			top = open[len(open)-1]
		}
		inside := len(open) > 0
		switch verb := words[0]; {
		case verb == "config" && r.twice: // a setting in the same line
			return wrong
		case verb == "config" && len(words) > 1 && fieldName.MatchString(words[1]):
			name := strings.Join(words[1:], " ")
			if len(open) == maxDepth {
				return badBackup("its parts lie too deep in each other, at line %d", line)
			}
			switch {
			case !inside && otherLetters(name, func(n string) bool { return n == "vdom" || partName(n) }),
				inside && top.otherLetters(words[1]):
				return wrong
			}
			if !inside {
				if name == "vdom" {
					return badBackup("it holds several virtual domains (VDOMs), and the relay reads one. Save the backup of a single VDOM")
				}
				if joined(words[1:]) {
					return wrong
				}
				wanted := partName(name)
				if wanted && b.seen[name] {
					return badBackup("it holds a part twice, at line %d", line)
				}
				if b.seen[name] = true; !wanted {
					name = ""
				}
			} else if top.name == "system sdwan" && !top.edit && (name == "zone" || name == "members") {
				name = "sdwan " + name
			} else if top.name == "system interface" && top.edit && (name == "ipv6" || name == "secondaryip") {
				next := level{name: "interface " + name, names: map[string]bool{}, owner: top.entry}
				if name == "ipv6" {
					next.entry, _ = top.entry["ipv6"].(map[string]any)
				}
				open = append(open, next)
				continue
			} else if top.name == apiPart && top.edit && name == "trusthost" {
				open = append(open, level{name: apiTrusted, names: map[string]bool{}, owner: top.entry})
				continue
			} else {
				part := top.in
				if top.entry != nil && backupParts[top.name].allNames {
					if top.reads(words[1]) || top.apiOnly(words[1]) { // a value, not a part
						return wrong
					}
					part = &inPolicy{top.entry, name}
				}
				if len(words) > 2 { // the end of the line is missing, and what stands there can be a limit
					part.filled()
				}
				open = append(open, level{names: map[string]bool{}, in: part})
				continue
			}
			open = append(open, level{name: name, names: map[string]bool{}})
		case verb == "end" && len(words) == 1 && inside && !top.edit:
			open = open[:len(open)-1]
		case verb == "edit" && len(words) == 2 && inside && !top.edit:
			next := level{name: top.name, edit: true}
			top.in.filled()
			if top.name != "" {
				if !r.isName(words, 1) || r.plain[1] && slices.Contains(adminParts, top.name) {
					return wrong
				}
				if top.names[words[1]] {
					return badBackup("it holds an entry twice, at line %d", line)
				}
				top.names[words[1]] = true
				if part := backupParts[top.name]; part.optional && len(top.names) > devicejson.MostEntries {
					b.leaveOut(open)
					top.name, next.name = "", ""
				} else if !part.optional && len(top.names) > maxEntries {
					return tooMuch(line, "one part has", maxEntries, "entries")
				}
				if len(words[1]) > maxValue {
					return tooMuch(line, longText, maxValue, "bytes")
				}
				if next.entry, err = b.add(top.name, words[1]); err != nil {
					return wrong
				}
				if slices.Contains(adminParts, top.name) {
					next.once = map[string]bool{}
				}
				if top.name == apiTrusted {
					if b.trusted++; b.trusted > maxEntries { // in all keys together
						return tooMuch(line, "the API users have", maxEntries, "trusted hosts")
					}
					next.entry = map[string]any{}
					list, _ := top.owner["trusthost"].([]any)
					top.owner["trusthost"] = append(list, next.entry)
				}
				if top.name == interfaceSecond {
					if b.second++; b.second > maxEntries { // in all interfaces together
						return tooMuch(line, "the interfaces have", maxEntries, "second addresses")
					}
					next.entry = map[string]any{"ip": "", "allowaccess": ""}
					list, _ := top.owner["secondaryip"].([]any)
					top.owner["secondaryip"] = append(list, next.entry)
				}
			}
			open = append(open, next)
		case verb == "next" && len(words) == 1 && inside && top.edit:
			open = open[:len(open)-1]
		case verb == "set" && r.twice && top.name != "": // two lines in one
			return wrong
		case verb == "set" && len(words) > 2 && inside && fieldName.MatchString(words[1]) && !top.otherLetters(words[1]):
			if top.name == "system global" && words[1] == "hostname" && !top.edit {
				if b.hostname = words[2]; len(b.hostname) > maxValue {
					return tooMuch(line, longText, maxValue, "bytes")
				}
			}
			if top.name == passwordPart && !top.edit && slices.Contains(passwordFields, words[1]) {
				value := strings.Join(words[2:], " ")
				if len(value) > maxValue {
					return tooMuch(line, longText, maxValue, "bytes")
				}
				b.passwords[words[1]] = value
			}
			if top.isSwitch(words[1]) {
				b.switches[words[1]] = words[2]
			}
			if (top.reads(words[1]) || top.name == "system global" && words[1] == "hostname") && (slices.Contains(backupParts[top.name].lists, words[1]) || nameFields.MatchString(words[1])) && !r.isName(words, 2) {
				return wrong
			}
			if strings.Join(words[2:], "") != "" { // a file leaves defaults out, so even "disable" can be a limit
				top.in.filled()
			}
			if top.reads(words[1]) {
				size := 0
				for _, w := range words[2:] {
					size = max(size, len(w))
				}
				part := backupParts[top.name]
				if slices.Contains(part.lists, words[1]) {
					if part.optional {
						b.members += len(words) - 2
					} else {
						b.names += len(words) - 2
					}
				}
				switch {
				case part.optional && (len(words)-2 > maxWords || b.members > maxNames):
					b.leaveOut(open)
					continue
				case size > maxValue:
					return tooMuch(line, longText, maxValue, "bytes")
				case len(words)-2 > maxWords:
					return tooMuch(line, "one line has", maxWords, "names")
				case b.names > maxNames:
					return tooMuch(line, "its lists have", maxNames, "names")
				}
			}
			if !top.set(words[1], words[2:]) || top.once[words[1]] { // twice in one account: the end of one and the name of the next are missing
				return wrong
			}
			if top.once != nil {
				top.once[words[1]] = true
			}
		case verb == "unset" && len(words) == 2 && inside && fieldName.MatchString(words[1]) && !top.otherLetters(words[1]):
			if top.name == passwordPart && !top.edit {
				delete(b.passwords, words[1])
			}
			if top.isSwitch(words[1]) {
				delete(b.switches, words[1])
			}
			top.in.filled() // a file has this when a default was taken away, and that can be a limit
			top.unset(words[1], b.version)
		default:
			return wrong
		}
	}
	if len(open) > 0 {
		return badBackup("it is cut off: the last part has no end")
	}
	return nil
}

// joined reports whether a setting sticks to the name of a part that the relay reads, as in "system samlset status
// enable". Then the end of the line is missing, and the relay would leave the part out without a word.
func joined(words []string) bool {
	for i := 1; i < min(len(words), 5); i++ { // no part that it reads has a name of more than three words
		name := strings.Join(words[:i], " ")
		for _, verb := range []string{"unset", "set"} {
			if part, ok := strings.CutSuffix(name, verb); ok && partName(part) {
				return true
			}
		}
	}
	return false
}

// isSwitch reports whether a field says something about single sign-on for admins.
func (l level) isSwitch(field string) bool {
	return !l.edit && (l.name == "system global" && field == cloudSSO || l.name == samlPart && (field == "status" || field == "role"))
}

// sso reports whether people can get an account with their first sign-in. As an identity provider, the
// FortiGate signs people in for others.
func (b *backup) sso() bool {
	return b.switches[cloudSSO] == "enable" || b.switches["status"] == "enable" && b.switches["role"] != "identity-provider"
}

// leaveOut drops the open part. The review then says that it could not read it.
func (b *backup) leaveOut(open []level) {
	part := open[0].name
	b.tooLarge[part] = true
	delete(b.answers, backupParts[part].path)
	for i := range open {
		open[i].name, open[i].entry = "", nil
	}
}

const longText = "a name or value has"

func tooMuch(line int, what string, most int, of string) error {
	return badBackup("%s more than %d %s, the most the relay reads. See line %d", what, most, of, line)
}

// notShown stands for the value of a field that the relay doesn't know. It could be a secret.
const notShown = "set"

// add starts an entry of a part, with FortiOS's defaults.
func (b *backup) add(part, name string) (map[string]any, error) {
	switch part {
	case "sdwan zone":
		e := map[string]any{"name": name}
		b.sdwanZones = append(b.sdwanZones, e)
		return e, nil
	case "sdwan members":
		e := map[string]any{"zone": sdwanZone}
		b.sdwanMembers = append(b.sdwanMembers, e)
		return e, nil
	}
	if part == profilePart {
		b.profiles[name] = true
		return nil, nil //nolint:nilnil // only its name is needed
	}
	if slices.Contains(adminParts, part) {
		e := map[string]any{"name": name}
		b.accounts[part] = append(b.accounts[part], e)
		return e, nil
	}
	p, ok := backupParts[part]
	if !ok {
		return nil, nil //nolint:nilnil // a part without entries of its own, such as system global
	}
	e := map[string]any{}
	for field := range p.fields {
		e[field] = p.preset(field, b.version)
	}
	for _, field := range p.lists {
		e[field] = []backupName{}
	}
	if part == "system interface" {
		e["ipv6"], e["secondaryip"] = map[string]any{"ip6-allowaccess": ""}, []any{}
	}
	e[p.key] = name
	if p.key == "policyid" {
		n, err := strconv.ParseUint(name, 10, 32)
		if err != nil {
			return nil, err
		}
		e[p.key] = n
	}
	b.answers[p.path] = append(b.answers[p.path], e)
	return e, nil
}

// preset is FortiOS's default for a field.
func (p backupPart) preset(field, version string) string {
	if field == "match-vip" && before(version, "7.2", 4) { // Fortinet's release notes for 7.2.4: on by default from there on
		return "disable"
	}
	return p.fields[field]
}

// backupName is a name in a list, in the two forms that the FortiGate's API has.
type backupName struct {
	Name      string `json:"name,omitempty"`
	Interface string `json:"interface-name,omitempty"`
}

// reads reports whether the relay reads the value of a field.
func (l level) reads(field string) bool {
	if l.entry == nil {
		return false
	}
	p := backupParts[l.name]
	_, known := p.fields[field]
	return known || slices.Contains(p.lists, field) || slices.Contains(backupValues[l.name], field) || slices.Contains(accountFields[l.name], field)
}

// knows reports whether the name of a field, or of a part, means something to the relay here.
func (l level) knows(name string) bool {
	return l.reads(name) || l.isSwitch(name) || slices.Contains(accountHas, name) && l.name == adminPart && l.edit || l.apiOnly(name) || backupParts[l.name].allNames && KnownPolicyField(name) ||
		l.name == "system global" && name == "hostname" || l.name == passwordPart && slices.Contains(passwordFields, name) || l.name == "system sdwan" && (name == "zone" || name == "members") ||
		l.name == "system interface" && (name == "ipv6" || name == "secondaryip") || l.name == apiPart && name == "trusthost"
}

// otherLetters is the function of the same name, for a field or a part in here.
func (l level) otherLetters(name string) bool {
	return otherLetters(name, l.knows) || l.name == "system interface" && name != secondaryIP && strings.EqualFold(name, secondaryIP)
}

// apiOnly reports whether no backup has this field: the number behind "edit", and what only the
// FortiGate's API adds.
func (l level) apiOnly(field string) bool {
	p := backupParts[l.name]
	return p.allNames && (field == p.key || strings.HasPrefix(field, "q_"))
}

// Fields with two words: an address with its mask, or a day with its time.
var twoWords = regexp.MustCompile(`^(ip|subnet|wildcard|trusthost\d+|ipv4-trusthost|policy-expiry-date(-utc)?)$`)

// Fields with any number of words, besides the lists of names.
var manyWords = regexp.MustCompile(`^((ip6-)?allowaccess|(tcp|udp|udplite|sctp)-portrange|apply-to)$`)

// Fields with a name in them, besides the lists of names.
var nameFields = regexp.MustCompile(`^(name|hostname|alias|vdom|schedule|category|interface|zone|accprofile|application-list|ips-sensor|profile-group|(av|webfilter|ssl-ssh)-profile)$`)

// fits reports whether a field that the relay reads has no more words than its value can have. A line
// that has lost its end goes on with the next one, and that can hold a value that nobody may see.
func (l level) fits(field string, value []string) bool {
	words := len(value)
	switch {
	case l.isSwitch(field) && field == "role":
		return words == 1 && (value[0] == "service-provider" || value[0] == "identity-provider")
	case l.isSwitch(field), l.name == adminPart && l.edit && slices.Contains(onOrOff, field):
		return words == 1 && (value[0] == "enable" || value[0] == "disable")
	case l.name == adminPart && l.edit && slices.Contains(accountHas, field):
		return words == 1 || field == "password" && words == 2 && value[0] == "ENC"
	case l.name == apiPart && l.edit && field == "api-key":
		return words == 1 || words == 2 && value[0] == "ENC"
	case words == 1 || slices.Contains(backupParts[l.name].lists, field) || manyWords.MatchString(field):
		return true
	case l.reads(field), l.name == passwordPart && slices.Contains(passwordFields, field), l.name == "system global" && !l.edit && field == "hostname":
		return words == 2 && twoWords.MatchString(field)
	}
	return true
}

// set keeps a value when the relay reads the field, and drops it otherwise. It reports false for a
// field that no backup has.
func (l level) set(field string, words []string) bool {
	p, value := backupParts[l.name], strings.Join(words, " ")
	switch {
	case !l.fits(field, words):
		return false
	case l.entry == nil:
	case l.apiOnly(field):
		return false
	case slices.Contains(p.lists, field):
		list := []backupName{}
		for _, w := range words {
			switch {
			case w == "":
			case l.name == "system zone":
				list = append(list, backupName{Interface: w})
			default:
				list = append(list, backupName{Name: w})
			}
		}
		l.entry[field] = list
	case l.name == adminPart && slices.Contains(accountHas, field):
		l.entry[field] = value != ""
	case l.reads(field):
		l.entry[field] = value
	// Not set, so there is nothing to hide. In a new field, "disable" can be a limit: a file leaves defaults out.
	case p.allNames && value != "enable" && len(values(value)) == 0 && (value == "" || KnownPolicyField(field)):
		l.entry[field] = value
	case p.allNames:
		l.entry[field] = notShown
	}
	return true
}

// unset puts a field back to its default.
func (l level) unset(field, version string) {
	p := backupParts[l.name]
	switch _, known := p.fields[field]; {
	case l.entry == nil || p.allNames && field == p.key:
	case known:
		l.entry[field] = p.preset(field, version)
	case slices.Contains(p.lists, field):
		l.entry[field] = []backupName{}
	case l.name == "sdwan members" && field == "zone":
		l.entry[field] = sdwanZone
	case (l.name == interfaceIPv6 || l.name == interfaceSecond) && l.reads(field):
		l.entry[field] = ""
	case p.allNames && !KnownPolicyField(field): // a file has this when a default was taken away, and that can be a limit
		l.entry[field] = notShown
	case p.allNames || l.reads(field) || l.name == adminPart:
		delete(l.entry, field)
	}
}

// sdwanZone is the zone that every SD-WAN has, and the one of a member that names none.
const sdwanZone = "virtual-wan-link"

// secondaryIP says whether an interface uses its further addresses. FortiOS writes it with capital letters.
const secondaryIP = "secondary-IP"

// Parts inside of an interface, under names of our own.
const (
	interfaceIPv6   = "interface ipv6"
	interfaceSecond = "interface secondaryip"
)

// backupValues are further fields that the relay reads. They have no default that says something.
var backupValues = map[string][]string{
	interfaceIPv6:             {"ip6-allowaccess"},
	interfaceSecond:           {"ip", "allowaccess"},
	"sdwan members":           {"interface", "zone"},
	"firewall service custom": {"category", "comment"},
	"firewall service group":  {"comment"},
	"firewall policy": {"policy-expiry-date", "policy-expiry-date-utc", "tos", "tos-negate",
		"reputation-direction", "reputation-direction6", "ztna-ems-tag-negate", "ztna-ems-tag6-negate"},
}

// backupLines takes a backup apart. A value in quotes can go over several lines, and those lines
// can look like any other.
type backupLines struct {
	text []byte
	at   int
	line int
	// twice is true when the last line has a second "set" that is not in quotes. FortiOS puts every
	// text in quotes, so there an end of a line is missing.
	twice bool
	// plain says for each word of the last line whether it has no quotes.
	plain []bool
	// most is how many words the file can have, and 0 means any number. words counts them.
	most, words int
}

// next returns the words of the next line that has some, and nil at the end of the file.
func (r *backupLines) next() (words []string, line int, err error) {
	line, r.twice, r.plain = r.line, false, r.plain[:0]
	for r.at < len(r.text) {
		if r.most > 0 && r.words+len(words) > r.most {
			return nil, line, tooMuch(line, "it has", r.most, "words")
		}
		switch c := r.text[r.at]; {
		case c == '\n':
			r.at++
			r.line++
			if words != nil {
				r.words += len(words)
				return words, line, nil
			}
			line = r.line
		case c == ' ' || c == '\t':
			r.at++
		case c == '#' && words == nil:
			if n := bytes.IndexByte(r.text[r.at:], '\n'); n >= 0 {
				r.at += n
			} else {
				r.at = len(r.text)
			}
		case c == '"':
			word, ok := r.quoted()
			if !ok {
				return nil, line, badBackup("the text that begins at line %d has no end. The file is cut off or was changed", line)
			}
			if r.at < len(r.text) && !strings.ContainsRune(" \t\n", rune(r.text[r.at])) {
				return nil, line, badBackup("line %d is not in the form of a backup. %s", line, howToSave)
			}
			words, r.plain = append(words, word), append(r.plain, false)
		default:
			n := bytes.IndexAny(r.text[r.at:], " \t\n\"")
			if n < 0 {
				n = len(r.text) - r.at
			}
			if r.at+n < len(r.text) && r.text[r.at+n] == '"' {
				return nil, line, badBackup("line %d is not in the form of a backup. %s", line, howToSave)
			}
			word := string(r.text[r.at : r.at+n])
			if word == "''" { // how FortiOS writes an empty value
				word = ""
			}
			r.twice = r.twice || len(words) > 1 && (word == "set" || word == "unset")
			words, r.plain = append(words, word), append(r.plain, true)
			r.at += n
		}
	}
	return words, line, nil
}

// isName reports whether all words of the last line, beginning with this one, are written like names. FortiOS puts
// each name in quotes, and none goes on over two lines. Numbers and empty values have no quotes. Anything else
// means that the file is damaged, and then nobody knows what the word is.
func (r *backupLines) isName(words []string, first int) bool {
	for i := first; i < len(words); i++ {
		if r.plain[i] && strings.Trim(words[i], "0123456789") != "" || strings.ContainsAny(words[i], "\r\n") {
			return false
		}
	}
	return true
}

func (r *backupLines) quoted() (string, bool) {
	var out []byte
	for i := r.at + 1; i < len(r.text); i++ {
		switch c := r.text[i]; c {
		case '"':
			r.at = i + 1
			return string(out), true
		case '\\':
			if i++; i == len(r.text) {
				return "", false
			}
			if r.text[i] == '\n' {
				r.line++
			}
			out = append(out, r.text[i])
		case '\n':
			r.line++
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return "", false
}

// fromBackup answers a question to the FortiGate from the file.
func (c *Client) fromBackup(path string) ([]byte, int) {
	if a, ok := c.backup[path]; ok {
		return a, http.StatusOK
	}
	return nil, http.StatusNotFound
}
