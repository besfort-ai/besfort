// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/secret"
)

// Rule is one rule, in the order in which the firewall looks at them.
type Rule struct {
	Place       int    `json:"place"`
	ID          string `json:"id,omitempty"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	// NotApplied means that its interface doesn't exist any more. OPNsense says so only for the new form.
	NotApplied bool   `json:"not_applied,omitempty"`
	Automatic  bool   `json:"automatic,omitempty"`
	OldForm    bool   `json:"old_form,omitempty"`
	Action     string `json:"action"`
	// Quick rules decide at once. Without it, a later rule that fits decides.
	Quick           bool     `json:"quick"`
	Interfaces      []string `json:"interfaces,omitempty"` // none means all of them
	AllBut          bool     `json:"all_interfaces_but_these,omitempty"`
	Direction       string   `json:"direction"`
	IPVersion       string   `json:"ip_version"`
	Protocol        string   `json:"protocol"`
	Sources         []string `json:"sources"`
	NotSources      bool     `json:"all_sources_but_these,omitempty"`
	SourcePort      string   `json:"source_port,omitempty"`
	Destinations    []string `json:"destinations"`
	NotDestinations bool     `json:"all_destinations_but_these,omitempty"`
	DestinationPort string   `json:"destination_port,omitempty"`
	Gateway         string   `json:"gateway,omitempty"`
	DivertTo        string   `json:"divert_to,omitempty"` // a program on the firewall gets the packets
	Schedule        string   `json:"schedule,omitempty"`
	Log             bool     `json:"log"`
	OtherLimits     []string `json:"other_limits,omitempty"`
	Packets         *int64   `json:"packets,omitempty"` // missing means not known
	Bytes           *int64   `json:"bytes,omitempty"`
	midway          bool     // it also takes TCP packets that don't begin a connection
	marks           bool     // it sets a tag, and another rule can ask for that
	forGroup        bool     // it stands among the rules for groups of interfaces
	receivedOn      []string // as OPNsense writes it
	ids             []string // of its interfaces, in the order of the names, and none in the old form
	rest            []string // settings that no check looks at, and that still say what happens to the traffic
	handling        handling
}

// row is a rule as OPNsense sends it. Rules in the old form and its own ones lack some fields.
type row struct {
	UUID            text  `json:"uuid"`
	Enabled         *flag `json:"enabled"`
	Legacy          flag  `json:"legacy"`
	Automatic       flag  `json:"is_automatic"`
	Order           text  `json:"sort_order"`
	Action          text  `json:"action"`
	Quick           *set  `json:"quick"`
	Floating        *text `json:"floating"` // only in the old form
	Interface       text  `json:"interface"`
	InterfaceNames  text  `json:"%interface"`
	InterfaceNot    set   `json:"interfacenot"`
	Direction       text  `json:"direction"`
	IPProtocol      text  `json:"ipprotocol"`
	Protocol        text  `json:"protocol"`
	SourceNet       text  `json:"source_net"`
	SourceNot       set   `json:"source_not"`
	SourcePort      text  `json:"source_port"`
	DestinationNet  text  `json:"destination_net"`
	DestinationNot  set   `json:"destination_not"`
	DestinationPort text  `json:"destination_port"`
	Gateway         text  `json:"gateway"`
	DivertTo        text  `json:"divert-to"`
	Schedule        text  `json:"sched"`
	Log             set   `json:"log"`
	Description     text  `json:"description"`

	ReceivedOn     text `json:"received-on"`
	ReceivedOnName text `json:"%received-on"`
	ReceivedOnNot  set  `json:"received-on-not"`
	ICMPType       text `json:"icmptype"`
	ICMP6Type      text `json:"icmp6type"`
	ICMP6TypeOwn   text `json:"icmp6-type"` // the spelling of OPNsense's own rules
	System         text `json:"os"`         // only in the old form
	Tag            text `json:"tag"`
	Tagged         text `json:"tagged"`
	TOS            text `json:"tos"`
	FlagsSet       text `json:"tcpflags1"`
	FlagsOf        text `json:"tcpflags2"`
	FlagsAny       set  `json:"tcpflags_any"`
	VLANPriority   text `json:"prio"`
	States         text `json:"statetype"`
	StatePolicy    text `json:"state-policy"`
	Overload       text `json:"overload"`
	Options        set  `json:"allowopts"`
	ReplyTo        text `json:"replyto"`
	ReplyToOwn     text `json:"reply-to"` // the spelling of the old form
	NoReplyTo      set  `json:"disablereplyto"`
	ScrubNoDF      text `json:"scrub_no_df"` // what the firewall changes in the packets, since OPNsense 27.1
	ScrubRandomID  text `json:"scrub_random_id"`
	ScrubMSS       text `json:"scrub_max_mss"`
	ScrubTTL       text `json:"scrub_min_ttl"`
	ScrubTOS       text `json:"scrub_set_tos"`
	MaxStates      text `json:"max"`
	MaxPerSource   text `json:"max-src-states"`
	MaxNodes       text `json:"max-src-nodes"`
	MaxConn        text `json:"max-src-conn"`
	MaxRate        text `json:"max-src-conn-rate"`
	MaxRateSeconds text `json:"max-src-conn-rates"`
	MaxPackets     text `json:"max-pkt-rate-number"`
	MaxPacketsTime text `json:"max-pkt-rate-seconds"`

	Packets *int64 `json:"packets"`
	Bytes   *int64 `json:"bytes"`

	handling
	younger     []string // fields that aren't there and that only a newer OPNsense sends
	noInterface bool     // the field isn't there, which is another thing than an empty one
}

// lacks looks for what limits a rule. All of this is there from OPNsense 26.7 on, the first version that the relay
// reads, and the rules in the old form always have their part of it (list_non_mvc_rules.php). What the switch in rules
// asks for has a text of its own. For the other settings of the old form nobody can tell a new name from one that was
// never set.
func (r *row) lacks(has sent) string {
	always := []string{"ipprotocol", "protocol", "source_port", "destination_port", "description"}
	if !bool(r.Legacy) {
		always = append(always, "interface", "interfacenot", "source_not", "destination_not", "gateway", "divert-to", "sched", "log", "icmptype", "icmp6type",
			"tag", "tagged", "tos", "tcpflags1", "tcpflags2", "tcpflags_any", "prio", "statetype", "state-policy", "overload", "allowopts", "replyto", "disablereplyto",
			"max", "max-src-states", "max-src-nodes", "max-src-conn", "max-src-conn-rate", "max-src-conn-rates")
		for _, two := range [][2]string{{"received-on", "received-on-not"}, {"max-pkt-rate-number", "max-pkt-rate-seconds"}} {
			if has.empty(two[0]) == "" || has.empty(two[1]) == "" {
				always = append(always, two[:]...)
			} else {
				r.younger = append(r.younger, two[0])
			}
		}
	} else if group, err := r.group(); err == nil && group >= 200000 && group < 500000 { // somebody made it
		if group >= 300000 { // a floating one can be for all interfaces
			always = append(always, "interface")
		}
		if r.SourceNet != "" {
			always = append(always, "source_not")
		}
		if r.DestinationNet != "" {
			always = append(always, "destination_not")
		}
	}
	r.noInterface = has.empty("interface") != ""
	return has.empty(always...)
}

// gone is the group in which OPNsense puts rules whose interface doesn't exist any more.
const gone = "600000"

// rules reads all rules, also OPNsense's own ones.
func (c *Client) rules(ctx context.Context) ([]Rule, error) {
	rows, err := list[row](ctx, c, rulesPath)
	if err != nil {
		return nil, err
	}
	all := make([]Rule, len(rows))
	own, quick, interfaces, floating := false, false, false, false
	var younger []string
	for i, r := range rows {
		if r.Legacy {
			quick, interfaces = quick || r.Quick != nil, interfaces || !r.noInterface
			floating = floating || r.noInterface && !r.own()
		}
		younger = append(younger, r.younger...)
		if r.Action == "" && bool(r.Legacy) {
			r.Action = "pass" // the rule for a port forward says nothing, and the firewall takes that for pass
		}
		own = own || r.own()
		missing := ""
		switch {
		case r.Enabled == nil:
			missing = "whether it is on"
		case r.Action == "":
			missing = "what it does"
		case r.Quick == nil && !bool(r.Legacy):
			missing = "whether it decides at once"
		case r.Direction == "":
			missing = "its direction"
		case r.Order == "":
			missing = "its place in the order"
		case r.SourceNet == "" && !bool(r.Automatic) || r.DestinationNet == "" && !bool(r.Automatic):
			missing = "where it is for"
		case ipVersion(r.IPProtocol) == "":
			missing = "for which version of IP it is"
		}
		if missing != "" {
			return nil, c.failed(rulesPath, fmt.Errorf("%w: rule %d does not say %s", ErrIncomplete, i+1, missing))
		}
		all[i] = r.rule(i + 1)
	}
	if !own { // there is always one, and the rules in the old form come from the same place
		return nil, c.failed(rulesPath, fmt.Errorf("%w: the rules that OPNsense makes itself are missing, and so are those in the old form. That also happens when the firewall is switched off in its settings", ErrIncomplete))
	}
	// Its last rule, which blocks the rest, always says that it doesn't decide at once. And without the field in any rule,
	// nobody knows whether a floating one is for all interfaces.
	if !quick || floating && !interfaces {
		return nil, c.failed(rulesPath, fmt.Errorf("%w: no rule in the old form says whether it decides at once, or none says its interface", ErrIncomplete))
	}
	if err := c.shouldSend(ctx, rulesPath, younger); err != nil {
		return nil, err
	}
	return all, nil
}

// ipVersion is empty for a word that the relay doesn't know. The old form has the words for people.
func ipVersion(t text) string {
	switch strings.ToLower(string(t)) {
	case "", "inet46", "any", "ipv4+ipv6":
		return "4 and 6"
	case "inet", "ipv4":
		return "4"
	case "inet6", "ipv6":
		return "6"
	}
	return ""
}

// but reports whether these are left out. OPNsense pays no attention to "not" in front of any.
func but[F ~bool](not F, these []string) bool { return bool(not) && !slices.Contains(these, "any") }

func (r *row) rule(place int) Rule {
	out := Rule{
		Place: place, ID: string(r.UUID), Description: string(r.Description), Enabled: bool(*r.Enabled),
		NotApplied: strings.HasPrefix(string(r.Order), gone+"."),
		Automatic:  r.own(), OldForm: bool(r.Legacy) && !r.own(),
		Action: word(r.Action, "pass", "block", "reject", onlyMatches), Quick: r.quick(),
		Interfaces: split(r.InterfaceNames), AllBut: bool(r.InterfaceNot),
		Direction: word(r.Direction, "in", "out", "any"), IPVersion: ipVersion(r.IPProtocol), Protocol: orAny(r.Protocol),
		Sources: orAnywhere(r.SourceNet), SourcePort: string(r.SourcePort),
		Destinations: orAnywhere(r.DestinationNet), DestinationPort: string(r.DestinationPort),
		Gateway: string(r.Gateway), DivertTo: string(r.DivertTo), Schedule: string(r.Schedule), Log: bool(r.Log), Packets: r.Packets, Bytes: r.Bytes,
	}
	out.NotSources, out.NotDestinations = but(r.SourceNot, out.Sources), but(r.DestinationNot, out.Destinations)
	if out.Interfaces == nil {
		out.Interfaces = split(r.Interface) // the old form has the names there
	} else {
		out.ids = split(r.Interface)
	}
	out.OtherLimits, out.midway, out.marks = r.limits(), r.midway(), r.Tag != ""
	out.receivedOn, out.rest, out.handling = split(cmp.Or(r.ReceivedOnName, r.ReceivedOn)), r.rest(), r.handling
	group, err := r.group()
	out.forGroup = err == nil && group >= 300000 && group < 400000
	return out
}

// rest is what OPNsense does with the traffic beside all that the checks look at. "keep" is what it does without a word.
func (r *row) rest() []string {
	states := string(r.States)
	if states == "keep" {
		states = ""
	}
	all := []string{"tag " + string(r.Tag), "states " + states, "bound " + string(r.StatePolicy), "too many go to " + string(r.Overload),
		fmt.Sprint("IP options ", bool(r.Options)), "answers to " + string(cmp.Or(r.ReplyTo, r.ReplyToOwn)), fmt.Sprint("answers by the routes ", bool(r.NoReplyTo))}
	// Only OPNsense 27.1 and newer has these, so they are named only when somebody set them.
	for _, one := range []struct{ name, value string }{{"no DF", string(r.ScrubNoDF)}, {"random ID", string(r.ScrubRandomID)}, {"MSS", string(r.ScrubMSS)}, {"TTL", string(r.ScrubTTL)}, {"TOS", string(r.ScrubTOS)}} {
		if one.value != "" && one.value != "0" {
			all = append(all, "writes "+one.name+" "+one.value)
		}
	}
	return all
}

// midway reports whether a rule that lets traffic through also takes TCP packets in the middle of a
// connection. Usually it takes only the first one, and the firewall remembers the connection.
func (r *row) midway() bool {
	protocol := strings.ToLower(string(r.Protocol))
	if !strings.EqualFold(string(r.Action), "pass") || protocol != "" && protocol != "any" && !strings.Contains(protocol, "tcp") {
		return false
	}
	first := strings.EqualFold(string(r.FlagsSet), "syn") && slices.Contains([]string{"", "syn,ack", "ack,syn"}, strings.ToLower(string(r.FlagsOf)))
	return r.States == "none" || protocol == "tcp" && (bool(r.FlagsAny) || r.FlagsOf != "" && !first)
}

// limits is what else has to fit. What the firewall itself pays no attention to is left out.
func (r *row) limits() (all []string) {
	add := func(what string, value text) {
		if value != "" {
			all = append(all, what+" "+string(value))
		}
	}
	both := func(form string, a, b text) {
		if a != "" && b != "" {
			all = append(all, fmt.Sprintf(form, a, b))
		}
	}
	from := "received on"
	if r.ReceivedOnNot {
		from = "not received on"
	}
	if r.ReceivedOnName != "" {
		r.ReceivedOn = r.ReceivedOnName
	}
	add(from, text(strings.Join(sorted(split(r.ReceivedOn)), ", ")))
	add(strings.TrimSpace(icmpType), r.ICMPType)
	add(strings.TrimSpace(icmp6Type), r.ICMP6Type)
	add(strings.TrimSpace(icmp6Type), r.ICMP6TypeOwn)
	add("sent by", r.System)
	add("tagged", r.Tagged)
	add("TOS", r.TOS)
	if r.FlagsOf != "" && !bool(r.FlagsAny) && strings.EqualFold(string(r.Protocol), "tcp") {
		all = append(all, fmt.Sprintf("TCP flags %s out of %s", cmp.Or(r.FlagsSet, "none"), r.FlagsOf))
	}
	if !bool(r.Legacy) { // there it is the place in the order
		add("priority", r.VLANPriority)
	}
	both("at most %s packets in %s seconds", r.MaxPackets, r.MaxPacketsTime)
	if r.States == "" || r.States == "none" || !strings.EqualFold(string(r.Action), "pass") {
		return all // the rest is about states
	}
	add("at most this many states", r.MaxStates)
	add("at most this many states for each source", r.MaxPerSource)
	add("at most this many sources", r.MaxNodes)
	add("at most this many connections for each source", r.MaxConn)
	both("at most %s new connections in %s seconds for each source", r.MaxRate, r.MaxRateSeconds)
	return all
}

// group is the number of the part of the list in which the rule stands: rules for several interfaces from
// 200000 on, for groups of them from 300000 on, for one from 400000 on.
func (r *row) group() (int, error) {
	place, _, _ := strings.Cut(string(r.Order), ".")
	return strconv.Atoi(place)
}

// own says whether OPNsense made the rule itself. OPNsense calls every rule in the old form automatic
// that has no time of its last change, also one that an administrator made. But its own ones stand
// before the floating rules or after those of the interfaces.
func (r *row) own() bool {
	group, err := r.group()
	return bool(r.Automatic) && (err != nil || group < 200000 || group >= 500000)
}

// quick says whether the rule decides at once. When a rule in the old form doesn't say it, OPNsense
// takes yes, except for floating rules.
func (r *row) quick() bool {
	if r.Quick != nil {
		return bool(*r.Quick)
	}
	group, _ := r.group()
	return r.Floating == nil && (group < 200000 || group >= 300000) // the floating ones have a place of their own
}

// word is one of the words that OPNsense has for something. The old form begins some with a capital.
// Everything else stays as it is, so that the check for secrets sees it unchanged.
func word(t text, known ...string) string {
	if w := strings.ToLower(string(t)); slices.Contains(known, w) {
		return w
	}
	return string(t)
}

func orAny(t text) string {
	if t == "" {
		return "any"
	}
	return string(t)
}

func orAnywhere(t text) []string {
	if all := split(t); all != nil {
		return all
	}
	return []string{"any"}
}

// split takes a list of names apart.
func split(t text) []string { return entries(t, ",") }

// entries takes a list apart. A key on several lines stays in one piece, so that the check for
// secrets knows it, also when its first line is written in a coded form that only that check reads.
func entries(t text, signs string) []string {
	if strings.Contains(string(t), "-----BEGIN") || secret.PrivateKey(string(t)) {
		return []string{string(t)}
	}
	var out []string
	for part := range strings.FieldsFuncSeq(string(t), func(r rune) bool { return strings.ContainsRune(signs, r) }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// set is a setting that counts as on when there is anything in it but a zero, as in OPNsense itself.
// Rules that nobody has saved for years can have "yes" in it.
type set bool

func (s *set) UnmarshalJSON(b []byte) error {
	if string(b) != "[]" && (b[0] == '[' || b[0] == '{') {
		return errors.New("neither yes nor no")
	}
	*s = set(!slices.Contains([]string{"", "0", "false", "null", "[]"}, strings.Trim(string(b), `"`)))
	return nil
}

// onlyOn leaves out the rules that can't be for traffic on this interface. OPNsense doesn't say here
// which interfaces are in a group, so rules for a group stay, and the note says so. It counts
// OPNsense's own rules only when they are asked for.
func (c *Client) onlyOn(ctx context.Context, all []Rule, name string, automatic bool) (kept []Rule, note string, err error) {
	if name == "" {
		return all, "", nil
	}
	networks, err := c.networks(ctx)
	if err != nil {
		return nil, "", err
	}
	t := newTranslator(networks, nil)
	var at []*Network // two can have the same name
	names := []string{}
	for i := range t.networks {
		n := &t.networks[i]
		// One with a hidden name can't be asked for: the answer would tell whether a guess is right.
		if _, hidden := guard.Text(ctx, n.Name); hidden == "" {
			if names = append(names, n.Name); strings.EqualFold(n.Name, name) {
				at = append(at, n)
			}
		}
	}
	if at == nil {
		kind := vpnNamed(name)
		if kind == nil {
			return nil, "", fmt.Errorf("no interface has this name; there are: %s; %s", strings.Join(names, ", "), forVPN)
		}
		at = []*Network{kind.all()}
	}
	groups, related := 0, 0
	for _, r := range all {
		in := rules.No
		for _, n := range at {
			in = max(in, t.on(r.Interfaces, r.ids, false, n))
		}
		switch {
		case len(r.Interfaces) == 0:
		case in == rules.CantTell && !r.NotApplied:
			if r.Automatic && !automatic {
				break // it isn't shown
			}
			if t.on(r.Interfaces, r.ids, false, &Network{}) == rules.CantTell { // the same for every interface: a group
				groups++
			} else {
				related++
			}
		case (in == rules.Yes) == r.AllBut:
			continue
		}
		kept = append(kept, r)
	}
	var said []string
	if groups > 0 {
		said = append(said, fmt.Sprintf("Rules in this list for a group of interfaces, or for one that OPNsense does not list now: %d. OPNsense does not say here which interfaces are in a group, so these may not be for this one.", groups))
	}
	if related > 0 {
		said = append(said, fmt.Sprintf("Rules in this list for an interface that belongs together with this one, as in a VPN or a bridge: %d. They may not be for this one.", related))
	}
	said = append(said, at[0].settings()...)
	note = strings.Join(append(said, at[0].asked("interface", name)...), " ")
	return kept, note, nil
}
