// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// Names of FortiOS's own services that should never be open to the whole internet. rules.RiskyPorts has
// their ports, whatever a service on the FortiGate is called.
var riskyInbound = map[string]bool{
	"ALL": true, "RDP": true, "SMB": true, "SAMBA": true, "TELNET": true, "FTP": true,
	"SNMP": true, "MS-SQL": true, "MYSQL": true, "VNC": true, "SSH": true, "LDAP": true,
	"NetBIOS": true, "NETBIOS": true, "WINS": true, "TFTP": true, "ALL_TCP": true, "ALL_UDP": true,
}

// opened is what a service lets in that should not be open to the internet: the risky services in
// it, by name, and their ports. When nobody can tell all of it, sure is false. somewhere are the
// risky services that are open to certain destinations only.
type opened struct {
	risky     []string
	ports     openPorts
	somewhere []somewhere
	sure      bool

	tcp, udp []portRange // the ports that are open to every destination, from every port
}

// portRange is a range of ports, with its first and its last one.
type portRange struct{ from, to int }

var everyPort = []portRange{{1, 65535}}

// join sorts ranges and joins those that touch.
func join(all []portRange) (out []portRange) {
	slices.SortFunc(all, func(a, b portRange) int { return a.from - b.from })
	for _, r := range all {
		if last := len(out) - 1; last >= 0 && r.from <= out[last].to+1 {
			out[last].to = max(out[last].to, r.to)
		} else {
			out = append(out, r)
		}
	}
	return out
}

// every reports whether the services open every port together: all of TCP and all of UDP, or every
// protocol. What nobody can read, and what is limited in any way, doesn't count.
func (o openedBy) every(names []string) bool {
	var tcp, udp []portRange
	for _, n := range names {
		s := o.of(n)
		if s.ports&otherProtocols != 0 {
			return true
		}
		tcp, udp = append(tcp, s.tcp...), append(udp, s.udp...)
	}
	all := func(ranges []portRange) bool {
		joined := join(ranges)
		return len(joined) == 1 && joined[0].from <= 1 && joined[0].to >= 65535
	}
	return all(tcp) && all(udp)
}

// somewhere is a risky service, and the first service that opens it to certain destinations only.
// Only the first, because a group can have thousands of them. others says that there are more.
type somewhere struct {
	risky, by string
	others    bool
}

// to is what is open for sure in a policy. A service that is only for certain destinations is, when
// the policy is for all of them. Otherwise nobody knows here whether it leads to any of its own.
func (o opened) to(everywhere bool) opened {
	switch {
	case len(o.somewhere) == 0:
		return o
	case !everywhere:
		return opened{risky: o.risky}
	}
	out := opened{risky: slices.Clone(o.risky), somewhere: o.somewhere, sure: o.sure}
	for _, s := range o.somewhere {
		out.risky = with(out.risky, []string{s.risky})
	}
	return out
}

// also adds what other services open to certain destinations.
func also(list, more []somewhere) []somewhere {
	for _, m := range more {
		i := slices.IndexFunc(list, func(s somewhere) bool { return s.risky == m.risky })
		if i < 0 {
			list = append(list, m)
		} else if list[i].by != m.by || m.others {
			list[i].others = true
		}
	}
	return list
}

// openPorts are the entries of rules.RiskyPorts that are open, one bit for each. One more bit stands for
// all other protocols, which only the service ALL opens.
type openPorts uint64

const otherProtocols openPorts = 1 << 63

// portsOf are the ports that belong to the name of a risky service.
func portsOf(name string) (out openPorts) {
	switch name {
	case "ALL":
		return portsOf("ALL_TCP") | portsOf("ALL_UDP") | otherProtocols
	case "NETBIOS":
		name = "NetBIOS"
	}
	for i, p := range rules.RiskyPorts {
		if p.Name == name || "ALL_"+p.Protocol == name || name == "SAMBA" && p.Protocol == "TCP" && p.Port == 139 {
			out |= 1 << i
		}
	}
	return out
}

// openAnyway reports whether a risky service is open without a limit, too. For a single service one
// of its ports is enough. ALL_TCP and ALL_UDP count as open when each of their risky ports is.
func openAnyway(risky string, open openPorts) bool {
	switch own := portsOf(risky); risky {
	case "ALL":
		return open&otherProtocols != 0
	case "ALL_TCP", "ALL_UDP":
		return open&own == own
	default:
		return open&own != 0
	}
}

// onlyFor says for a sentence which risky services are open to certain destinations only, and to
// which. open are the ports without a limit in the same policy.
func (o openedBy) onlyFor(limited []somewhere, open openPorts) string {
	var out []string
	for _, l := range limited {
		if openAnyway(l.risky, open) {
			continue
		}
		s := l.risky
		if l.by != l.risky {
			s += " in " + checks.Name(l.by)
		}
		s += " (" + strings.Join(checks.Names(o.services[l.by].OnlyTo), ", ") + ")"
		if l.others {
			s += " and in other services"
		}
		out = append(out, s)
	}
	if out == nil {
		return ""
	}
	return " Only for certain destinations: " + strings.Join(out, ", ") + "."
}

// with adds the names that aren't in the list yet.
func with(list, names []string) []string {
	for _, n := range names {
		if !slices.Contains(list, n) {
			list = append(list, n)
		}
	}
	return list
}

// openedBy works out each service once, also when many groups share it.
type openedBy struct {
	services map[string]Service
	known    map[string]opened
}

func (o openedBy) of(name string) opened {
	if r, ok := o.known[name]; ok {
		return r
	}
	if s, read := o.services[name]; riskyInbound[name] && s.Kind != "group" && len(s.OnlyTo) == 0 && !s.ByApp {
		// The name counts, and what somebody added to the service.
		own := opened{risky: []string{name}, ports: portsOf(name), sure: true}
		if read {
			r := o.workOut(name)
			for _, risky := range r.risky {
				if portsOf(risky)&r.ports&^own.ports != 0 {
					own.risky = with(own.risky, []string{risky})
				}
			}
			own.ports |= r.ports
			own.sure = r.sure
			own.tcp, own.udp = r.tcp, r.udp
		}
		o.known[name] = own
		return own
	}
	o.known[name] = opened{} // for a group inside itself: nobody can tell
	r := o.workOut(name)
	if len(o.services[name].OnlyTo) > 0 {
		limited := opened{sure: r.sure}
		for _, risky := range r.risky {
			limited.somewhere = append(limited.somewhere, somewhere{risky: risky, by: name})
		}
		r = limited
	}
	o.known[name] = r
	return r
}

// carries says whether a service opens a TCP or UDP port to everybody, from which somebody could
// attack a server. The two ports of IPsec don't count, because IPS finds little there. everywhere
// says that the policy is for every destination. known holds what was found so far.
func (o openedBy) carries(name string, everywhere bool, known map[string]answer) answer {
	if a, ok := known[name]; ok {
		return a
	}
	known[name] = cantTell // for a group inside itself
	a := o.carriesNow(name, everywhere, known)
	known[name] = a
	return a
}

func (o openedBy) carriesNow(name string, everywhere bool, known map[string]answer) answer {
	s, ok := o.services[name]
	switch {
	case !ok && (riskyInbound[name] || attackable[name]):
		return yes // FortiOS has these itself
	case !ok && harmless[name]:
		return no
	case !ok, s.ByApp:
		return cantTell
	}
	result := no
	if len(s.NotSent) > 0 && !strings.HasPrefix(s.Protocol, "ICMP") {
		result = cantTell
	}
	switch {
	case s.Kind == "group":
		for _, m := range s.Members {
			result = max(result, o.carries(m, everywhere, known))
		}
	case s.Protocol == "IP":
		if s.Number == nil {
			result = cantTell
		} else if n := *s.Number; n == 0 || n == 6 || n == 17 {
			result = yes
		} else if !slices.Contains([]int64{1, 50, 51, 58}, n) { // ping and the parts of IPsec
			result = max(result, cantTell)
		}
	case strings.HasPrefix(s.Protocol, "ICMP"):
	case strings.HasPrefix(s.Protocol, "TCP"):
		for _, part := range strings.Fields(s.TCP) {
			if _, to, ok := ports(part); !ok {
				result = max(result, cantTell)
			} else if to > 0 { // port 0 alone stands for none, as in the service NONE of FortiOS
				result = yes
			}
		}
		for _, part := range strings.Fields(s.UDP) {
			if from, to, ok := ports(part); !ok {
				result = max(result, cantTell)
			} else if to > 0 && (from != to || from != 500 && from != 4500) {
				result = yes
			}
		}
		if s.SCTP != "" || s.UDPLite != "" { // rare, and the relay doesn't know what answers there
			result = max(result, cantTell)
		}
	default: // for the web proxy
		result = cantTell
	}
	if len(s.OnlyTo) > 0 && !everywhere {
		result = min(result, cantTell) // nobody knows whether the policy leads to any of them
	}
	return result
}

// parts are the ports of a service: those that are open to every destination from every port, those that are only for
// some ports of the sender, and those for certain destinations. unread says that nobody can tell all of them.
type parts struct {
	free, rest []rules.Ports
	only       []onlyThere
	unread     bool
}

// onlyThere is a service that is only for certain destinations.
type onlyThere struct {
	name  string
	to    []string
	ports []rules.Ports
}

// at are all of the ports.
func (p parts) at() []rules.Ports {
	all := slices.Concat(p.free, p.rest)
	for _, o := range p.only {
		all = append(all, o.ports...)
	}
	return all
}

// partsOf looks into a service, also through groups. seen are those it already looked at.
func (o openedBy) partsOf(name string, seen map[string]bool) (out parts) {
	if seen[name] {
		return out
	}
	seen[name] = true
	tcp, udp := rules.Ports{From: 0, To: 65535}, rules.Ports{From: rules.UDP, To: rules.UDP + 65535}
	s, ok := o.services[name]
	out.unread = !ok && name != "ALL" && name != "ALL_TCP" && name != "ALL_UDP" || s.ByApp || s.Protocol == "IP" && s.Number == nil || len(s.NotSent) > 0 && !strings.HasPrefix(s.Protocol, "ICMP")
	switch {
	case name == "ALL" && !ok, s.Protocol == "IP" && s.Number != nil && *s.Number == 0:
		out.free = rules.EveryPort
	case name == "ALL_TCP" && !ok, s.Protocol == "IP" && s.Number != nil && *s.Number == 6:
		out.free = []rules.Ports{tcp}
	case name == "ALL_UDP" && !ok, s.Protocol == "IP" && s.Number != nil && *s.Number == 17:
		out.free = []rules.Ports{udp}
	case !ok || s.ByApp:
	case s.Kind == "group":
		for _, m := range s.Members {
			p := o.partsOf(m, seen)
			out = parts{append(out.free, p.free...), append(out.rest, p.rest...), append(out.only, p.only...), out.unread || p.unread}
		}
	case strings.HasPrefix(s.Protocol, "TCP"):
		for i, text := range []string{s.TCP, s.UDP} {
			for _, part := range strings.Fields(text) {
				from, to, ok := ports(part)
				_, source, limited := strings.Cut(part, ":")
				switch one := (rules.Ports{From: from + i*rules.UDP, To: to + i*rules.UDP}); {
				case !ok:
					out.unread = true
				case limited && source != "1-65535" && source != "0-65535":
					out.rest = append(out.rest, one)
				default:
					out.free = append(out.free, one)
				}
			}
		}
	case s.Protocol != "IP" && !strings.HasPrefix(s.Protocol, "ICMP"): // for the web proxy
		out.unread = true
	}
	if len(s.OnlyTo) > 0 {
		out = parts{only: []onlyThere{{name, s.OnlyTo, slices.Concat(out.free, out.rest)}}, unread: out.unread}
	}
	return out
}

// attackable and harmless are services of FortiOS, for when the list of them can't be read.
var (
	attackable = map[string]bool{"HTTP": true, "HTTPS": true, "SMTP": true, "SMTPS": true, "IMAP": true, "IMAPS": true, "POP3": true, "POP3S": true, "DNS": true}
	harmless   = map[string]bool{"PING": true, "PING6": true, "ALL_ICMP": true, "ALL_ICMP6": true, "IKE": true, "ESP": true, "AH": true, "NONE": true}
)

func (o openedBy) workOut(name string) (out opened) {
	s, ok := o.services[name]
	if !ok {
		return opened{}
	}
	out.sure = len(s.NotSent) == 0
	switch {
	case s.ByApp: // the relay doesn't know the applications
		return opened{}
	case s.Kind == "group":
		for _, m := range s.Members {
			r := o.of(m)
			out.risky, out.somewhere = with(out.risky, r.risky), also(out.somewhere, r.somewhere)
			out.ports |= r.ports
			out.sure = out.sure && r.sure
			out.tcp, out.udp = append(out.tcp, r.tcp...), append(out.udp, r.udp...)
		}
		out.tcp, out.udp = join(out.tcp), join(out.udp)
	case s.Protocol == "IP":
		if s.Number == nil {
			return opened{}
		}
		if n, ok := map[int64]string{0: "ALL", 6: "ALL_TCP", 17: "ALL_UDP"}[*s.Number]; ok {
			out.risky, out.ports = []string{n}, portsOf(n)
			switch n {
			case "ALL_TCP":
				out.tcp = everyPort
			case "ALL_UDP":
				out.udp = everyPort
			}
		}
	case strings.HasPrefix(s.Protocol, "ICMP"):
	case strings.HasPrefix(s.Protocol, "TCP"):
		for _, x := range [][2]string{{"TCP", s.TCP}, {"UDP", s.UDP}} {
			for _, part := range strings.Fields(x[1]) {
				from, to, ok := ports(part)
				if !ok {
					out.sure = false
					continue
				}
				if _, source, limited := strings.Cut(part, ":"); !limited || source == "1-65535" || source == "0-65535" {
					if x[0] == "TCP" {
						out.tcp = append(out.tcp, portRange{from, to})
					} else {
						out.udp = append(out.udp, portRange{from, to})
					}
				}
				for i, r := range rules.RiskyPorts {
					if r.Protocol == x[0] && from <= r.Port && r.Port <= to {
						out.risky = with(out.risky, []string{r.Name})
						out.ports |= 1 << i
					}
				}
			}
		}
	default: // for the web proxy
		return opened{}
	}
	return out
}

// ports reads "3389", "3380-3400" or "3389:1024-65535", where the part behind the colon is
// where the traffic comes from.
func ports(s string) (from, to int, ok bool) {
	s, _, _ = strings.Cut(s, ":")
	low, high, ranged := strings.Cut(s, "-")
	from, err := strconv.Atoi(low)
	if err != nil {
		return 0, 0, false
	}
	if !ranged {
		return from, from, true
	}
	to, err = strconv.Atoi(high)
	return from, to, err == nil && from <= to
}

// described is a service with what is risky in it, for a sentence.
func described(name string, risky []string) string {
	if slices.Equal(risky, []string{name}) {
		return name
	}
	return fmt.Sprintf("%s (%s)", checks.Name(name), strings.Join(risky, ", "))
}
