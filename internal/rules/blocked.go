// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

// Ports are the ports from one to another, all on one line: those of TCP, and those of UDP from UDP on.
type Ports struct{ From, To int }

// UDP is where the ports of UDP begin.
const UDP = 1 << 16

// EveryPort are all ports of TCP and UDP.
var EveryPort = []Ports{{0, UDP + 65535}}

func (p Ports) String() string {
	name := "TCP"
	if p.From >= UDP {
		name, p = "UDP", Ports{p.From - UDP, p.To - UDP}
	}
	if p.From == p.To {
		return fmt.Sprint(name, " ", p.From)
	}
	return fmt.Sprintf("%s %d-%d", name, p.From, p.To)
}

// PortsWithout are the ports of all that aren't in others.
func PortsWithout(all, others []Ports) []Ports {
	for _, o := range others {
		var left []Ports
		for _, p := range all {
			if o.To < p.From || p.To < o.From {
				left = append(left, p)
				continue
			}
			if p.From < o.From {
				left = append(left, Ports{p.From, o.From - 1})
			}
			if o.To < p.To {
				left = append(left, Ports{o.To + 1, p.To})
			}
		}
		all = left
	}
	return all
}

// Everywhere is every address of one IP version.
func Everywhere(six bool) Range {
	if six {
		return PrefixRange(netip.MustParsePrefix("::/0"))
	}
	return PrefixRange(netip.MustParsePrefix("0.0.0.0/0"))
}

// Extent is which addresses a list holds, as far as anybody can tell.
type Extent struct {
	Sure   []Range
	Most   []Range         // those that it may hold as well
	Any    bool            // it may hold every address
	Few    bool            // it also holds some that nobody can name here, such as those of a DNS name
	Places []string        // the countries in it
	Names  map[string]bool // the objects in it
}

// But is everything that isn't in e.
func (e Extent) But(six bool) Extent {
	if e.Any || e.Few || len(e.Places) > 0 {
		return Extent{Any: true}
	}
	return Extent{Sure: without(Everywhere(six), slices.Concat(e.Sure, e.Most)), Most: without(Everywhere(six), e.Sure)}
}

// without is what is left of a range.
func without(all Range, taken []Range) (left []Range) {
	from := all.From
	for _, r := range Merged(taken) {
		if all.To.Less(r.From) {
			break
		}
		if from.Less(r.From) {
			left = append(left, Range{from, r.From.Prev()})
		}
		if !r.To.Less(from) {
			from = r.To.Next()
		}
		if !from.IsValid() || all.To.Less(from) {
			return left
		}
	}
	return append(left, Range{from, all.To})
}

// Block is an earlier rule that keeps traffic out, or may do so.
type Block struct {
	Sure     bool      // it does, always and for everybody in it
	From, To [2]Extent // for IPv4 and IPv6
	// Ports are those that it surely has, and MostPorts all that it may have. Services has its services by name.
	Ports, MostPorts []Ports
	Services         map[string]bool
	// In and Out say whether it is for an interface.
	In, Out func(name string) Answer

	everybody [2]bool // it may be for everybody
}

// Target is what a rule opens to everybody on the internet: some machines, and some ports there.
type Target struct {
	Name       string
	To         []Range
	Hidden     bool // the name also stands for addresses that nobody can name here
	Everything bool // it is not one machine or several, but all that is there
	Service    string
	Ports      []Ports // none when nobody can tell which ports the service has
	In, Out    []string
}

// Left is what earlier rules leave of a target.
type Left struct {
	// Open is No when nothing is left, and CantTell when nobody can tell whether everybody still gets through.
	Open  Answer
	Ports []Ports // those that everybody gets through to for sure
	Part  bool    // not to all of the machines, or not to each of them on all of these ports
	Doubt bool    // something else may be open as well
}

// Blocks are the earlier rules.
type Blocks struct {
	Limit int // after so many steps nobody can tell any more. Zero means the usual limit
	steps *int
	all   []Block
}

// maxSteps takes a few seconds at most.
const maxSteps = 50_000_000

// Add takes the next rule that keeps traffic out.
func (b *Blocks) Add(one Block) {
	for v, from := range one.From {
		one.everybody[v] = from.Any || Size(slices.Concat(from.Sure, from.Most), v == 1) >= Many(v == 1)
	}
	b.all = append(b.all, one)
}

// Copy has the same rules, and takes further ones on its own. The steps of both count together.
func (b *Blocks) Copy() *Blocks {
	b.used()
	return &Blocks{Limit: b.Limit, steps: b.steps, all: slices.Clip(b.all)}
}

// over counts a step, and says whether that was too many.
func (b *Blocks) over() bool {
	b.used()
	*b.steps++
	return b.used()
}

func (b *Blocks) used() bool {
	if b.steps == nil {
		b.steps = new(int)
	}
	return *b.steps > cmp.Or(b.Limit, maxSteps)
}

// Sources that together have so many countries may be nearly everybody. There are about 250.
const manyPlaces = 100

type box struct {
	from, to Range
	ports    Ports
}

// taken is what one block can take of a target.
type taken struct {
	*Block
	sure, most           []Range
	surePorts, mostPorts []Ports
	aside                bool // it takes a few machines of all that are there, and nobody knows which
}

// Leave says what the blocks leave of the target, in IPv4 or with six in IPv6.
func (b *Blocks) Leave(t Target, six bool) Left {
	v, hidden := 0, Range{netip.IPv6Unspecified(), netip.IPv6Unspecified()} // an address of the other kind is in no other range
	if six {
		v, hidden = 1, Range{netip.IPv4Unspecified(), netip.IPv4Unspecified()}
	}
	left := Left{Open: Yes, Ports: t.Ports}
	if left.Ports == nil {
		left.Ports = EveryPort
	}
	to, whole := Merged(t.To), []box{}
	if t.Hidden {
		to = append(to, hidden)
	}
	for _, r := range to {
		for _, p := range left.Ports {
			whole = append(whole, box{Everywhere(six), r, p})
		}
	}
	parts := b.about(t, whole, hidden, v)
	if b.used() {
		return Left{Open: CantTell}
	}
	parts = slices.DeleteFunc(parts, func(p taken) bool { left.Part = left.Part || p.aside; return p.aside })
	if len(parts) == 0 {
		return left
	}

	type rest struct{ perhaps, surely []box } // what may be left, and what surely is
	known := map[string]rest{}                // often the same blocks are for several interfaces
	var perhaps, surely []box
	var behind [][]box // what is surely left behind each interface
	for _, out := range t.Out {
		var here []box
		for _, in := range t.In {
			var key []byte
			for _, p := range parts {
				key = strconv.AppendInt(strconv.AppendInt(key, int64(p.In(in)), 10), int64(p.Out(out)), 10)
			}
			one, again := known[string(key)]
			if !again {
				one = rest{whole, whole}
				for _, p := range parts {
					if !p.Sure || min(p.In(in), p.Out(out)) != Yes {
						continue
					}
					one.perhaps, _ = b.cut(one.perhaps, p.From[v].Sure, p.sure, p.surePorts)
					if EveryAddress(p.From[v].Sure) {
						one.surely, _ = b.cut(one.surely, p.From[v].Sure, p.sure, p.surePorts)
					}
				}
				for _, p := range parts {
					// Nobody knows here behind which interface a machine is.
					if p.In(in) != No && (p.Out(out) != No || !t.Everything && isFor(p.Out, t.Out)) {
						var hit bool
						one.surely, hit = b.cut(one.surely, []Range{Everywhere(six)}, p.most, p.mostPorts)
						left.Doubt = left.Doubt || hit
					}
				}
				known[string(key)] = one
			}
			perhaps, here = append(perhaps, one.perhaps...), append(here, one.surely...)
		}
		surely, behind = append(surely, here...), append(behind, here)
	}
	switch {
	case b.used():
		return Left{Open: CantTell}
	case len(perhaps) == 0:
		return Left{Open: No}
	case len(surely) == 0 || t.Ports == nil && left.Doubt:
		return Left{Open: CantTell}
	}
	left.Ports = portsOf(surely)
	if !t.Everything {
		behind = [][]box{surely}
	}
	for _, here := range behind {
		for _, r := range to { // all of the ports have to be left on all of it
			mine := slices.DeleteFunc(slices.Clone(here), func(x box) bool { return x.to != r })
			left.Part = left.Part || !slices.Equal(portsOf(mine), left.Ports)
		}
	}
	return left
}

// about are the blocks that can take something of the target away from everybody. hidden stands for the addresses of the
// target that nobody knows.
func (b *Blocks) about(t Target, whole []box, hidden Range, v int) (parts []taken) {
	var some []Range // the sources of those that are for some only
	places, six := map[string]bool{}, v == 1
	private := !slices.ContainsFunc(t.To, func(r Range) bool { return !r.From.IsPrivate() || !r.To.IsPrivate() })
	for i := range b.all {
		one := taken{Block: &b.all[i], surePorts: b.all[i].Ports, mostPorts: b.all[i].MostPorts}
		from, to := one.From[v], one.To[v]
		if b.over() || len(from.Sure)+len(from.Most)+len(from.Places) == 0 && !from.Any || !isFor(one.In, t.In) || !isFor(one.Out, t.Out) {
			continue
		}
		one.sure, one.most = to.Sure, slices.Concat(to.Sure, to.Most)
		if to.Any || !t.Everything && (to.Few || len(to.Places) > 0 && !private) {
			one.most = []Range{Everywhere(six)}
		}
		if t.Hidden {
			if EveryAddress(to.Sure) || to.Names[t.Name] {
				one.sure = append(slices.Clone(one.sure), hidden)
			}
			if len(one.most) > 0 || to.Names[t.Name] {
				one.most = append(one.most, hidden)
			}
		}
		if one.Services[t.Service] {
			one.surePorts, one.mostPorts = EveryPort, EveryPort
		} else if t.Ports == nil && len(one.mostPorts) > 0 {
			one.mostPorts = EveryPort
		}
		if t.Everything && len(one.most) == 0 && (to.Few || len(to.Places) > 0) {
			one.aside, one.most = true, []Range{Everywhere(six)}
		}
		if !b.meet(whole, one.most, one.mostPorts) {
			continue
		}
		if !one.everybody[v] {
			some = append(some, slices.Concat(from.Sure, from.Most)...)
			for _, p := range from.Places {
				places[p] = true
			}
		}
		parts = append(parts, one)
	}
	if Size(some, six) >= Many(six) || len(places) >= manyPlaces {
		return parts
	}
	return slices.DeleteFunc(parts, func(p taken) bool { return !p.everybody[v] })
}

// isFor reports whether a rule can be for one of the interfaces.
func isFor(is func(string) Answer, names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return is(n) != No })
}

// portsOf are the ports of the boxes.
func portsOf(all []box) []Ports {
	out := make([]Ports, len(all))
	for i, x := range all {
		out[i] = x.ports
	}
	return MergedPorts(out)
}

// MergedPorts returns the same ports in order, and as few ranges as possible.
func MergedPorts(all []Ports) (out []Ports) {
	all = slices.Clone(all)
	slices.SortFunc(all, func(a, b Ports) int { return a.From - b.From })
	for _, p := range all {
		if last := len(out) - 1; last >= 0 && p.From <= out[last].To+1 {
			out[last].To = max(out[last].To, p.To)
		} else {
			out = append(out, p)
		}
	}
	return out
}

func (x box) meets(to Range, ports Ports) bool {
	return !to.To.Less(x.to.From) && !x.to.To.Less(to.From) && ports.From <= x.ports.To && x.ports.From <= ports.To
}

// meet reports whether one of the addresses with one of the ports is in one of the boxes.
func (b *Blocks) meet(all []box, to []Range, ports []Ports) bool {
	for _, x := range all {
		for _, r := range to {
			for _, p := range ports {
				if b.over() || x.meets(r, p) {
					return true
				}
			}
		}
	}
	return false
}

// cut takes this traffic out of the boxes, and says whether something of it was in them.
func (b *Blocks) cut(all []box, from, to []Range, ports []Ports) (_ []box, hit bool) {
	for _, r := range to {
		for _, p := range ports {
			for _, f := range from {
				var left []box
				for _, x := range all {
					if b.over() {
						return all, hit
					}
					if !x.meets(r, p) || f.To.Less(x.from.From) || x.from.To.Less(f.From) {
						left = append(left, x)
						continue
					}
					hit = true
					for _, rest := range PortsWithout([]Ports{x.ports}, []Ports{p}) {
						left = append(left, box{x.from, x.to, rest})
					}
					x.ports = Ports{max(x.ports.From, p.From), min(x.ports.To, p.To)}
					for _, rest := range without(x.to, []Range{r}) {
						left = append(left, box{x.from, rest, x.ports})
					}
					x.to = Range{later(x.to.From, r.From), earlier(x.to.To, r.To)}
					for _, rest := range without(x.from, []Range{f}) {
						left = append(left, box{rest, x.to, x.ports})
					}
				}
				all = left
			}
		}
	}
	return all, hit
}
