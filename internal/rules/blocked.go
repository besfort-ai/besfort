// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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

// RangesWithout are those that are not in others.
func RangesWithout(all, others []Range) (left []Range) {
	for _, r := range all {
		left = append(left, without(r, others)...)
	}
	return left
}

// Everywhere is every address of one IP version.
func Everywhere(six bool) Range {
	if six {
		return everywhere[1]
	}
	return everywhere[0]
}

var everywhere = [2]Range{PrefixRange(netip.MustParsePrefix("0.0.0.0/0")), PrefixRange(netip.MustParsePrefix("::/0"))}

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

	everybody [2]bool    // it may be for everybody
	everyone  [2]bool    // it surely is
	size      [2]float64 // of its sources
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
	sides map[string][]side // what In or Out of each rule says about these names
}

// maxSteps takes four to eight seconds, whether there are many rules, long lists or many interfaces.
const maxSteps = 50_000_000

// Add takes the next rule that keeps traffic out.
func (b *Blocks) Add(one Block) {
	for v, from := range one.From {
		one.size[v], one.everyone[v] = Size(slices.Concat(from.Sure, from.Most), v == 1), EveryAddress(from.Sure)
		one.everybody[v] = from.Any || one.size[v] >= Many(v == 1)
	}
	b.all = append(b.all, one)
}

// Copy has the same rules, and takes further ones on its own. The steps of both count together.
func (b *Blocks) Copy() *Blocks {
	b.used()
	return &Blocks{Limit: b.Limit, steps: b.steps, all: slices.Clip(b.all)}
}

// over counts a step, and says whether that was too many.
func (b *Blocks) over() bool { return b.overBy(1) }

func (b *Blocks) overBy(steps int) bool {
	b.used()
	*b.steps += steps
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

// side is what a rule says about several interfaces: the same about all of them, or only something about some.
type side struct {
	same bool
	is   Answer
	some []spot // those with another answer than No
}

type spot struct {
	name int
	is   Answer
}

func (s side) never() bool { return s.same && s.is == No }

func (s side) at(name int) Answer {
	if s.same {
		return s.is
	}
	for _, one := range s.some {
		if one.name == name {
			return one.is
		}
	}
	return No
}

// aboutThese asks every rule about these interfaces, and each of them only once for the same ones.
func (b *Blocks) aboutThese(which string, names []string, ask func(*Block, string) Answer) []side {
	key := which + "\x00" + strings.Join(names, "\x00")
	known := b.sides[key]
	for i := len(known); i < len(b.all); i++ {
		one := side{same: true, is: No}
		for n, name := range names {
			if n > 0 && b.over() { // the first one goes with the step for the rule
				return nil
			}
			is := ask(&b.all[i], name)
			if n == 0 {
				one.is = is
			}
			if one.same = one.same && is == one.is; is != No {
				one.some = append(one.some, spot{n, is})
			}
		}
		if one.same {
			one.some = nil
		}
		known = append(known, one)
	}
	if b.sides == nil || len(b.sides) >= 100 { // so that many different lists don't fill the memory
		b.sides = map[string][]side{}
	}
	b.sides[key] = known
	return known
}

// taken is what one block can take of a target.
type taken struct {
	*Block
	in, out              side
	sure, most           []Range
	surePorts, mostPorts []Ports
	aside                bool // it takes a few machines of all that are there, and nobody knows which
}

// lane is a block on the way through one interface to another.
type lane struct {
	*taken
	place int
	is    Answer // whether it is for both
}

// rest is what is left behind one interface, or behind several with the same blocks.
type rest struct {
	perhaps, surely []box // before the blocks that are only for some of the ways out
	most            []box // the same as surely, when each block that may be for them is
	done            map[string][]box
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

	all := []Range{Everywhere(six)}
	surelyOut := func(x rest, list []lane) (perhaps, surely []box) {
		perhaps, surely = x.perhaps, x.surely
		for _, p := range list {
			if b.over(); !p.Sure || p.is != Yes || len(perhaps)+len(surely) == 0 {
				continue
			}
			perhaps = b.cut(perhaps, p.From[v].Sure, p.sure, p.surePorts)
			if p.everyone[v] {
				surely = b.cut(surely, all, p.sure, p.surePorts)
			}
		}
		return perhaps, surely
	}
	mostOut := func(left []box, list []lane) []box {
		for _, p := range list {
			if b.over(); len(left) == 0 {
				break
			}
			left = b.cut(left, all, p.most, p.mostPorts)
		}
		return left
	}
	var perhaps, surely []box           // what may be left, and what surely is
	behind := make([][]box, len(t.Out)) // what is surely left behind each interface
	known := map[string]rest{}          // often the same blocks are for several interfaces
	for in := range t.In {
		var key []byte
		var here, every []lane // the blocks for in: all of them, and those that are for every out
		some := map[int][]lane{}
		for i := range parts {
			p := &parts[i]
			is := p.in.at(in)
			if b.over(); is == No {
				continue
			}
			key = strconv.AppendInt(strconv.AppendInt(append(key, ' '), int64(i), 10), int64(is), 10)
			if here = append(here, lane{p, i, is}); p.out.same {
				every = append(every, lane{p, i, min(is, p.out.is)})
			}
			for _, one := range p.out.some {
				b.over()
				some[one.name] = append(some[one.name], lane{p, i, min(is, one.is)})
			}
		}
		x, again := known[string(key)]
		if !again {
			x = rest{whole, whole, whole, map[string][]box{}}
			x.perhaps, x.surely = surelyOut(x, every)
			if t.Everything {
				x.most = mostOut(whole, every)
			} else {
				x.most = mostOut(whole, here) // nobody knows here behind which interface a machine is
			}
			known[string(key)] = x
		}
		for out := range t.Out {
			only := some[out]
			key = key[:0]
			for _, p := range only {
				key = strconv.AppendInt(strconv.AppendInt(append(key, ' '), int64(p.place), 10), int64(p.is), 10)
			}
			b.over()
			most, again := x.done[string(key)]
			if !again {
				maybe, sure := surelyOut(x, only)
				if most = x.most; t.Everything {
					most = mostOut(most, only)
				}
				for _, one := range most { // is there more without the blocks that nobody is sure about?
					sure = b.cut(sure, []Range{one.from}, []Range{one.to}, []Ports{one.ports})
				}
				left.Doubt = left.Doubt || len(sure) > 0
				x.done[string(key)] = most
				perhaps, surely = append(perhaps, maybe...), append(surely, most...)
			}
			if b.overBy(len(most)); t.Everything { // else nobody knows here behind which interface a machine is
				behind[out] = append(behind[out], most...)
			}
		}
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
		left.Part = left.Part || !onEach(to, here, left.Ports)
	}
	return left
}

// onEach reports whether all of these ports are left on all of each range. It goes through the boxes only once.
func onEach(to []Range, left []box, ports []Ports) bool {
	on := map[Range][]Ports{}
	for _, x := range left {
		on[x.to] = append(on[x.to], x.ports)
	}
	return !slices.ContainsFunc(to, func(r Range) bool { return !slices.Equal(MergedPorts(on[r]), ports) })
}

// about are the blocks that can take something of the target away from everybody. hidden stands for the addresses of the
// target that nobody knows.
func (b *Blocks) about(t Target, whole []box, hidden Range, v int) (parts []taken) {
	var some []*Block // those that are for some sources only
	size := 0.0       // of these sources, at most
	places, six := map[string]bool{}, v == 1
	private := !slices.ContainsFunc(t.To, func(r Range) bool { return !r.From.IsPrivate() || !r.To.IsPrivate() })
	in := b.aboutThese("in", t.In, func(one *Block, name string) Answer { return one.In(name) })
	out := b.aboutThese("out", t.Out, func(one *Block, name string) Answer { return one.Out(name) })
	if b.used() {
		return nil
	}
	for i := range b.all {
		one := taken{Block: &b.all[i], in: in[i], out: out[i], surePorts: b.all[i].Ports, mostPorts: b.all[i].MostPorts}
		from, to := one.From[v], one.To[v]
		if b.over() || len(from.Sure)+len(from.Most)+len(from.Places) == 0 && !from.Any || one.in.never() || one.out.never() {
			continue
		}
		b.overBy(max(len(to.Sure)+len(to.Most), 1) - 1) // the first one goes with the step for the rule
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
			some, size = append(some, one.Block), size+one.size[v]
			for _, p := range from.Places {
				places[p] = true
			}
		}
		parts = append(parts, one)
	}
	var sources []Range
	for _, one := range some {
		if size < Many(six) || b.overBy(len(one.From[v].Sure)+len(one.From[v].Most)) {
			break // together they can't be so many
		}
		sources = append(append(sources, one.From[v].Sure...), one.From[v].Most...)
	}
	if Size(sources, six) >= Many(six) || len(places) >= manyPlaces {
		return parts
	}
	return slices.DeleteFunc(parts, func(p taken) bool { return !p.everybody[v] })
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
func (b *Blocks) cut(all []box, from, to []Range, ports []Ports) []box {
	for _, r := range to {
		for _, p := range ports {
			for _, f := range from {
				var left []box
				for _, x := range all {
					if b.over() {
						return all
					}
					if !x.meets(r, p) || f.To.Less(x.from.From) || x.from.To.Less(f.From) {
						left = append(left, x)
						continue
					}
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
	return all
}
