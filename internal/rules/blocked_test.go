// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules_test

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/besfort-ai/besfort/internal/rules"
)

// Many made-up cases, each compared with a look at every single address and port.
func TestLeaveLikeOneByOne(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	address := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i)) }
	const size = 6
	span := func() (int, int) { a, b := r.IntN(size), r.IntN(size); return min(a, b), max(a, b) }
	all, low, high := []rules.Range{rules.Everywhere(false)}, []rules.Range{rules.PrefixRange(netip.MustParsePrefix("0.0.0.0/1"))}, []rules.Range{rules.PrefixRange(netip.MustParsePrefix("128.0.0.0/1"))}
	seen := map[rules.Answer]int{}
	for n := range 20000 {
		target := rules.Target{In: []string{"a", "b"}[:1+r.IntN(2)], Out: []string{"c", "d"}[:1+r.IntN(2)], Everything: r.IntN(2) > 0}
		from, to := span()
		target.To = []rules.Range{{From: address(from), To: address(to)}}
		first, last := span()
		target.Ports = []rules.Ports{{From: first + 1, To: last + 1}}
		var blocks rules.Blocks
		// For each interface from and to, half of the internet, address and port: whether it surely is, and whether it may be blocked.
		var sure, may [2][2][2][size][size]bool
		for range r.IntN(6) {
			one := rules.Block{Sure: r.IntN(4) > 0}
			half := r.IntN(4)
			one.From[0].Sure = [][]rules.Range{all, all, low, high}[half]
			f, l := span()
			one.To[0].Sure = []rules.Range{{From: address(f), To: address(l)}}
			p, q := span()
			one.Ports = []rules.Ports{{From: p + 1, To: q + 1}}
			one.MostPorts = one.Ports
			about := map[string]rules.Answer{} // whether it is for an interface
			for _, name := range []string{"a", "b", "c", "d"} {
				about[name] = []rules.Answer{rules.No, rules.CantTell, rules.Yes, rules.Yes, rules.Yes}[r.IntN(5)]
			}
			one.In = func(name string) rules.Answer { return about[name] }
			one.Out = one.In
			anywhere := slices.ContainsFunc(target.Out, func(name string) bool { return about[name] != rules.No })
			blocks.Add(one)
			for i, in := range target.In {
				for o, out := range target.Out {
					both := min(about[in], about[out])
					for h := range 2 {
						for a := f; a <= l; a++ {
							for x := p; x <= q; x++ {
								if both != rules.No || !target.Everything && about[in] != rules.No && anywhere { // nobody knows behind which of them a machine is
									may[i][o][h][a][x] = true // half of the internet may be nearly everybody
								}
								sure[i][o][h][a][x] = sure[i][o][h][a][x] || one.Sure && both == rules.Yes && (half < 2 || half-2 == h)
							}
						}
					}
				}
			}
		}
		something, everybody := false, false
		var ports []rules.Ports
		for a := from; a <= to; a++ {
			for x := first; x <= last; x++ {
				for i := range target.In {
					for o := range target.Out {
						something = something || !sure[i][o][0][a][x] || !sure[i][o][1][a][x]
						if !may[i][o][0][a][x] {
							everybody, ports = true, append(ports, rules.Ports{From: x + 1, To: x + 1})
						}
					}
				}
			}
		}
		want := rules.No
		if everybody {
			want = rules.Yes
		} else if something {
			want = rules.CantTell
		}
		got := blocks.Leave(target, false)
		if seen[want]++; got.Open != want || want == rules.Yes && !slices.Equal(got.Ports, rules.MergedPorts(ports)) {
			t.Fatalf("case %d: %+v, want %v with %v", n, got, want, ports)
		}
	}
	if len(seen) != 3 || seen[rules.No] < 100 || seen[rules.CantTell] < 100 {
		t.Errorf("the cases are too much alike: %v", seen)
	}
}

// After too much work nobody can tell any more, and that is never called open.
func TestLeaveGivesUp(t *testing.T) {
	all, yes := []rules.Range{rules.Everywhere(false)}, func(string) rules.Answer { return rules.Yes }
	target := rules.Target{To: all, Ports: []rules.Ports{{From: 443, To: 443}}, In: []string{"a"}, Out: []string{"b"}}
	for limit := range 12 {
		blocks := rules.Blocks{Limit: limit + 1}
		for range 5 {
			blocks.Add(rules.Block{Sure: true, From: [2]rules.Extent{{Sure: all}}, To: [2]rules.Extent{{Sure: all}}, Ports: []rules.Ports{{From: 80, To: 80}}, MostPorts: []rules.Ports{{From: 80, To: 80}}, In: yes, Out: yes})
		}
		want := rules.CantTell
		if limit+1 >= 10 { // two steps for each block
			want = rules.Yes
		}
		if left := blocks.Copy().Leave(target, false); left.Open != want {
			t.Errorf("after %d steps: %+v", limit+1, left)
		}
		if left := blocks.Leave(target, false); left.Open != rules.CantTell { // both count together
			t.Errorf("after %d steps for two: %+v", limit+1, left)
		}
	}
}

// Rules can come after the first question about the same interfaces, and they count for the next one.
func TestLeaveAfterOneMoreRule(t *testing.T) {
	all, web := []rules.Range{rules.Everywhere(false)}, []rules.Ports{{From: 443, To: 443}}
	yes := func(string) rules.Answer { return rules.Yes }
	target := rules.Target{To: all, Ports: web, In: []string{"a", "b"}, Out: []string{"c", "d"}}
	var blocks rules.Blocks
	for i, want := range []rules.Answer{rules.Yes, rules.Yes, rules.No} {
		if left := blocks.Leave(target, false); left.Open != want {
			t.Errorf("after %d rules: %+v, want %v", i, left, want)
		}
		ports := []rules.Ports{{From: 80, To: 80}, web[0], web[0]}[i : i+1]
		blocks.Add(rules.Block{Sure: true, From: [2]rules.Extent{{Sure: all}}, To: [2]rules.Extent{{Sure: all}}, Ports: ports, MostPorts: ports, In: yes, Out: yes})
	}
}

// Sources that may be everybody, or half of the internet together, leave nobody sure.
func TestLeaveAfterManySources(t *testing.T) {
	all, web := []rules.Range{rules.Everywhere(false)}, []rules.Ports{{From: 443, To: 443}}
	yes := func(string) rules.Answer { return rules.Yes }
	part := func(text string) rules.Extent {
		return rules.Extent{Sure: []rules.Range{rules.PrefixRange(netip.MustParsePrefix(text))}}
	}
	for name, x := range map[string]struct {
		from []rules.Extent
		want rules.Answer
	}{
		"perhaps everybody":       {[]rules.Extent{{Most: all}}, rules.CantTell},
		"half":                    {[]rules.Extent{part("0.0.0.0/1")}, rules.CantTell},
		"two quarters":            {[]rules.Extent{part("0.0.0.0/2"), part("64.0.0.0/2")}, rules.CantTell},
		"a quarter and an eighth": {[]rules.Extent{part("0.0.0.0/2"), part("64.0.0.0/3")}, rules.Yes},
	} {
		var blocks rules.Blocks
		for _, from := range x.from {
			blocks.Add(rules.Block{Sure: true, From: [2]rules.Extent{from}, To: [2]rules.Extent{{Sure: all}}, Ports: web, MostPorts: web, In: yes, Out: yes})
		}
		if left := blocks.Leave(rules.Target{To: all, Ports: web, In: []string{"a"}, Out: []string{"b"}}, false); left.Open != x.want {
			t.Errorf("%s: %+v, want %v", name, left, x.want)
		}
	}
}

// Of everything, a part is blocked when one of the ways out or one of the ranges has less than the others. Each way in is enough.
func TestLeaveAPart(t *testing.T) {
	all, web, both := []rules.Range{rules.Everywhere(false)}, rules.Ports{From: 80, To: 80}, []rules.Ports{{From: 80, To: 80}, {From: 443, To: 443}}
	low, high := rules.PrefixRange(netip.MustParsePrefix("192.0.2.0/28")), rules.PrefixRange(netip.MustParsePrefix("192.0.2.128/28"))
	for name, x := range map[string]struct {
		in, out string // the block is only for this one, or for each when it is empty
		to      []rules.Range
		part    bool
	}{
		"one range":             {"", "", []rules.Range{high}, true},
		"another place":         {"", "", []rules.Range{rules.PrefixRange(netip.MustParsePrefix("10.0.0.0/8"))}, false},
		"one way out":           {"", "d", all, true},
		"the first way in":      {"a", "", all, false},
		"the last way in":       {"b", "", all, false},
		"one way in to one out": {"b", "d", all, false},
	} {
		is := func(only string) func(string) rules.Answer {
			return func(name string) rules.Answer {
				if only == "" || only == name {
					return rules.Yes
				}
				return rules.No
			}
		}
		var blocks rules.Blocks
		blocks.Add(rules.Block{Sure: true, From: [2]rules.Extent{{Sure: all}}, To: [2]rules.Extent{{Sure: x.to}}, Ports: []rules.Ports{web}, MostPorts: []rules.Ports{web}, In: is(x.in), Out: is(x.out)})
		left := blocks.Leave(rules.Target{To: []rules.Range{low, high}, Everything: true, Ports: both, In: []string{"a", "b"}, Out: []string{"c", "d"}}, false)
		if left.Open != rules.Yes || !slices.Equal(left.Ports, both) || left.Part != x.part || left.Doubt {
			t.Errorf("%s: %+v, want a part %t", name, left, x.part)
		}
	}
}
