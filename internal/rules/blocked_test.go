// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules_test

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/besfort-ai/relay/internal/rules"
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
		target := rules.Target{In: []string{"a", "b"}[:1+r.IntN(2)], Out: []string{"c"}}
		from, to := span()
		target.To = []rules.Range{{From: address(from), To: address(to)}}
		first, last := span()
		target.Ports = []rules.Ports{{From: first + 1, To: last + 1}}
		var blocks rules.Blocks
		// For each interface, half of the internet, address and port: whether it surely is, and whether it may be blocked.
		var sure, may [2][2][size][size]bool
		for range r.IntN(6) {
			one := rules.Block{Sure: r.IntN(4) > 0, Out: func(string) rules.Answer { return rules.Yes }}
			half := r.IntN(4)
			one.From[0].Sure = [][]rules.Range{all, all, low, high}[half]
			f, l := span()
			one.To[0].Sure = []rules.Range{{From: address(f), To: address(l)}}
			p, q := span()
			one.Ports = []rules.Ports{{From: p + 1, To: q + 1}}
			one.MostPorts = one.Ports
			in := r.IntN(3)
			one.In = func(name string) rules.Answer {
				if in == 2 || name == []string{"a", "b"}[in] {
					return rules.Yes
				}
				return rules.No
			}
			blocks.Add(one)
			for i := range 2 {
				for h := range 2 {
					for a := f; a <= l; a++ {
						for x := p; x <= q; x++ {
							if in != 2 && in != i {
								continue
							}
							may[i][h][a][x] = true // half of the internet may be nearly everybody
							if one.Sure && (half < 2 || half-2 == h) {
								sure[i][h][a][x] = true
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
					something = something || !sure[i][0][a][x] || !sure[i][1][a][x]
					if !may[i][0][a][x] {
						everybody, ports = true, append(ports, rules.Ports{From: x + 1, To: x + 1})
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
