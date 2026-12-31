// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// The time between the two looks at the counters, in seconds.
const (
	usualSeconds = 10
	leastSeconds = 5
	mostSeconds  = 60
)

var errTooSlow = errors.New("the switch answers so slowly that the time is over before the relay could look at the counters again. Ask with fewer seconds")

var errSeconds = &sdk.ArgError{Err: errors.New("seconds must be from 5 to 60")}

// Whether errors go on.
const (
	goesOn    = "yes"
	noNewOnes = "no new ones"
	notKnown  = "not known"
)

// Way is what the switch counted in one direction. The new ones came between the two looks.
type Way struct {
	Errors      *uint64 `json:"errors,omitempty"`
	NewErrors   *uint64 `json:"new_errors,omitempty"`
	Discards    *uint64 `json:"discards,omitempty"`
	NewDiscards *uint64 `json:"new_discards,omitempty"`
	NewBytes    *uint64 `json:"new_bytes,omitempty"`
}

// BadPort is a port with errors or with packets that the switch threw away.
type BadPort struct {
	Name        string  `json:"name"`
	SameName    bool    `json:"another_port_has_this_name,omitempty"`
	Description *string `json:"description,omitempty"`
	State       string  `json:"state,omitempty"`
	StateFor    *uint64 `json:"state_for_seconds,omitempty"`
	SpeedMbps   *uint64 `json:"speed_mbps,omitempty"`
	Duplex      string  `json:"duplex,omitempty"`
	// ErrorsNow and DiscardsNow are only there when the switch counted some.
	ErrorsNow   string `json:"errors_go_on,omitempty"`
	DiscardsNow string `json:"discards_go_on,omitempty"`
	In          Way    `json:"in"`
	Out         Way    `json:"out"`
}

// BadPorts is the answer about all ports of a switch.
type BadPorts struct {
	Page[*BadPort]
	Seconds float64 `json:"seconds_between"`
	Clean   int     `json:"ports_without_any"`
	// Unknown are the ports without any, as far as the switch tells it: one of their counters is missing in one of the looks.
	Unknown   int  `json:"ports_not_known,omitempty"`
	Restarted bool `json:"clock_started_again,omitempty"`
}

// counters is one look at a port.
type counters struct{ inErrors, outErrors, inDiscards, outDiscards, inBytes, outBytes *uint64 }

func (f *Interface) counters() counters {
	return counters{f.InErrors, f.OutErrors, f.InDiscards, f.OutDiscards, f.InBytes, f.OutBytes}
}

// again reads only the counters, and the clock after them.
func (r *reading) again() (map[uint32]*counters, uint64, bool, error) {
	all := map[uint32]*counters{}
	add := func(o snmp.OID, to func(c *counters) **uint64) column {
		return column{oid: o, number: func(i snmp.OID, n uint64) {
			if all[one(i)] == nil {
				all[one(i)] = &counters{}
			}
			*to(all[one(i)]) = &n
		}}
	}
	if err := r.columns(
		add(ifInErrors, func(c *counters) **uint64 { return &c.inErrors }), add(ifOutErrors, func(c *counters) **uint64 { return &c.outErrors }),
		add(ifInDiscards, func(c *counters) **uint64 { return &c.inDiscards }), add(ifOutDiscards, func(c *counters) **uint64 { return &c.outDiscards }),
		add(ifInOctets, func(c *counters) **uint64 { return &c.inBytes }), add(ifOutOctets, func(c *counters) **uint64 { return &c.outBytes }),
	); err != nil {
		return nil, 0, false, err
	}
	now, known, err := r.uptime()
	return all, now, known, err
}

func (r *reading) uptime() (uint64, bool, error) {
	up, err := r.Get(sysUpTime)
	if err != nil {
		return 0, false, err
	}
	n, known := number(up[0].Value)
	return n, known, nil
}

// more is how many came in between, or nil when nobody can say it: a counter that is lower than before began again.
func more(before, after *uint64) *uint64 {
	if before == nil || after == nil || *after < *before {
		return nil
	}
	n := *after - *before
	return &n
}

func some(n *uint64) bool { return n != nil && *n > 0 }

// looks is one kind of packets in one direction, in both looks.
type looks struct {
	before, after, fresh, bytes *uint64 // bytes are the new ones in this direction
}

func (s looks) any() bool { return some(s.before) || some(s.after) }

// going says whether it goes on. Without any traffic in between, no new ones prove nothing: a broken cable is quiet then,
// too, and some switches renew their counters only every few seconds. Neither does a counter that is missing.
func going(both ...looks) string {
	if !slices.ContainsFunc(both, looks.any) {
		return ""
	}
	if slices.ContainsFunc(both, func(s looks) bool { return some(s.fresh) }) {
		return goesOn
	}
	if slices.ContainsFunc(both, func(s looks) bool { return s.fresh == nil || s.any() && !some(s.bytes) }) {
		return notKnown
	}
	return noNewOnes
}

// badFields are what a switch may not offer.
var badFields = []field[*Interface]{
	{"in_errors", func(f *Interface) bool { return f.InErrors != nil }},
	{"out_errors", func(f *Interface) bool { return f.OutErrors != nil }},
	{"in_discards", func(f *Interface) bool { return f.InDiscards != nil }},
	{"out_discards", func(f *Interface) bool { return f.OutDiscards != nil }},
	{"in_bytes", func(f *Interface) bool { return f.InBytes != nil }},
	{"out_bytes", func(f *Interface) bool { return f.OutBytes != nil }},
}

// BadPorts looks twice at the counters. What goes on now comes first.
func (c *Client) BadPorts(ctx context.Context, seconds, offset, limit int) (*BadPorts, error) {
	b := &BadPorts{Page: Page[*BadPort]{Device: c.name}}
	missing, err := c.read(ctx, func(r *reading) error {
		all, err := r.interfaces(false)
		if err != nil {
			return err
		}
		first, known, err := r.uptime()
		if err != nil {
			return err
		}
		began, wait := time.Now(), time.Duration(seconds)*time.Second
		if end, ok := r.ctx.Deadline(); ok && time.Until(end) < wait {
			return errTooSlow
		}
		if err := c.wait(r.ctx, wait); err != nil {
			return err
		}
		second, now, still, err := r.again()
		if err != nil {
			return err
		}
		b.Seconds = float64(time.Since(began).Round(100*time.Millisecond)) / float64(time.Second)
		b.Restarted = known && still && now < first

		named, seenBefore := map[string]int{}, map[uint32]bool{}
		for _, f := range all {
			named[strings.ToLower(f.Name)]++
			seenBefore[f.Index] = true
		}
		ports := slices.DeleteFunc(slices.Clone(all), func(f *Interface) bool { return f.Type != "ethernet" && f.Type != "" })
		noted(r, ports, badFields)
		var bad []*BadPort
		for _, f := range ports {
			before, after := f.counters(), second[f.Index]
			if after == nil {
				after = &counters{}
			}
			way := func(errors, laterErrors, discards, laterDiscards, bytes, laterBytes *uint64) (w Way, broken, thrown looks) {
				w = Way{Errors: cmp.Or(laterErrors, errors), Discards: cmp.Or(laterDiscards, discards)}
				if !b.Restarted {
					w.NewErrors, w.NewDiscards, w.NewBytes = more(errors, laterErrors), more(discards, laterDiscards), more(bytes, laterBytes)
				}
				return w, looks{errors, laterErrors, w.NewErrors, w.NewBytes}, looks{discards, laterDiscards, w.NewDiscards, w.NewBytes}
			}
			in, inBroken, inThrown := way(before.inErrors, after.inErrors, before.inDiscards, after.inDiscards, before.inBytes, after.inBytes)
			out, outBroken, outThrown := way(before.outErrors, after.outErrors, before.outDiscards, after.outDiscards, before.outBytes, after.outBytes)
			p := &BadPort{Name: f.Name, SameName: named[strings.ToLower(f.Name)] > 1, Description: f.Description, State: f.State, StateFor: f.StateFor, SpeedMbps: f.SpeedMbps, Duplex: f.Duplex, In: in, Out: out,
				ErrorsNow: going(inBroken, outBroken), DiscardsNow: going(inThrown, outThrown)}
			switch {
			case p.ErrorsNow != "" || p.DiscardsNow != "":
				bad = append(bad, p)
			case slices.ContainsFunc([]looks{inBroken, outBroken, inThrown, outThrown}, func(s looks) bool { return s.before == nil || s.after == nil }):
				b.Unknown++
			default:
				b.Clean++
			}
		}
		// One that is only in the second look: the relay knows neither its name nor its kind.
		for index := range second {
			if !seenBefore[index] {
				b.Unknown++
			}
		}
		slices.SortStableFunc(bad, worstPort)
		b.take(bad, offset, limit)
		return nil
	})
	if err != nil {
		return nil, err
	}
	b.NotOffered = missing
	return b, nil
}

// worstPort sorts the ports: first those with new errors, then those with new packets thrown away, then by all errors.
func worstPort(a, b *BadPort) int {
	sum := func(one, two *uint64) (n float64) {
		for _, p := range []*uint64{one, two} {
			if p != nil {
				n += float64(*p)
			}
		}
		return n
	}
	return cmp.Or(cmp.Compare(sum(b.In.NewErrors, b.Out.NewErrors), sum(a.In.NewErrors, a.Out.NewErrors)),
		cmp.Compare(sum(b.In.NewDiscards, b.Out.NewDiscards), sum(a.In.NewDiscards, a.Out.NewDiscards)),
		cmp.Compare(sum(b.In.Errors, b.Out.Errors), sum(a.In.Errors, a.Out.Errors)),
		cmp.Compare(sum(b.In.Discards, b.Out.Discards), sum(a.In.Discards, a.Out.Discards)))
}

// pause waits, or ends with the call.
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type errorArgs struct {
	pageArgs
	Seconds int `json:"seconds,omitempty" jsonschema:"How many seconds are between the two looks. Default 10, from 5 to 60."`
}

func (c *Connector) badPortsTool() *sdk.Tool {
	return sdk.MustTool("list_ports_with_errors", "List ports with errors",
		"Works for network switches. Which ports lose or damage packets, and does it go on now? Reads the counters twice, some seconds apart, because they count since the switch started or somebody reset them: a high number alone can be months old. "+
			"errors are broken packets: often a bad cable or plug, or two ends that don't agree on speed and duplex. discards are whole packets that the switch threw away, for example because a port was too full. That can be normal, so don't call it a broken cable. "+
			"errors_go_on and discards_go_on are \"yes\", \"no new ones\" (there was traffic and none came, in these seconds) or \"not known\", for example because nothing went through. An error that comes once a minute can be missed: ask again with more seconds. Some AI clients wait only a minute for an answer, so be careful with more than 40. "+
			"new_bytes is how much traffic there was: with only a few, \"no new ones\" says little. A counter that began again at 0 is \"not known\", too. "+
			"With clock_started_again, the switch or its SNMP service started in between, so nothing new is known. "+clock+notes,
		sdk.Read, func(ctx context.Context, a errorArgs) (any, error) {
			if a.Seconds == 0 {
				a.Seconds = usualSeconds
			}
			if a.Seconds < leastSeconds || a.Seconds > mostSeconds {
				return nil, errSeconds
			}
			d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
			if err != nil {
				return nil, err
			}
			return d.BadPorts(ctx, a.Seconds, a.Offset, a.Limit)
		})
}
