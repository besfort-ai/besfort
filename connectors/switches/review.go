// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/snmp"
)

// Limits of the review.
const (
	fewErrors   = 100   // fewer than this say nothing about a cable
	someErrors  = 0.001 // share of the packets
	manyErrors  = 0.01
	wentDown    = 7 * 24 * 3600 // seconds
	startOfAll  = 10 * 60 * 100 // while it starts, a switch says of every port that it changed; 1/100 s
	manyDevices = 10            // behind one port
	fastest     = 1000          // Mbit/s; above it there is no half duplex
	ofTheRest   = 0.9           // share of the time for the second question
	shownNames  = 20
)

// muchWorse are the shares of errors from which an accepted finding is open again. The step to more than manyErrors isn't
// here, because it makes the finding more severe.
var muchWorse = []float64{0.1, 0.5}

// Report is the result of the review. The relay computes it; the model only explains it.
type Report struct {
	Summary     string         `json:"summary,omitempty"` // how bad it is, about the whole review
	Device      string         `json:"device"`
	GeneratedAt time.Time      `json:"generated_at"`
	Ports       int            `json:"ports_reviewed"`
	PortsUp     int            `json:"ports_up"`
	PortsUnsaid int            `json:"ports_state_unknown"` // the switch doesn't say whether they are up
	Counts      map[string]int `json:"counts"`
	CountsByID  map[string]int `json:"counts_by_id"`
	// NotChecked are checks without an answer, or with one that has gaps.
	NotChecked []checks.Gap     `json:"not_checked"`
	Findings   []checks.Finding `json:"findings"`
	Checks     []*checks.Check  `json:"checks"`
	Notes      []string         `json:"notes"`
	Total      int              `json:"total"`
	Offset     int              `json:"offset"`
	More       bool             `json:"more"`

	unread []string // what could not be read, and is no check of its own
}

// Review runs all checks on one switch and returns every finding.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	cl, err := c.ask(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.review(ctx)
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	heading := fmt.Sprintf("# Switch review: %s\n\nGenerated %s. %d ports, %d of them up", r.Device, r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Ports, r.PortsUp)
	if r.PortsUnsaid > 0 {
		heading += fmt.Sprintf(", %d not known", r.PortsUnsaid)
	}
	return checks.Report{
		Heading: heading + ".",
		Counts:  r.Counts, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes,
	}.Markdown()
}

// found adds a finding. The caller says at once what it is about: the next one can move the list.
func (r *Report) found(c *checks.Check, severity checks.Severity, object, title, detail string) *checks.Finding {
	f := c.Found(object, title, detail)
	f.Severity = severity
	r.Findings = append(r.Findings, f)
	return &r.Findings[len(r.Findings)-1]
}

// WithoutObjects is the same page without them, for when it gets too large.
func (r *Report) WithoutObjects() any {
	page := *r
	page.Findings = checks.WithoutObjects(r.Findings)
	return &page
}

func (r *Report) gap(c *checks.Check, reason string) {
	r.NotChecked = append(r.NotChecked, checks.Gap{ID: c.ID, Title: c.Title, Reason: reason})
}

func (c *Client) review(ctx context.Context) (*Report, error) {
	r := &Report{Device: c.name, GeneratedAt: time.Now().UTC(), Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []checks.Gap{}, Findings: []checks.Finding{}, Notes: []string{}}
	var ports []*Interface
	if _, err := c.read(ctx, func(s *reading) error {
		all, err := s.interfaces(true)
		for _, f := range all {
			if f.Type == "ethernet" || f.Type == "" { // a group of ports only adds up what its ports have
				ports = append(ports, f)
			}
		}
		return err
	}); err != nil {
		return nil, err
	}
	r.ports(ports)
	r.slow(ports)
	if c.readable {
		r.found(checkReadable, checkReadable.Severity, "access of the relay", "The relay reads this switch over SNMPv2c", unencryptedNote).
			About("access of the relay", "SNMPv2c")
	}
	if c.oldSignIn {
		r.found(checkOldSignIn, checkOldSignIn.Severity, "access of the relay", "The relay signs in to this switch with SHA-1", "The answers are signed and encrypted, but SHA-1 is an old method.").
			About("access of the relay", "SNMPv3 with SHA-1")
	}
	r.down(ports)
	c.crowded(ctx, r, ports)
	r.Notes = append(r.Notes, "The relay only read what the switch says about itself. No finding does not mean that everything is fine.")

	slices.SortStableFunc(r.Findings, func(a, b checks.Finding) int {
		return cmp.Or(cmp.Compare(slices.Index(checks.Severities, a.Severity), slices.Index(checks.Severities, b.Severity)), cmp.Compare(a.ID, b.ID))
	})
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByID[f.ID]++
	}
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f checks.Finding) string { return f.ID })
	r.Total = len(r.Findings)
	if err := checks.Sentences(ctx, r.Findings, r.NotChecked, r.Notes); err != nil {
		return nil, err
	}
	r.Summary = checks.Summary(r.Checks, append(checks.GapTitles(r.NotChecked), r.unread...), r.Findings)
	return r, nil
}

// namesOf counts how many ports have a name in an answer.
func namesOf(all []*Interface) map[string]int {
	named := map[string]int{}
	for _, f := range all {
		named[checks.ObjectName(checks.Name(f.Name))]++
	}
	return named
}

// ports looks at the errors and the duplex of each port.
func (r *Report) ports(all []*Interface) {
	var noCounters, noDuplex, noState []string
	var noShare []counted
	named := namesOf(all)
	// Somebody accepts a finding of a port by its name. The numbers in it change all the time, so only a higher severity
	// opens it again, or a step to a much larger share of errors. way keeps the two directions apart: with one name for
	// both, a server would keep only the last one that somebody accepted.
	// Each step is an object of its own, so that only a higher one opens the finding again, and a lower one doesn't.
	about := func(finding *checks.Finding, f *Interface, way string, steps ...string) {
		object := finding.Object // such as "port 1/1/1", "port 1/1/1 (in)" or "port 1/1/1 (in, from 10 percent)"
		if way != "" {
			object += " (" + way + ")"
		}
		finding.About(object, f.Name, way).Unclear(f.unnamed || named[checks.ObjectName(checks.Name(f.Name))] > 1)
		for _, step := range steps {
			finding.About(finding.Object+" ("+way+", "+step+")", f.Name, way, step)
		}
	}
	for _, f := range all {
		r.Ports++
		name := checks.Name(f.Name)
		up := f.State == "up"
		if up {
			r.PortsUp++
		}
		if !saysState(f) {
			noState = append(noState, name)
			r.PortsUnsaid++
			up = true // it can be, so nothing that is missing may stay without a word
		}
		known, many, sum := true, []string{}, 0.0 // the errors without a share
		for _, d := range []struct {
			errors *uint64
			all    packets
			way    string
			title  string
			detail string
		}{
			// What arrived whole is counted without the rest, and what was to leave with it (RFC 2863).
			{f.InErrors, append(f.in[:], f.InDiscards, f.InErrors), "in", "Broken packets arrived on port " + name, "Of the packets that arrived on this port, %s percent were broken"},
			{f.OutErrors, f.out[:], "out", "Port " + name + " could not send all packets", "Of the packets that were to leave this port, %s percent could not be sent because of errors"},
		} {
			total, ok := d.all.sum()
			if d.errors == nil || !ok {
				known = false
				if d.errors != nil && *d.errors >= fewErrors {
					many, sum = append(many, fmt.Sprintf("%d %s", *d.errors, d.way)), sum+float64(*d.errors)
				}
				continue
			}
			bad := float64(*d.errors)
			total = max(total, bad) // some switches count them apart
			share := bad / total
			if *d.errors < fewErrors || share < someErrors {
				continue
			}
			var steps []string
			for _, from := range muchWorse {
				if share >= from {
					steps = append(steps, fmt.Sprintf("from %.0f percent", from*100))
				}
			}
			severity := checkErrors.Severity
			if share < manyErrors {
				severity = checks.Low
			}
			about(r.found(checkErrors, severity, "port "+name, d.title,
				fmt.Sprintf(d.detail+": %d of %.0f. The switch counts since it started or somebody reset the counter.", percent(share), *d.errors, total)), f, d.way, steps...)
		}
		if len(many) > 0 {
			noShare = append(noShare, counted{fmt.Sprintf("%s (%s)", name, strings.Join(many, ", ")), sum})
		}
		if up && !known {
			noCounters = append(noCounters, name)
		}
		switch {
		case !up:
		case f.Duplex == "half":
			about(r.found(checkHalf, checkHalf.Severity, "port "+name, "Port "+name+" runs with half duplex", speedOf(f)), f, "")
		case f.Duplex != "full" && (f.SpeedMbps == nil || *f.SpeedMbps <= fastest):
			noDuplex = append(noDuplex, name)
		}
	}
	if len(all) == 0 {
		const none = "The switch lists no Ethernet port."
		r.gap(checkErrors, none)
		r.gap(checkHalf, none)
		r.gap(checkSlow, none)
	}
	if len(noCounters) > 0 {
		r.gap(checkErrors, "For these ports the switch does not give every counter that this needs, which are the errors, the 64-bit counters of packets and the packets thrown away on arrival: "+names(noCounters)+".")
	}
	if len(noShare) > 0 {
		r.gap(checkErrors, "These ports have many errors, and the relay can't say what share of all packets this is: "+most(noShare)+".")
	}
	if len(noDuplex) > 0 {
		r.gap(checkHalf, "The switch does not say whether these ports run with half or full duplex: "+names(noDuplex)+".")
	}
	if len(noState) > 0 {
		// Not in unread: every check looked at these ports, so no finding is missing because of this.
		r.Notes = append(r.Notes, "The switch does not say whether these ports are up: "+names(noState)+". They were looked at like ports that are up.")
	}
}

// saysState reports whether the switch says if the port is up or not.
func saysState(f *Interface) bool {
	return slices.Contains(states[1:], f.State) && f.State != "unknown"
}

// down notes the ports that went down in the last days and still are.
func (r *Report) down(all []*Interface) {
	var fell, unclear []string
	// While a switch starts, its ports come up one after the other. So 0 for all of them means that it doesn't say it.
	said := slices.ContainsFunc(all, func(f *Interface) bool { return f.changed != nil && *f.changed > 0 })
	for _, f := range all {
		if f.State != "down" || f.Enabled != nil && !*f.Enabled {
			continue
		}
		switch {
		case said && f.StateFor != nil && (*f.StateFor > wentDown || *f.changed <= startOfAll):
		case !said || f.StateFor == nil || f.Enabled == nil:
			unclear = append(unclear, checks.Name(f.Name))
		default:
			fell = append(fell, checks.Name(f.Name))
		}
	}
	if len(fell) > 0 {
		r.Notes = append(r.Notes, "These ports went down in the last 7 days by the clock of the switch and still are: "+names(fell)+". Somebody may have switched off or unplugged a device, or something is broken.")
	}
	if len(unclear) > 0 {
		r.unread = append(r.unread, "whether some ports went down in the last days")
		r.Notes = append(r.Notes, "These ports are down, and the switch does not say since when, or not whether an admin switched them off: "+names(unclear)+".")
	}
}

// crowded notes the ports with many devices, and whether a neighbor explains them.
func (c *Client) crowded(ctx context.Context, r *Report, ports []*Interface) {
	devices := map[uint32]map[string]bool{} // by the index of the port, because two can have one name
	explained := map[uint32]bool{}
	unclear := false             // a neighbor on a port that the switch doesn't name
	nowhere := map[string]bool{} // devices on such a port
	// A slow switch must not take the findings away: the time of the caller ends the whole answer.
	asked := ctx
	if end, ok := ctx.Deadline(); ok {
		var stop context.CancelFunc
		asked, stop = context.WithTimeout(ctx, time.Duration(float64(time.Until(end))*ofTheRest))
		defer stop()
	}
	missing, err := c.read(asked, func(s *reading) error {
		addresses, err := s.addresses()
		if err != nil {
			return err
		}
		for _, a := range addresses {
			switch {
			case a.Kind == "the switch itself" || a.Kind == "invalid":
			case a.index == 0:
				nowhere[a.MAC] = true
			default:
				if devices[a.index] == nil {
					devices[a.index] = map[string]bool{}
				}
				devices[a.index][a.MAC] = true
			}
		}
		neighbors, err := s.neighbors()
		if err != nil || len(neighbors) == 0 {
			return err
		}
		local, err := s.localPorts()
		onPorts(neighbors, local)
		for _, n := range neighbors {
			explained[n.index], unclear = true, unclear || n.index == 0
		}
		return err
	})
	if err != nil {
		why := err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			why = "the switch did not give the whole answer in time."
		}
		r.unread = append(r.unread, "which ports have many devices")
		r.Notes = append(r.Notes, "Which ports have many devices could not be looked at: "+why)
		return
	}
	lacks := func(what string) bool { return slices.Contains(missing, what) }
	if lacks("addresses") || lacks("some addresses") || lacks("addresses of other VLANs") {
		r.unread = append(r.unread, "a part of the address table")
		r.Notes = append(r.Notes, "The switch does not show its whole address table. So there can be more ports with many devices than this report says.")
	}
	if len(nowhere) > 0 {
		r.unread = append(r.unread, "on which port some devices are")
		r.Notes = append(r.Notes, fmt.Sprintf("Devices that the switch saw without naming their port: %d. They are not in what this report says about ports with many devices.", len(nowhere)))
	}
	const unsure = "descriptions of its interfaces, and the port of a neighbor isn't sure without them. So "
	var many, behind []counted
	for _, f := range ports {
		n := len(devices[f.Index])
		port := counted{fmt.Sprintf("%s (%d)", checks.Name(f.Name), n), float64(n)}
		switch {
		case n < manyDevices:
		case explained[f.Index]:
			behind = append(behind, port)
		default:
			many = append(many, port)
		}
	}
	if len(many) > 0 {
		note := "The switch saw many devices behind these ports, and names no neighbor there: " + most(many) + ". This can be a server with virtual machines, an access point, or a small switch that nobody knows of."
		switch {
		case lacks("neighbors"):
			note += " The switch gives no data about neighbors at all, so it can also be a switch that everybody knows."
		case unclear:
			note += " Some neighbors are on ports that the switch does not name, so it can be one of those, too."
		case lacks(someDescriptions):
			note += " The switch doesn't tell all " + unsure + "it can be one of those, too."
		}
		r.Notes = append(r.Notes, note)
	}
	if len(behind) > 0 { // without the names of the neighbors, because they can say anything
		note := "Many devices are behind these ports, and a neighbor is there: " + most(behind) + ". This is normal for a port to another switch or an access point. list_neighbors shows what each neighbor says about itself, and nobody checks that."
		if lacks(someDescriptions) {
			note += " The switch doesn't tell all " + unsure + "the neighbor can be on another port."
		}
		r.Notes = append(r.Notes, note)
	}
}

// packets are counters of packets that belong together.
type packets []*uint64

func (p packets) sum() (n float64, known bool) {
	for _, part := range p {
		if part == nil {
			return 0, false
		}
		n += float64(*part)
	}
	return n, true
}

var packetCounters = []struct {
	oid snmp.OID
	to  func(f *Interface) **uint64
}{
	{oid("1.3.6.1.2.1.31.1.1.1.7"), func(f *Interface) **uint64 { return &f.in[0] }}, // IF-MIB, the 64-bit counters
	{oid("1.3.6.1.2.1.31.1.1.1.8"), func(f *Interface) **uint64 { return &f.in[1] }},
	{oid("1.3.6.1.2.1.31.1.1.1.9"), func(f *Interface) **uint64 { return &f.in[2] }},
	{oid("1.3.6.1.2.1.31.1.1.1.11"), func(f *Interface) **uint64 { return &f.out[0] }},
	{oid("1.3.6.1.2.1.31.1.1.1.12"), func(f *Interface) **uint64 { return &f.out[1] }},
	{oid("1.3.6.1.2.1.31.1.1.1.13"), func(f *Interface) **uint64 { return &f.out[2] }},
}

// percent cuts off and doesn't round, so that 0.99 is not shown as the limit it stays below.
func percent(share float64) string { return fmt.Sprintf("%.1f", math.Floor(share*1000)/10) }

func speedOf(f *Interface) string {
	if f.SpeedMbps == nil {
		return "The switch does not say its speed."
	}
	return fmt.Sprintf("Its speed is %d Mbit/s.", *f.SpeedMbps)
}

// counted is a port for a list that begins with the highest number, so that a long list doesn't cut it off.
type counted struct {
	text   string
	number float64
}

func most(all []counted) string {
	slices.SortStableFunc(all, func(a, b counted) int { return cmp.Compare(b.number, a.number) })
	texts := make([]string, len(all))
	for i, c := range all {
		texts[i] = c.text
	}
	return names(texts)
}

func names(all []string) string {
	if n := len(all) - shownNames; n > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(all[:shownNames], ", "), n)
	}
	return strings.Join(all, ", ")
}
