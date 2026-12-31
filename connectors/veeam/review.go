// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	// shownNames is how many names one sentence has.
	shownNames = 20
	// anywhere is how far a time without a zone can be from the same time in UTC.
	anywhere = 14 * time.Hour
	// longRun is from when on a run that isn't over is worth a look.
	longRun = 24 * time.Hour
	// reviewTime is how long a review asks for machines when nothing else ends it, as in a terminal.
	reviewTime = 30 * time.Minute
)

// Report is the result of the review. The relay computes it; the model only explains it.
type Report struct {
	Summary     string         `json:"summary,omitempty"` // how bad it is, about the whole review
	Device      string         `json:"device"`
	ServerTime  string         `json:"server_time"`
	GeneratedAt time.Time      `json:"generated_at"`
	Machines    int            `json:"machines_reviewed"`
	Jobs        int            `json:"jobs_reviewed"`
	Storage     int            `json:"storage_reviewed"`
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

	places  []repository      // the list of storage, or nil when the relay doesn't have it
	backups map[string]string // the storage of each backup, or nil when the relay doesn't have the list
	labels  map[string]int    // how many findings have this name

	unread []string // what could not be judged and stands only in the notes, for the summary
}

// Review runs all checks on one server and returns every finding.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.review(ctx)
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	return checks.Report{
		Heading: fmt.Sprintf("# Veeam review: %s\n\nGenerated %s. Machines and shares: %d. Jobs: %d. Storage: %d.",
			r.Device, r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Machines, r.Jobs, r.Storage),
		Counts: r.Counts, NotChecked: r.NotChecked, Findings: r.Findings, Checks: r.Checks, Notes: r.Notes,
	}.Markdown()
}

// WithoutObjects is the same page without them, for when it gets too large.
func (r *Report) WithoutObjects() any {
	page := *r
	page.Findings = checks.WithoutObjects(r.Findings)
	return &page
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, checks.Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

// unclear is a gap that names what it is about.
func (r *Report) unclear(names []string, reason string, all ...*checks.Check) {
	if len(names) > 0 {
		r.gap(reason+": "+some(names)+".", all...)
	}
}

// found is a finding about one thing. values are what the check looked at besides its ID.
func (r *Report) found(c *checks.Check, severity checks.Severity, object, title, detail, id string, values ...any) *checks.Finding {
	f := c.Found(object, title, detail)
	f.Severity = severity
	f.About(object, id, values...)
	r.labels[c.ID+checks.ObjectName(object)]++
	r.Findings = append(r.Findings, f)
	return &r.Findings[len(r.Findings)-1]
}

func label(name string) string { return cmp.Or(checks.Name(strings.TrimSpace(name)), "without a name") }

func (c *Client) review(ctx context.Context) (*Report, error) {
	k, err := c.clock(ctx)
	if err != nil {
		return nil, err
	}
	r := &Report{Device: c.name, ServerTime: k.String(), GeneratedAt: time.Now().UTC(), Counts: map[string]int{}, CountsByID: map[string]int{},
		NotChecked: []checks.Gap{}, Findings: []checks.Finding{}, Notes: []string{}, labels: map[string]int{}}
	// The short lists come first, so that many machines can't take the time away from them.
	failed := 0
	for _, part := range []struct {
		what   string
		read   func(context.Context, *clock, *Report) error
		checks []*checks.Check
	}{
		{"jobs", c.reviewJobs, []*checks.Check{checkDisabled}},
		{"storage", c.reviewStorage, []*checks.Check{checkSpace, checkOffline}},
		{"backups", c.reviewBackups, []*checks.Check{checkOnePlace}},
		{"runs", c.reviewRuns, []*checks.Check{checkFails}},
		{"machines", c.reviewMachines, []*checks.Check{checkNoCopy, checkBadCopy, checkOldCopy, checkOnePlace}},
	} {
		if err = part.read(ctx, k, r); err == nil {
			continue
		}
		if part.what != "backups" { // that list alone says nothing
			failed++
		}
		if ctx.Err() != nil || failed == 4 {
			return nil, err
		}
		r.gap("The list of "+part.what+" could not be read: "+err.Error(), part.checks...)
	}

	for i := range r.Findings {
		f := &r.Findings[i]
		f.Unclear(r.labels[f.ID+checks.ObjectName(f.Object)] > 1) // two with one name, and a server would keep only the last
		r.Counts[string(f.Severity)]++
		r.CountsByID[f.ID]++
	}
	slices.SortStableFunc(r.Findings, func(a, b checks.Finding) int {
		return cmp.Or(cmp.Compare(slices.Index(checks.Severities, a.Severity), slices.Index(checks.Severities, b.Severity)), cmp.Compare(a.ID, b.ID))
	})
	slices.SortStableFunc(r.NotChecked, func(a, b checks.Gap) int { return cmp.Compare(a.ID, b.ID) })
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f checks.Finding) string { return f.ID })
	r.Total = len(r.Findings)
	r.Notes = append(r.Notes, "The relay only read what Veeam says about itself. No finding doesn't prove that a restore works or that everything is backed up: a machine that nobody added to a job is in no list.")
	if err := checks.Sentences(ctx, r.Findings, r.NotChecked, r.Notes); err != nil {
		return nil, err
	}
	r.Summary = checks.Summary(r.Checks, append(checks.GapTitles(r.NotChecked), r.unread...), r.Findings)
	return r, nil
}

func (c *Client) reviewJobs(ctx context.Context, _ *clock, r *Report) error {
	all, err := list[jobState](ctx, c, jobsPath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return err
	}
	if r.Jobs = len(all); r.Jobs == 0 {
		r.gap("The server names no job. Maybe the application of the relay may not see it.", checkDisabled)
	}
	var unclear, failed, warned, unsaid, running, never []string
	for _, j := range all {
		name := label(j.Name)
		switch j.status() {
		case "Disabled":
			r.found(checkDisabled, checkDisabled.Severity, "job "+name, "The job "+name+" is disabled", "Kind: "+cmp.Or(checks.Name(j.Type), notKnown)+". It doesn't run by itself.", j.ID)
		case notKnown:
			unclear = append(unclear, name)
		}
		switch j.lastResult() {
		case "Failed":
			failed = append(failed, name)
		case "Warning":
			warned = append(warned, name)
		case notKnown:
			if j.status() != notKnown { // named already
				unsaid = append(unsaid, name)
			}
		case stillRunning:
			running = append(running, name)
		case "none":
			if j.status() == "Disabled" { // a finding already
				continue
			}
			if j.NextRun == "" || strings.HasPrefix(j.NextRun, "0001-") {
				name += " (and no next run is planned)"
			}
			never = append(never, name)
		}
	}
	r.unclear(unclear, "Veeam gives a status that the relay doesn't know for these jobs", checkDisabled)
	// Both can hide a machine that no other list names.
	r.unclear(never, "These jobs never ran, so nobody can say whether their machines have a copy", checkNoCopy)
	r.unclear(unsaid, "The relay doesn't know the last result of these jobs", checkFails)
	for _, one := range []struct {
		what  string
		names []string
	}{
		{"Jobs whose last run failed", failed}, {"Jobs whose last run had a warning. It can mean that a machine was left out, so look at the message in Veeam", warned}, {"Jobs that run now, so nobody knows yet how it ends", running},
	} {
		if len(one.names) > 0 {
			r.Notes = append(r.Notes, one.what+": "+some(one.names)+".")
		}
	}
	return nil
}

func (c *Client) reviewStorage(ctx context.Context, k *clock, r *Report) error {
	all, err := list[repository](ctx, c, storagePath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return err
	}
	r.places = append([]repository{}, all...)
	if r.Storage = len(all); r.Storage == 0 {
		r.gap("The server names no storage for backups. Maybe the application of the relay may not see it.", checkSpace, checkOffline)
	}
	var away, taken, noState, noNumber []string
	var out []repository // in the order of taken
	var swapped map[string]bool
	if slices.ContainsFunc(all, func(r repository) bool { return r.state() == offline }) {
		if swapped, err = c.swapped(ctx); ctx.Err() != nil {
			return err
		} else if err != nil {
			r.gap("The relay could not read whether storage is set up for drives that somebody swaps: "+err.Error(), checkOffline)
		}
	}
	for _, one := range all {
		name := label(one.Name)
		object, of := "storage "+name, ""
		if larger, _ := one.part(); larger != "" {
			of = " It is a part of " + label(larger) + "."
		}
		switch one.state() {
		case offline:
			if swapped[one.ID] {
				taken, out = append(taken, name), append(out, one)
				continue
			}
			r.found(checkOffline, checkOffline.Severity, object, "The storage "+name+" is offline", "Veeam says that it isn't online."+of, one.ID)
			away = append(away, name)
			continue // its numbers can be old
		case notKnown:
			noState = append(noState, name)
		}
		_, _, _, percent := one.space()
		switch {
		case percent == nil:
			noNumber = append(noNumber, name)
		case *percent < littleSpace:
			severity := checkSpace.Severity
			if *percent < noSpace {
				severity = checks.High
			}
			f := r.found(checkSpace, severity, object, "The storage "+name+" is nearly full", fmt.Sprintf("Free: %.1f percent of %.0f GB.%s", math.Floor(*percent*10+1e-9)/10, *one.Capacity, of), one.ID, string(severity))
			if *percent < fullUp { // an accepted finding is open again then
				f.About(object+" (below 1 percent)", one.ID, "full")
			}
		}
	}
	r.unclear(noState, "Veeam doesn't say whether these are online", checkOffline)
	dated := slices.Clone(taken)
	if len(out) > 0 {
		newest, _, err := c.newestOn(ctx, k, out, askTime/3) // without an answer, it says that the time is not known
		if err != nil {
			return err
		}
		for i, at := range newest {
			switch at {
			case "": // a part of a larger place
			case noCopy, noGoodCopy:
				dated[i] += " (" + at + ")"
			default:
				dated[i] += " (newest copy: " + at + ")"
			}
		}
	}
	r.unclear(dated, "These are offline, and set up for drives that somebody swaps, so that can be right. Look whether the copies are as new as they should be", checkOffline)
	r.unclear(slices.Concat(away, taken), "These are offline, so how much is free there can be an old number", checkSpace)
	r.unclear(noNumber, "Veeam sends no number for the free space, or one that can't be right. For storage in a cloud that may be normal", checkSpace)
	return nil
}

// thing is a machine or a share by its name. Two backups can hold the same one, and then it stands in the lists twice.
func thing(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func (c *Client) reviewRuns(ctx context.Context, k *clock, r *Report) error {
	since := k.at.Add(-mostDays * 24 * time.Hour).Truncate(time.Second)
	sent, err := list[task](ctx, c, runsPath, url.Values{
		"orderColumn": {"CreationTime"}, "typeFilter": {"Backup"}, "createdAfterFilter": {since.Format("2006-01-02T15:04:05-07:00")},
	})
	if err != nil {
		return err
	}
	byName, order := map[string][]task{}, []string{}
	others, othersFailed := 0, 0
	for _, t := range sent {
		if at, zone, ok := parse(t.Created); ok && zone && at.Before(since) {
			continue
		}
		if t.other() || t.Type != "" && t.Type != "Backup" {
			if others++; t.result() == "Failed" {
				othersFailed++
			}
			continue
		}
		key := thing(t.Name)
		if byName[key] == nil {
			order = append(order, key)
		}
		byName[key] = append(byName[key], t)
	}
	if len(order) == 0 {
		r.gap(fmt.Sprintf("Veeam names no backup of a whole machine or share that began in the last %d days.", mostDays), checkFails)
	}
	var unclear, sometimes, repaired, warned, stopped, long []string
	for _, key := range order {
		name := cmp.Or(checks.Name(strings.TrimSpace(byName[key][0].Name)), "a machine without a name")
		h := historyOf(byName[key], k.now())
		switch {
		case key == "" || h.unclear: // without a name, nobody knows whose they are
			unclear = append(unclear, name)
			continue
		case h.streak.again():
			before := fmt.Sprintf("In the last %d days, no other one ended well.", mostDays)
			if !h.good.IsZero() {
				before = "Before that, one on " + h.good.Format("2 Jan 2006") + " didn't fail."
			}
			f := r.found(checkFails, checkFails.Severity, "backup of "+name, "The backup of "+name+" fails again and again",
				fmt.Sprintf("Failed: %d times, first on %s and last on %s. %s", h.streak.count, h.streak.first.Format("2 Jan 2006"), h.streak.last.Format("2 Jan 2006"), before), key)
			// This one is there only as long as the good run is in the list. When it is too old for that, an accepted finding
			// stays accepted, and a new good run in between opens it again.
			if !h.good.IsZero() {
				f.About("backup of "+name+" (after a good one on "+h.good.Format("2 Jan 2006 15:04")+")", key, h.good.Format(withoutZone))
			}
		case h.failed.again() && h.firstGood.Before(h.failed.last):
			sometimes = append(sometimes, name)
		case h.failed.again() && !h.success.After(h.failed.last):
			warned = append(warned, name)
		case h.failed.again():
			repaired = append(repaired, name)
		case h.canceled:
			stopped = append(stopped, name)
		}
		if h.long {
			long = append(long, name)
		}
	}
	r.unclear(unclear, "Veeam gives a result or a time that the relay doesn't know for runs of these", checkFails)
	r.unclear(sometimes, "Veeam's list of runs doesn't name the job. These failed on several days, while others with the same name went well or had only a warning. So either they fail only sometimes, or two jobs or two machines have this name, and one of them always fails", checkFails)
	r.unclear(warned, "These failed on several days, and since then none went well without a warning. A run with a warning can have left out the machine, so look at its message in Veeam", checkFails)
	if len(repaired) > 0 {
		r.Notes = append(r.Notes, "Backups that failed on several days, and since then at least one went well: "+some(repaired)+".")
	}
	if len(stopped) > 0 {
		r.Notes = append(r.Notes, "Backups that were canceled, and none went well since: "+some(stopped)+".")
	}
	if len(long) > 0 {
		r.Notes = append(r.Notes, "Backups that began more than a day ago and aren't over: "+some(long)+".")
	}
	if othersFailed > 0 {
		r.unread = append(r.unread, "failed runs that may be no whole backup")
	}
	if others > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("Runs that may be no backup of a whole machine or share, such as copies, backups of logs, clean-ups and parts of a machine: %d. Failed among them: %d. The review doesn't judge them.", others, othersFailed))
	}
	return nil
}

// failures are failed runs one after the other.
type failures struct {
	count       int
	first, last time.Time
}

func (f *failures) add(at time.Time) {
	if f.count++; f.first.IsZero() || at.Before(f.first) {
		f.first = at
	}
	if at.After(f.last) {
		f.last = at
	}
}

func (f *failures) again() bool { return f.count > 1 && f.last.Sub(f.first) >= again }

// history is what the runs with one name say together.
type history struct {
	unclear bool      // a time, or a result after the last good run, that nobody knows
	good    time.Time // the last one that didn't fail
	// The first one of these. When a backup failed after it, too, two jobs can have this name, and one of them always fails.
	firstGood time.Time
	streak    failures  // since then
	failed    failures  // all of them
	canceled  bool      // since the last good one
	success   time.Time // the last one without a warning
	long      bool      // one goes on for more than a day
}

func historyOf(runs []task, now time.Time) (h history) {
	// The times count mostly against each other, so they need no zone. But with both kinds nobody knows the order.
	at, zoned := make([]time.Time, len(runs)), 0
	for i, t := range runs {
		when, zone, ok := parse(t.Created)
		if at[i] = when; zone {
			zoned++
		}
		h.unclear = h.unclear || !ok
	}
	h.unclear = h.unclear || zoned != 0 && zoned != len(runs)
	apart := time.Duration(0)
	if zoned == 0 {
		apart = anywhere
	}
	for i, t := range runs {
		h.unclear = h.unclear || at[i].After(now.Add(drift+apart)) // it can't have begun yet
		if result := t.result(); result == "Success" || result == "Warning" {
			if at[i].After(h.good) {
				h.good = at[i]
			}
			if result == "Success" && at[i].After(h.success) {
				h.success = at[i]
			}
			if h.firstGood.IsZero() || at[i].Before(h.firstGood) {
				h.firstGood = at[i]
			}
		}
	}
	for i, t := range runs {
		since, result := at[i].After(h.good), t.result()
		switch result {
		case "Failed":
			h.failed.add(at[i])
			if since {
				h.streak.add(at[i])
			}
		case canceled:
			h.canceled = h.canceled || since
		case notFinished:
			h.long = h.long || now.Sub(at[i]) > longRun+apart
		case notKnown:
			h.unclear = h.unclear || since
		}
	}
	return h
}

// same is what two entries have in common when they are surely the same machine in two backups. A share, a template and a
// machine can have one name, and so can two machines.
func (o object) same() string {
	if thing(o.Name) == "" || strings.Trim(o.PlatformID, "0-") == "" || strings.Trim(o.ObjectID, "0-") == "" { // zeros are an ID that nobody gave
		return "\x00" + o.ID
	}
	return strings.Join([]string{thing(o.Name), o.Type, o.Platform, o.PlatformID, o.ObjectID}, "\x00")
}

func (c *Client) reviewMachines(ctx context.Context, k *clock, r *Report) error {
	all, owners, err := c.machinesWithBackup(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		r.gap("The server names no machine with a backup. Maybe the application of the relay may not see it.", checkNoCopy, checkBadCopy, checkOldCopy, checkOnePlace)
	}
	slices.SortStableFunc(all, func(a, b object) int { return a.urgent() - b.urgent() })
	machines, err := c.newestOf(ctx, k, all, owners, c.reviewFor, true)
	if err != nil {
		return err
	}
	together, order, named := map[string][]int{}, []string{}, map[string]int{}
	for i, o := range all {
		key := o.same()
		if together[key] == nil {
			order = append(order, key)
			named[thing(o.Name)]++
		}
		together[key] = append(together[key], i)
	}
	r.Machines = len(order)
	var late, unclear, noAge, shares, behind []string
	var each []machine
	for _, key := range order {
		first := all[together[key][0]]
		name := cmp.Or(checks.Name(strings.TrimSpace(first.Name)), "a machine without a name")
		if thing(first.Name) != "" && named[thing(first.Name)] > 1 { // so that somebody can tell them apart
			name += " (" + cmp.Or(checks.Name(first.Platform), "platform not known") + ")"
		}
		object, id := "backup of "+name, ""
		var ids, bad, times []string
		copies, counted, without, asked, unknown, marked := 0, true, false, true, false, false
		var good []Machine
		for _, i := range together[key] {
			m := machines[i]
			ids = append(ids, all[i].ID)
			switch m.State {
			case goodCopy, noCheck:
				good = append(good, m)
				if m.State == noCheck {
					shares = append(shares, name)
				}
			case markedCopy, brokenCopy, snapshot:
				text := m.State
				if m.State == markedCopy {
					text = "marked as " + m.Malware
					marked = marked || m.Malware != "Informative"
				}
				bad, times = append(bad, text+", from "+day(m)), append(times, m.State+m.Malware+cmp.Or(m.NewestSent, m.Newest))
			case noCopy, noGoodCopy:
				if without = true; m.Copies != nil {
					copies += *m.Copies
				} else {
					counted = false
				}
			default:
				unknown = true
				asked = asked && m.Reason != noTime
			}
		}
		slices.Sort(ids)
		slices.Sort(times)
		if id = strings.Join(ids, " "); slices.Contains(ids, "") {
			id = "" // then nobody can accept it
		}
		each = append(each, machine{name, first.Name, id, together[key]})
		if len(bad) > 0 {
			severity, rest := checkBadCopy.Severity, " The relay didn't look for an older one."
			if marked {
				severity = checks.High
			}
			if len(good) > 0 {
				rest = " Another backup has a good copy of it."
			}
			r.found(checkBadCopy, severity, object, "The newest copy of "+name+" is not a good one", "Newest copy: "+strings.Join(bad, "; ")+"."+rest, id, string(severity), times, len(good) > 0)
		}
		switch {
		case !asked:
			late = append(late, name)
		case unknown:
			unclear = append(unclear, name)
		case len(good) > 0:
			var newest time.Time
			var one Machine
			known, old := true, false
			for _, m := range good {
				at, _, ok := parse(m.Newest)
				if m.AgeHours == nil || !ok {
					known = false
					continue
				}
				old = old || k.at.Sub(at) > oldCopy
				if at.After(newest) {
					newest, one = at, m
				}
			}
			switch age := k.at.Sub(newest); {
			case !newest.IsZero() && age <= oldCopy:
				if old || without || !known {
					behind = append(behind, name)
				}
			case !known:
				noAge = append(noAge, name)
			default:
				severity := checkOldCopy.Severity
				if age > lostCopy {
					severity = checks.High
				}
				r.found(checkOldCopy, severity, object, "The newest good copy of "+name+" is old", fmt.Sprintf("It is from %s, %d days ago.", day(one), int(age/(24*time.Hour))), id, string(severity), one.Newest)
			}
		case len(bad) == 0:
			detail, what := "Veeam has no copy of it.", "none"
			switch {
			case copies > 0:
				detail, what = "Veeam calls each of its copies corrupted or incomplete.", "only bad ones"
				if counted {
					detail = fmt.Sprintf("Copies: %d. Veeam calls each of them corrupted or incomplete.", copies)
				}
			case !counted:
				detail, what = "Veeam names no good one, and doesn't say whether it has others.", notKnown
			}
			r.found(checkNoCopy, checkNoCopy.Severity, object, "There is no good copy of "+name, detail, id, what)
		}
	}
	three := []*checks.Check{checkNoCopy, checkBadCopy, checkOldCopy}
	if len(late) > 0 {
		r.gap(fmt.Sprintf("Only in part: the time was over before the relay had asked for %d of %d. A review in a terminal has more time.", len(late), r.Machines), three...)
	}
	r.unclear(unclear, "Veeam didn't answer the question for the newest copy of these, or gave an answer that the relay doesn't know", three...)
	reason := "Nobody can say how old the newest copy of these is, because its time has no time zone or can't be right"
	if k.differ != 0 {
		reason = "The clocks of the server and the relay differ, so nobody can say how old the newest copy of these is"
	}
	r.unclear(noAge, reason, checkOldCopy)
	if len(behind) > 0 {
		r.Notes = append(r.Notes, "Machines with a new good copy in one backup, while another backup of the same machine has only an old one, none, or one whose age isn't known: "+some(behind)+". That is normal when somebody moved the machine to another job.")
	}
	if all := slices.Compact(shares); len(all) > 0 {
		r.unread = append(r.unread, "whether copies of shares are corrupted")
		r.Notes = append(r.Notes, "Shares, or maybe one: "+some(all)+". For them, Veeam doesn't say whether a copy is corrupted.")
	}
	r.reviewPlaces(k, all, machines, each)
	return nil
}

// day is when the newest copy was made, for a sentence.
func day(m Machine) string {
	if at, _, ok := parse(cmp.Or(m.NewestSent, m.Newest)); ok {
		return at.Format("2 Jan 2006")
	}
	return "a day that is not known"
}

func some(all []string) string {
	if n := len(all) - shownNames; n > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(all[:shownNames], ", "), n)
	}
	return strings.Join(all, ", ")
}

func (c *Connector) reviewTool() *sdk.Tool {
	return sdk.MustTool("review_backups", "Review backups",
		forVeeam+"What should worry me? Looks for machines without a good copy, newest copies that are old or have a malware mark, backups that fail again and again, disabled jobs, storage that is nearly full or offline, and machines whose copies are all in one place. "+
			"Findings come worst first; why each matters and how to fix it stands once for each check. not_checked names what could not be looked at: tell the user, and also what notes says about backups, jobs and machines. "+noProof,
		sdk.Read, func(ctx context.Context, a JobArgs) (any, error) {
			if a.Offset < 0 || a.Limit < 0 {
				return nil, errNegative
			}
			r, err := c.Review(ctx, a.Device)
			if err != nil {
				return nil, err
			}
			var page Page
			r.Findings, page = part(r.Findings, a.Offset, a.Limit)
			r.Offset, r.More = page.Offset, page.More
			if fingerprint := sdk.Fingerprint(ctx); fingerprint != nil {
				r.Findings = checks.WithObjects(ctx, r.Device, r.Findings, fingerprint)
			}
			return r, nil
		})
}
