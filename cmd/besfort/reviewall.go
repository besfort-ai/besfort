// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/checks"
)

// shownHigh is how many findings of the highest severity stand at the top of the report for all devices.
const shownHigh = 20

// allReviewed is one device in the report for all of them.
type allReviewed struct {
	short struct { // what the reports of all kinds of devices have in common
		Counts     map[checks.Severity]int `json:"counts"`
		Findings   []checks.Finding        `json:"findings"`
		NotChecked []checks.Gap            `json:"not_checked"`
		itself
	}
	json []byte // the whole report of the device
	text string // the same for people
	gaps int
	err  error
}

// reviewAll reviews every device that has a review, and prints one report. A device that can't be reviewed stands in it
// with the reason, and the others still have theirs. With an old report, the new one says too what is new since then.
func reviewAll(ctx context.Context, log *audit.Log, d devices, asJSON bool, old *allReports, stdout io.Writer) error {
	all := d.reviews()
	if len(all) == 0 {
		return errNoReview
	}
	done := make([]allReviewed, len(all))
	var questions []func() checked
	for i, r := range all {
		questions = append(questions, func() checked {
			one := &done[i]
			var found []byte
			if found, one.gaps, one.err = r.reviewed(ctx, log); one.err != nil {
				return checked{}
			}
			if one.err = json.Unmarshal(found, &one.short); one.err == nil {
				one.json = found
				one.text, one.err = r.markdown(found)
			}
			return checked{}
		})
	}
	next := askAll(questions)
	for range questions {
		next()
	}
	if ctx.Err() != nil {
		return errStopped
	}

	// From here on the devices are only named, so each name is the one to show.
	names := make([]string, len(all))
	for i, r := range all {
		names[i] = r.device
	}
	for i, name := range shownNames(names) {
		all[i].device = name
	}
	failed, gaps := 0, false
	for i := range done {
		if errors.As(done[i].err, new(noRecord)) {
			return done[i].err // what isn't written down isn't shown
		}
		if done[i].err != nil {
			failed++
		}
		gaps = gaps || done[i].gaps > 0
	}
	if failed == len(all) {
		return fmt.Errorf("no device could be reviewed. The first one, %s: %w", all[0].device, done[0].err)
	}
	page := []byte(pageOfAll(all, done, notReviewed(d.withoutReview())+newSince(old, all, done)) + writtenBy())
	if asJSON {
		var err error
		if page, err = jsonOfAll(all, done); err != nil {
			return err
		}
	}
	if err := writeReport(page, stdout); err != nil {
		return err
	}
	switch {
	case failed > 0:
		return gapsError{fmt.Errorf("the report is there, but %d of %d devices have no report of their own in it; it says which and why", failed, len(all))}
	case gaps:
		return errGaps
	}
	return nil
}

// notReviewed is the note about the devices that have no review. Without such devices it is empty.
func notReviewed(names []string) string {
	if len(names) == 0 {
		return ""
	}
	names = shownNames(names)
	for i, name := range names {
		names[i] = checks.InMarkdown(name)
	}
	return "Not reviewed, because the relay has only general support for them: " + strings.Join(names, ", ") + ".\n\n"
}

// shownNames are the names of devices for a report, checked like every result: somebody can have pasted a key as a name.
// The notice in place of such a name gets a number from the second one on, so that two devices stay two.
func shownNames(names []string) []string {
	out, times := make([]string, len(names)), map[string]int{}
	for i, name := range names {
		out[i] = shown(name)
		if times[out[i]]++; times[out[i]] > 1 {
			out[i] = fmt.Sprintf("%s (%d)", out[i], times[out[i]])
		}
	}
	return out
}

// pageOfAll writes the report: the numbers of each device, the most serious findings, and then the report of each. news
// is what stands between the numbers and the findings, such as what is new since an older report.
func pageOfAll(all []*review, done []allReviewed, news string) string {
	var failed []string
	var table strings.Builder
	var calm []string                  // the devices with nothing serious, and how many findings of the next kind they have
	high := make([][]string, len(all)) // for each device, one line for each serious finding
	for i, r := range all {
		one, name := &done[i], checks.InMarkdown(r.device)
		if one.err != nil {
			failed = append(failed, fmt.Sprintf("- **%s** (%s): %s\n", name, r.kind, checks.InMarkdown(one.err.Error())))
			fmt.Fprintf(&table, "| %s | %s | ? | ? | ? | ? | no report |\n", name, r.kind)
			continue
		}
		fmt.Fprintf(&table, "| %s | %s |", name, r.kind)
		for _, s := range checks.Severities {
			fmt.Fprintf(&table, " %d |", one.short.Counts[s])
		}
		fmt.Fprintf(&table, " %d |\n", len(one.short.NotChecked))
		for _, f := range one.short.Findings {
			if f.Severity != checks.High {
				continue
			}
			high[i] = append(high[i], "- **"+name+":** "+inOneLine(f)+"\n")
		}
		if medium := one.short.Counts[checks.Medium]; high[i] == nil && medium > 0 {
			calm = append(calm, fmt.Sprintf("%s: %d", name, medium))
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Review of all devices\n\nGenerated %s. %d of %d devices have a report.\n\n", time.Now().UTC().Format("2 Jan 2006 15:04 MST"), len(all)-len(failed), len(all))
	b.WriteString("| Device | Kind | High | Medium | Low | Info | Not checked, or not completely |\n|---|---|---|---|---|---|---|\n" + table.String() + "\n")
	if failed != nil {
		b.WriteString("**These devices have no report:**\n\n" + strings.Join(failed, "") + "\n")
	}
	b.WriteString(news)
	if first, more := firstOnes(high, shownHigh); len(first) > 0 {
		b.WriteString("## Look at these first\n\n" + strings.Join(first, ""))
		if more > 0 {
			fmt.Fprintf(&b, "- And %d more, in the reports below.\n", more)
		}
		if calm != nil {
			b.WriteString("\nIn what was checked, other devices have nothing high, but findings that are medium. Look at these next: " + strings.Join(calm, ", ") + ".\n")
		}
		b.WriteString("\n")
	} else if calm != nil {
		b.WriteString("In what was checked, nothing is high. Look at the findings that are medium: " + strings.Join(calm, ", ") + ".\n\n")
	}
	for i := range done {
		if done[i].err == nil {
			b.WriteString("---\n\n" + strings.TrimRight(done[i].text, "\n") + "\n\n")
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// firstOnes takes one line from each device in turn until it has most of them, so that a device with many leaves room
// for the others. They come out device by device. More is how many lines are left.
func firstOnes(of [][]string, most int) (first []string, more int) {
	takes, room := make([]int, len(of)), most
	for took := true; took; {
		took = false
		for i := range of {
			if room > 0 && takes[i] < len(of[i]) {
				takes[i]++
				room--
				took = true
			}
		}
	}
	for i, lines := range of {
		first = append(first, lines[:takes[i]]...)
		more += len(lines) - takes[i]
	}
	return first, more
}
