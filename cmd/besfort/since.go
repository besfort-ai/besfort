// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/checks"
)

// reportsFormat is the number of the form of allReports. A file with a higher one comes from a newer relay.
const reportsFormat = 1

// mostOfReports is how large a file with reports can be. That of 1,000 findings has less than one MB.
const mostOfReports = 16 << 20

// allReports is what "besfort review --all --json" prints, and what --since reads.
type allReports struct {
	Format       int            `json:"besfort_reviews"`
	GeneratedAt  time.Time      `json:"generated_at"`
	RelayVersion string         `json:"relay_version"`
	Devices      []deviceReport `json:"devices"`
}

type deviceReport struct {
	Device string          `json:"device"`
	Kind   string          `json:"kind"`
	Checks []string        `json:"checks,omitempty"` // that the relay did or tried
	Report json.RawMessage `json:"report,omitempty"`
	Error  string          `json:"error,omitempty"` // why there is no report

	findings []checks.Finding
	gaps     []string // the checks without an answer, or with one that has gaps
	notes    []string
	self     string // how the device names itself. Empty: the report doesn't say it
}

func jsonOfAll(all []*review, done []allReviewed) ([]byte, error) {
	out := allReports{Format: reportsFormat, GeneratedAt: time.Now().UTC().Truncate(time.Second), RelayVersion: shownVersion(version)}
	for i, r := range all {
		one := deviceReport{Device: r.device, Kind: r.kind}
		if err := done[i].err; err != nil {
			one.Error = err.Error()
		} else {
			one.Checks, one.Report = idsOf(r.checks), done[i].json
		}
		out.Devices = append(out.Devices, one)
	}
	b, err := json.Marshal(out)
	return append(onlyASCII(b), '\n'), err
}

// onlyASCII writes every other letter in JSON as \u and its number. Windows PowerShell 5 changes such letters when it
// writes the output into a file, and then the same name would be another one the next time.
func onlyASCII(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, r := range string(b) {
		switch {
		case r < utf8.RuneSelf:
			out = utf8.AppendRune(out, r)
		case r < 0x10000:
			out = fmt.Appendf(out, `\u%04x`, r)
		default:
			high, low := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, high, low)
		}
	}
	return out
}

// asUTF8 undoes the two forms in which Windows PowerShell 5 writes a file: UTF-16, and UTF-8 with a mark in front.
func asUTF8(b []byte) []byte {
	if !bytes.HasPrefix(b, []byte{0xff, 0xfe}) {
		return bytes.TrimPrefix(b, []byte("\ufeff"))
	}
	var all []uint16
	for pair := range slices.Chunk(b[2:], 2) {
		if len(pair) == 2 {
			all = append(all, binary.LittleEndian.Uint16(pair))
		}
	}
	return []byte(string(utf16.Decode(all)))
}

func idsOf(all []*checks.Check) (ids []string) {
	for _, c := range all {
		ids = append(ids, c.ID)
	}
	return ids
}

// makeNew is for a file that nobody can compare with.
const makeNew = ". Make one for the next time: besfort review --all --json > FILE"

// readReports reads an older report. The person named the file, so nothing of its content stands in an error.
func readReports(path string) (*allReports, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, fmt.Errorf("the older report: %w", err)
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, mostOfReports+1))
	if err != nil {
		return nil, fmt.Errorf("the older report: %w", err)
	}
	var old allReports
	switch err := json.Unmarshal(asUTF8(b), &old); {
	case len(b) > mostOfReports:
		return nil, errors.New("the older report is too large" + makeNew)
	case err != nil || old.Format < 1 || old.GeneratedAt.IsZero():
		return nil, errors.New(`the file for --since is no report from "besfort review --all --json", or not a whole one`)
	case old.Format > reportsFormat:
		return nil, errors.New("the older report comes from a newer relay, and this one can't read it: update this relay")
	}
	seen := map[[2]string]bool{}
	for i := range old.Devices {
		d := &old.Devices[i]
		if seen[[2]string{d.Device, d.Kind}] {
			return nil, errors.New("the older report is damaged: a device is in it twice" + makeNew)
		}
		seen[[2]string{d.Device, d.Kind}] = true
		if d.Error != "" {
			continue
		}
		var has struct {
			Findings   *[]checks.Finding `json:"findings"`
			NotChecked *[]checks.Gap     `json:"not_checked"`
			itself
		}
		// Without its findings or gaps, too much of today would look new.
		if err := json.Unmarshal(d.Report, &has); err != nil || has.Findings == nil || has.NotChecked == nil || len(d.Checks) == 0 ||
			slices.ContainsFunc(*has.Findings, func(f checks.Finding) bool { return f.ID == "" }) {
			return nil, errors.New("the older report is damaged: a device in it has no list of findings, checks or gaps" + makeNew)
		}
		d.findings, d.gaps, d.notes, d.self = *has.Findings, gapsOf(*has.NotChecked), has.Notes, has.name()
	}
	return &old, nil
}

// itself is what a report says about its device, besides the findings.
type itself struct {
	Hostname string   `json:"hostname"` // of a FortiGate
	Domain   string   `json:"domain"`   // of an Active Directory
	Notes    []string `json:"notes"`
}

func (i itself) name() string { return cmp.Or(i.Hostname, i.Domain) }

func gapsOf(all []checks.Gap) (ids []string) {
	for _, g := range all {
		ids = append(ids, g.ID)
	}
	return ids
}

// news is what is different on one device.
type news struct {
	fresh, unsure, gone, unknown []checks.Finding
	changed, moved               [][2]checks.Finding // then and now. Those that moved are among stayed
	stayed                       int
}

// age is a time in a title that grows by itself. Every other number says something: a port, or how long a password has to be.
var age = regexp.MustCompile(`\b[0-9][0-9.,]* (second|minute|hour|day|week|month|year)s?\b`)

// place is that of a rule or a port forward in OPNsense, in front of its description. It changes when somebody puts in
// another one above it.
var place = regexp.MustCompile(`(?i)\b(rule|port forward) [0-9]+ \(`)

func withoutPlace(s string) string { return place.ReplaceAllString(s, "$1 (") }

// objectKey is a check and what it found something about.
type objectKey struct{ id, object string }

// names returns the names under which two reports of an OPNsense can be compared: a rule or a port forward without its place, when
// only one finding of the check on each side has this description.
func names(kind string, before, now []checks.Finding) func(checks.Finding) objectKey {
	short := func(f checks.Finding) (k objectKey, ok bool) {
		if at := place.FindStringIndex(f.Object); kind == "OPNsense" && at != nil && at[0] == 0 {
			return objectKey{f.ID, withoutPlace(f.Object)}, true
		}
		return objectKey{f.ID, f.Object}, false
	}
	then, today := map[objectKey]int{}, map[objectKey]int{}
	for _, f := range before {
		k, _ := short(f)
		then[k]++
	}
	for _, f := range now {
		k, _ := short(f)
		today[k]++
	}
	return func(f checks.Finding) objectKey {
		if k, ok := short(f); ok && then[k] == 1 && today[k] == 1 {
			return k
		}
		return objectKey{f.ID, f.Object}
	}
}

// compare tells the findings of one device apart. A finding is the same one when its check, its object, its severity and
// its title are, without an age in it. When a check has just one other finding about the same object, that one has
// changed. Two of them can have everything in common, so each one of before is there once.
//
// What nobody looked at says nothing: a finding of a check that had gaps before can be old, and one that a check with gaps
// no longer names can still be there.
func compare(kind string, before, now *deviceReport) (n news) {
	name := names(kind, before.findings, now.findings)
	type key struct {
		objectKey
		severity checks.Severity
		title    string
	}
	whole := func(f checks.Finding) key {
		k, title := name(f), f.Title
		if k.object != f.Object { // the title names the rule with its place too
			title = withoutPlace(title)
		}
		return key{k, f.Severity, age.ReplaceAllString(title, "$1")}
	}
	left, first := map[key]int{}, map[key]checks.Finding{}
	for _, f := range before.findings {
		k := whole(f)
		left[k]++
		first[k] = f
	}
	fresh := map[objectKey][]checks.Finding{}
	var rest, was []checks.Finding
	for _, f := range now.findings {
		if k := whole(f); left[k] > 0 {
			left[k]--
			n.stayed++
			if was := first[k]; was.Object != f.Object { // then there is only one
				n.moved = append(n.moved, [2]checks.Finding{was, f})
			}
			continue
		}
		rest = append(rest, f)
		fresh[name(f)] = append(fresh[name(f)], f)
	}
	old := map[objectKey]int{}
	for _, f := range before.findings {
		if k := whole(f); left[k] > 0 {
			left[k]--
			was = append(was, f)
			old[name(f)]++
		}
	}
	changed := func(f checks.Finding) bool { return len(fresh[name(f)]) == 1 && old[name(f)] == 1 }
	for _, f := range rest {
		switch {
		case changed(f):
		case !slices.Contains(before.Checks, f.ID) || slices.Contains(before.gaps, f.ID):
			n.unsure = append(n.unsure, f)
		default:
			n.fresh = append(n.fresh, f)
		}
	}
	for _, f := range was {
		switch {
		case changed(f):
			n.changed = append(n.changed, [2]checks.Finding{f, fresh[name(f)][0]})
		case !slices.Contains(now.Checks, f.ID) || slices.Contains(now.gaps, f.ID):
			n.unknown = append(n.unknown, f)
		default:
			n.gone = append(n.gone, f)
		}
	}
	return n
}

// notedNow returns the notes of today that weren't there word for word. A number in one can be that of a port.
func notedNow(before, now []string) []string {
	return slices.DeleteFunc(slices.Clone(now), func(n string) bool { return slices.Contains(before, n) })
}

// asWritten is a text of the older file for the page. Somebody can have changed that file, so it is checked like the answer
// of a device.
func asWritten(s string) string { return checks.InMarkdown(shown(s)) }

// asFound is a finding of the older file for the page.
func asFound(f checks.Finding) checks.Finding {
	return checks.Finding{ID: shown(f.ID), Object: shown(f.Object), Title: shown(f.Title), Severity: checks.Severity(shown(string(f.Severity)))}
}

// newSince writes what is different from the older report, and nothing without one.
func newSince(old *allReports, all []*review, done []allReviewed) string {
	if old == nil {
		return ""
	}
	type name struct{ device, kind string }
	before := map[name]*deviceReport{}
	// An older report can have the names as they are in the config, and the devices of today have those to show.
	var then []string
	for _, d := range old.Devices {
		then = append(then, d.Device)
	}
	then = shownNames(then)
	for i := range old.Devices {
		before[name{then[i], old.Devices[i].Kind}] = &old.Devices[i]
	}
	var table, fresh, unsure, changed, moved, gone, noted, unknown, other strings.Builder
	for i, r := range all {
		k, device := name{r.device, r.kind}, checks.InMarkdown(r.device)
		was := before[k]
		delete(before, k)
		switch {
		case was == nil:
			fmt.Fprintf(&other, "- **%s** (%s) isn't in the older report.\n", device, r.kind)
			continue
		case was.Error != "":
			fmt.Fprintf(&other, "- **%s** (%s) had no report then.\n", device, r.kind)
			continue
		case done[i].err != nil:
			fmt.Fprintf(&other, "- **%s** (%s) has no report now. The older one had %s, and nobody knows whether they are still there.\n", device, r.kind, findings(len(was.findings)))
			continue
		}
		today := done[i].short
		if self := today.name(); was.self != "" && self != "" && was.self != self {
			fmt.Fprintf(&other, "- **%s** (%s) named itself %s then and %s now. So it may be another device.\n", device, r.kind, asWritten(was.self), checks.InMarkdown(self))
			continue
		}
		n := compare(r.kind, was, &deviceReport{Checks: idsOf(r.checks), findings: today.Findings, gaps: gapsOf(today.NotChecked)})
		fmt.Fprintf(&table, "| %s | %s | %d | %d | %d | %d | %d | %d |\n", device, r.kind, len(n.fresh), len(n.unsure), len(n.changed), len(n.gone), len(n.unknown), n.stayed)
		for _, f := range n.changed {
			fmt.Fprintf(&changed, "- **%s:** %s, %s. Then: %s, %s\n", device, inOneLine(f[1]), f[1].Severity, asWritten(f[0].Title), asWritten(string(f[0].Severity)))
		}
		for _, f := range n.moved {
			fmt.Fprintf(&moved, "- **%s:** %s, now %s (%s)\n", device, asWritten(f[0].Object), checks.InMarkdown(f[1].Object), f[1].ID)
		}
		if len(n.gone) > 0 {
			for _, note := range notedNow(was.notes, today.Notes) {
				fmt.Fprintf(&noted, "- **%s:** %s\n", device, checks.InMarkdown(note))
			}
		}
		for _, old := range [][]checks.Finding{n.gone, n.unknown} {
			for i := range old {
				old[i] = asFound(old[i])
			}
		}
		for list, of := range map[*strings.Builder][]checks.Finding{&fresh: n.fresh, &unsure: n.unsure, &gone: n.gone, &unknown: n.unknown} {
			for _, f := range of {
				list.WriteString("- **" + device + ":** " + inOneLine(f) + "\n")
			}
		}
	}
	for i := range old.Devices {
		d := &old.Devices[i]
		if before[name{then[i], d.Kind}] == d {
			fmt.Fprintf(&other, "- **%s** (%s) is only in the older report, with %s.\n", checks.InMarkdown(then[i]), asWritten(d.Kind), findings(len(d.findings)))
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "## What is new since %s\n\n", old.GeneratedAt.UTC().Format("2 Jan 2006 15:04 MST"))
	if old.RelayVersion != shownVersion(version) {
		fmt.Fprintf(&b, "The older report is from besfort %s. So a finding can also be new or gone because a check looks at something else now.\n\n", asWritten(old.RelayVersion))
	}
	if table.Len() > 0 {
		b.WriteString("| Device | Kind | New | Perhaps new | Changed | No longer found | Not known | Still there |\n|---|---|---|---|---|---|---|---|\n" + table.String() + "\n")
	}
	for _, part := range []struct {
		title string
		list  *strings.Builder
	}{
		{"New", &fresh},
		{"Perhaps new: the relay didn't look at this then, or not completely", &unsure},
		{"Changed: the same check says something else about the same object", &changed},
		{"Counted as still there: the same check and description, at another place in the list", &moved},
		{"No longer found: repaired, or not visible any more", &gone},
		{"These devices also have notes in their report that they didn't have then. One can be the reason", &noted},
		{"Not known: it was there then, and now the check wasn't done, or not completely", &unknown},
		{"Not compared", &other},
	} {
		if part.list.Len() > 0 {
			b.WriteString("### " + part.title + "\n\n" + part.list.String() + "\n")
		}
	}
	b.WriteString("Two findings belong together when their check and the name of what they are about are the same. So a rule with a new name is no longer found and new. " +
		"In OPNsense, the place of a rule or a port forward doesn't count, as long as only one finding of the check has its description. " +
		"When only an age is different, such as 3 days and then 10, or only the details, the finding counts as still there. " +
		"The devices are compared by their names in the config. Only a FortiGate and an Active Directory also say their own name.\n\n")
	return b.String()
}

func findings(n int) string {
	if n == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", n)
}

// inOneLine names a finding: its title, the object when the title doesn't have it, and the check.
func inOneLine(f checks.Finding) string {
	line := checks.InMarkdown(f.Title)
	if f.Object != "" && !strings.Contains(strings.ToLower(f.Title), strings.ToLower(f.Object)) {
		line += ", " + checks.InMarkdown(f.Object)
	}
	return line + " (" + checks.InMarkdown(f.ID) + ")"
}
