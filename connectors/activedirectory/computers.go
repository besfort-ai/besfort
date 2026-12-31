// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// soon is how many days before the end of the free updates the relay begins to say so. A new server
// takes a company months.
const soon = 180

// supportEnd is when Microsoft stops free updates for a system. The first match counts.
var supportEnd = []struct{ system, end string }{
	{"Windows 2000", "2010-07-13"}, {"Windows Server 2003", "2015-07-14"}, {"Windows Server 2008", "2020-01-14"}, {"Windows Server 2012", "2023-10-10"},
	{"Windows Server 2016", "2027-01-12"}, {"Windows Server 2019", "2029-01-09"}, {"Windows Server 2022", "2031-10-14"}, {"Windows Server 2025", "2034-11-14"},
	{"Windows XP", "2014-04-08"}, {"Windows Vista", "2017-04-11"}, {"Windows 7", "2020-01-14"}, {"Windows 8.1", "2023-01-10"}, {"Windows 8", "2016-01-12"},
	{"Windows 10", "2025-10-14"}, // its last version; older ones ended earlier
}

// longSupport are the versions of Windows with long-term support (LTSB, LTSC), by the number in
// brackets of their version. IoT is for the edition with that word in its name.
var longSupport = []struct{ build, end, iot string }{
	{"(10240)", "2025-10-14", "2025-10-14"}, {"(14393)", "2026-10-13", "2026-10-13"}, {"(17763)", "2029-01-09", "2029-01-09"},
	{"(19044)", "2027-01-12", "2032-01-13"}, {"(26100)", "2029-10-09", "2034-10-10"},
}

// windows11 are its versions by the number in brackets. Enterprise and Education get updates a year longer than Pro.
var windows11 = []struct{ build, name, pro, enterprise string }{
	{"(22000)", "21H2", "2023-10-10", "2024-10-08"}, {"(22621)", "22H2", "2024-10-08", "2025-10-14"}, {"(22631)", "23H2", "2025-11-11", "2026-11-10"},
	{"(26100)", "24H2", "2026-10-13", "2027-10-12"}, {"(26200)", "25H2", "2027-10-12", "2028-10-10"}, {"(28000)", "26H1", "2028-03-14", "2029-03-13"},
	{"(26300)", "26H2", "2028-10-10", "2029-10-09"},
}

// supportEnds is the last day with free updates, for Windows 11 with the name of the version. It isn't judged for
// a system, a version or an edition that is not in the lists above.
func supportEnds(system, version string) (end, release string, judged bool) {
	plain := strings.NewReplacer("®", "", "Hyper-V Server", "Windows Server", "Windows Storage Server", "Windows Server").Replace(system)
	if strings.Contains(plain, "LTS") {
		for _, s := range longSupport {
			if strings.Contains(version, s.build) {
				if strings.Contains(plain, "IoT") {
					return s.iot, "", true
				}
				return s.end, "", true
			}
		}
		return "", "", false
	}
	if edition, ok := strings.CutPrefix(plain, "Windows 11 "); ok {
		edition = strings.TrimPrefix(edition, "IoT ")
		for _, s := range windows11 {
			switch {
			case !strings.Contains(version, s.build):
			case strings.HasPrefix(edition, "Pro"): // also Pro Education
				return s.pro, "version " + s.name, true
			case strings.HasPrefix(edition, "Enterprise"), strings.HasPrefix(edition, "Education"):
				return s.enterprise, "version " + s.name, true
			}
		}
		return "", "", false
	}
	for _, s := range supportEnd {
		if strings.HasPrefix(plain, s.system) {
			return s.end, "", true
		}
	}
	return "", "", false
}

// judge says whether the system of a computer still gets free updates.
func (a *Account) judge(now time.Time) {
	end, release, known := supportEnds(a.System, a.SystemVersion)
	a.release = release
	switch a.SupportUnsure = !known; {
	case !known:
	case now.Format(time.DateOnly) > end:
		a.SupportEnded = end
	case now.AddDate(0, 0, soon).Format(time.DateOnly) >= end:
		a.SupportEnds = end
	}
}

// unjudged names the systems that nobody here knows the end of support for, the most common first.
func unjudged(ctx context.Context, all []Account) (notes []string) {
	total, sent := 0, map[string]int{}
	for _, a := range all {
		if a.SupportUnsure {
			total++
			sent[a.System]++
		}
	}
	count := map[string]int{} // by what is shown
	for s, n := range sent {
		clean, reason := guard.Text(ctx, s)
		if reason != "" {
			clean = guard.LeftOut(reason)
		}
		count[clean] += n
	}
	if total == 0 {
		return nil
	}
	systems := slices.Sorted(maps.Keys(count))
	sortShown(ctx, systems, itself, nil)
	slices.SortStableFunc(systems, func(a, b string) int { return cmp.Compare(count[b], count[a]) })
	var shown []string
	for _, s := range systems[:min(len(systems), 10)] {
		shown = append(shown, fmt.Sprintf("%s (%d)", cmp.Or(checks.Name(s), "no system named"), count[s]))
	}
	if more := len(systems) - len(shown); more > 0 {
		shown = append(shown, fmt.Sprintf("%d other systems", more))
	}
	return []string{checks.Sentence(ctx, fmt.Sprintf("The relay can't tell for %d computers whether they still get free updates. They have support_unknown, and old_system leaves them out: %s.", total, strings.Join(shown, ", ")))}
}

// ComputerArgs filter the computers. All filters apply together.
type ComputerArgs struct {
	PageArgs
	Search       string `json:"search,omitempty" jsonschema:"Only computers with this text in the name or the system, for example Windows Server 2016. A text that the relay hides can't be found."`
	OldSystem    bool   `json:"old_system,omitempty" jsonschema:"Only computers with a Windows that gets no more free updates, or gets them for at most 180 more days."`
	InactiveDays int    `json:"inactive_days,omitempty" jsonschema:"Only computers that have not signed in for this many days. At most 36500."`
}

// listComputers is the tool for them.
func (c *Connector) listComputers() *sdk.Tool {
	return sdk.MustTool("list_directory_computers", "List Active Directory computers",
		forDirectories+"Lists computers with their Windows and last sign-in, sorted by name, in pages. support_ended is the last day with free updates from Microsoft, and support_ends the same when it comes within 180 days. For Windows 11 it depends on the version and the edition. For Windows 10 it is that of its last version; older versions ended earlier. support_unknown: the relay can't tell. Filters: text, old systems, inactive for some days.",
		sdk.Read, func(ctx context.Context, a ComputerArgs) (any, error) {
			if err := tooManyDays(a.InactiveDays); err != nil {
				return nil, err
			}
			return with(ctx, c, a.Device, func(s *session) (any, error) {
				age := s.signInAge()
				if err := age.filter(a.InactiveDays); err != nil {
					return nil, err
				}
				all, err := s.accounts("(&(objectCategory=computer)"+containing(a.Search, "sAMAccountName", "operatingSystem")+")", func(p Account) bool {
					return a.Search == "" || found(ctx, having(a.Search), false, p.sent, p.System)
				})
				if err != nil {
					return nil, err
				}
				for i := range all {
					all[i].judge(c.now())
				}
				notes := slices.Concat([]string{age.note()}, unreadable(all), unjudged(ctx, all))
				all = slices.DeleteFunc(all, func(p Account) bool {
					return a.OldSystem && p.SupportEnded == "" && p.SupportEnds == "" || a.InactiveDays > 0 && !p.inactive(a.InactiveDays, age.days, c.now())
				})
				return page(s.c.Name(), all, a.PageArgs, notes...)
			})
		})
}
