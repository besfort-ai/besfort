// Package release says which release of Besfort this program is, or between which ones it was built.
package release

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// project is where people find the releases and the source.
const project = "https://github.com/besfort-ai/besfort"

// Newest leads to the list of all releases, the newest one first. Besfort never looks there by itself.
const Newest = project + "/releases"

// written is one line: "v0.1.0 2026-12-27" in the release itself, "after v0.1.0" in every commit from
// there to the next one, and "before v0.1.0" while there is none.
//
//go:embed VERSION
var written string

var (
	releaseRE = regexp.MustCompile(`^(v[0-9]+\.[0-9]+\.[0-9]+) ([0-9]{4}-[0-9]{2}-[0-9]{2})\n$`)
	betweenRE = regexp.MustCompile(`^(before|after) v[0-9]+\.[0-9]+\.[0-9]+\n$`)
	commitRE  = regexp.MustCompile(`^[0-9a-f]{12}`)
)

// Version is what a person reads about the version, and where to see more about it.
type Version struct {
	Text string // like "v0.1.0, 27 Dec 2026" or "after v0.1.0, commit 1a2b3c4d5e6f"
	URL  string // empty when nothing is known that has a page
}

// Line is the line in the file VERSION.
func Line() string { return strings.TrimSpace(written) }

// Of describes this program. commit is what the build wrote down about its source.
func Of(commit string) (Version, error) { return describe(written, commit) }

func describe(line, commit string) (Version, error) {
	if m := releaseRE.FindStringSubmatch(line); m != nil {
		day, err := time.Parse(time.DateOnly, m[2])
		if err != nil {
			return Version{}, fmt.Errorf("the day in VERSION: %w", err)
		}
		return Version{Text: m[1] + ", " + day.Format("2 Jan 2006"), URL: Newest + "/tag/" + m[1]}, nil
	}
	if !betweenRE.MatchString(line) {
		return Version{}, fmt.Errorf(`VERSION must have one line like "v0.1.0 2026-12-27" or "after v0.1.0", got %q`, line)
	}
	v := Version{Text: strings.TrimSpace(line)}
	if c := commitRE.FindString(commit); c != "" {
		v.Text += ", commit " + c
		v.URL = project + "/commit/" + c
	}
	return v, nil
}
