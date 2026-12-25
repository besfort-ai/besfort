package server

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/web/views"
)

// Besfort stores no review. So the page of one takes along what "Review again" needs to say what is new and what
// is gone. It comes back from the browser, where anybody can change it: then the comparison is wrong for them, and
// nothing else. It goes into no record and into no address.

const (
	maxSeen     = 48 << 10 // bytes; with more, the next review is not compared
	maxSeenText = 500      // bytes of one text
	maxSeenOpen = 200      // checks
	// maxReviewForm has room for maxSeen, also when the browser writes each character as three.
	maxReviewForm = 4<<10 + 3*maxSeen
)

// seenReview is what a page takes along.
type seenReview struct {
	At    int64       `json:"at"`    // seconds
	Total int         `json:"total"` // of the review, the page can show fewer
	List  [][4]string `json:"list"`  // check, severity, object and title of each finding on the page
	Open  []string    `json:"open"`  // the checks that could not be done, or not completely
}

// seen is what the first page of a review takes along, or empty when it can't be compared. large says that this is
// because its texts are too long.
func seen(v views.Review) (s string, large bool) {
	if v.Problem != "" || v.From != 0 || slices.ContainsFunc(v.Findings, func(f views.Finding) bool { return f.ID == "" || f.Object == "" || f.Title == "" }) {
		return "", false
	}
	all := seenReview{At: v.At.Unix(), Total: v.Total, List: [][4]string{}, Open: []string{}}
	for _, f := range v.Findings {
		all.List = append(all.List, [4]string{f.ID, f.Severity, f.Object, f.Title})
	}
	for _, g := range v.NotChecked {
		if g.ID != "" && !slices.Contains(all.Open, g.ID) {
			all.Open = append(all.Open, g.ID)
		}
		if len(all.Open) > maxSeenOpen {
			return "", true
		}
	}
	b, err := json.Marshal(all)
	if err != nil || len(b) > maxSeen || !all.valid(v.At) {
		return "", true
	}
	return string(b), false
}

func (s seenReview) valid(now time.Time) bool {
	bad := func(t string) bool { return t == "" || len(t) > maxSeenText || !utf8.ValidString(t) }
	return s.At > 0 && s.At <= now.Unix() && s.Total >= len(s.List) && len(s.List) <= views.FindingsOnPage && len(s.Open) <= maxSeenOpen &&
		!slices.ContainsFunc(s.Open, bad) && !slices.ContainsFunc(s.List, func(f [4]string) bool { return slices.ContainsFunc(f[:], bad) })
}

// place is how an OPNsense names a rule. The number is only its place in the list, and changes with every rule before it.
// The relay leaves out a description that looks like a secret or like an order to an AI.
var (
	place    = regexp.MustCompile(`^(rule|port forward) \d+`)
	nameless = regexp.MustCompile(`^(rule|port forward)( \(name not shown\))?$`)
)

// about is what a finding says, for the comparison.
type about struct{ check, severity, object, title, name string }

// said makes one. name is what stays of the object when it only moves. The title of a finding names the object too.
func said(kind, check, severity, object, title string) about {
	a := about{check, severity, object, title, object}
	if kind != "OPNsense" || !place.MatchString(object) {
		return a
	}
	a.name = place.ReplaceAllString(object, "$1")
	for _, first := range []string{object[:1], strings.ToUpper(object[:1])} { // "Rule 5" at the start of a sentence
		if before, after, ok := strings.Cut(title, first+object[1:]); ok {
			a.title = before + a.name + after
			break
		}
	}
	return a
}

// alike says which findings are about rules that nobody can tell apart: their name is missing or not shown, or a review
// shows two rules with the same one. When only one of the two reviews has such a finding of a check, then it is new or
// gone.
func alike(now, then []about) func(about) bool {
	type rule struct{ check, name string }
	unclear, in := map[string]bool{}, map[rule]int{}
	for i, list := range [][]about{now, then} {
		seen := map[string]string{} // the object behind a name
		for _, a := range list {
			if old, ok := seen[a.name]; ok && old != a.object || nameless.MatchString(a.name) {
				unclear[a.name] = true
			}
			seen[a.name] = a.object
			in[rule{a.check, a.name}] |= i + 1
		}
	}
	return func(a about) bool { return unclear[a.name] && in[rule{a.check, a.name}] == 3 }
}

const (
	openNow    = "Its check could not be done this time, or not completely."
	openBefore = "The review before could not do this check, or not completely. So it can have been there already."
)

// compare says what is new in a review and what is gone, compared with what the page before took along.
func compare(v *views.Review, before string) {
	var s seenReview
	if len(before) > maxSeen || json.Unmarshal([]byte(before), &s) != nil || !s.valid(v.At) {
		return
	}
	if v.Problem != "" {
		v.Seen = before // for "Try again"
		return
	}
	if v.From != 0 || slices.ContainsFunc(v.Findings, func(f views.Finding) bool { return f.Object == "" }) {
		return
	}
	c := &views.Comparison{At: time.Unix(s.At, 0).UTC(), Before: s.Total, AllBefore: s.Total == len(s.List), AllNow: v.Total == len(v.Findings)}
	now, then := make([]about, len(v.Findings)), make([]about, len(s.List))
	for i, f := range v.Findings {
		now[i] = said(v.Type, f.ID, f.Severity, f.Object, f.Title)
	}
	for j, l := range s.List {
		then[j] = said(v.Type, l[0], l[1], l[2], l[3])
	}
	unclear := alike(now, then)
	was, taken := make([]int, len(now)), make([]bool, len(then)) // was has the number of the one before, or -1
	for i := range was {
		was[i] = -1
	}
	// A check can find more than one thing about one object. So those that fit best find each other first.
	for _, fits := range []func(f, old about) bool{
		func(f, old about) bool { return f.title == old.title && f.severity == old.severity },
		func(f, old about) bool { return f.title == old.title },
		func(f, old about) bool { return f.severity == old.severity },
		func(f, old about) bool { return true },
	} {
		for i, f := range now {
			for j, old := range then {
				if was[i] < 0 && !taken[j] && f.check == old.check && f.name == old.name && fits(f, old) {
					was[i], taken[j] = j, true
				}
			}
		}
	}
	for i := range v.Findings {
		f := &v.Findings[i]
		switch {
		case unclear(now[i]):
			c.Alike++
		case was[i] >= 0:
			old := then[was[i]]
			if f.Severity != old.severity {
				f.WasSeverity = old.severity
			}
			if now[i].title != old.title {
				f.WasTitle = s.List[was[i]][3]
			}
			if f.WasSeverity != "" || f.WasTitle != "" {
				c.Changed++
			}
		case !c.AllBefore: // nobody knows whether it was there
		case slices.Contains(s.Open, f.ID):
			f.MaybeNew = openBefore
			c.MaybeNew++
		default:
			f.New = true
			c.New++
		}
	}
	for j, l := range s.List {
		if unclear(then[j]) {
			c.AlikeBefore++
			continue
		}
		if taken[j] || !c.AllNow {
			continue
		}
		old := views.PastFinding{Check: l[0], Severity: l[1], Object: l[2], Title: l[3]}
		switch {
		case slices.ContainsFunc(v.NotChecked, func(g views.Gap) bool { return g.ID == old.Check }):
			old.Why = openNow
			c.Unsure = append(c.Unsure, old)
		default:
			c.Gone = append(c.Gone, old)
		}
	}
	v.Compared = c
}
