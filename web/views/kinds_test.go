package views

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Findings of one kind stand together with one explanation, and each keeps what is its own.
func TestFindingsOfOneKindStandTogether(t *testing.T) {
	log := func(title string) Finding {
		return Finding{ID: "FGT-004", Severity: "medium", Title: title, Detail: title + " has no log", Why: "Nobody can see it later.", Recommendation: "Switch the log on."}
	}
	first, second, third := log("Policy 2"), log("Policy 4"), log("Policy 9")
	first.Form, second.Form = &AcceptForm{Number: 1}, &AcceptForm{Number: 3}
	third.Severity = "low"
	other := Finding{ID: "FGT-006", Severity: "medium", Title: "Policy 5", Detail: "hidden", Why: "It never applies.", Recommendation: "Move it."}
	again := other
	again.Title, again.Recommendation = "Policy 6", "Delete it."
	reason, check := other, other
	reason.Title, reason.Why = "Policy 7", "Nobody sees it."
	check.Title, check.ID = "Policy 8", "FGT-007"
	bare, bare2 := Finding{Severity: "medium", Title: "Bare 1"}, Finding{Severity: "medium", Title: "Bare 2"}
	v := Review{Device: "fw1", Total: 9, Findings: []Finding{first, other, second, again, reason, check, bare, bare2, third}}

	var html strings.Builder
	if err := ReviewPage(Page{}, User{MayConnect: true}, v).Render(t.Context(), &html); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(html.String(), " ")), " ")
	last := 0
	for _, want := range []string{
		"Medium Policy 2 Policy 2 has no log Accept this finding", "Policy 4 Policy 4 has no log Accept this finding",
		"For both findings above Check FGT-004 Why it matters: Nobody can see it later. How to fix it: Switch the log on.",
		"Policy 5 hidden Check FGT-006 Why it matters: It never applies. How to fix it: Move it.",
		"Policy 6 hidden Check FGT-006 Why it matters: It never applies. How to fix it: Delete it.",
		"Policy 7 hidden Check FGT-006 Why it matters: Nobody sees it. How to fix it: Move it.",
		"Policy 8 hidden Check FGT-007 Why it matters: It never applies. How to fix it: Move it.",
		"Bare 1 Bare 2",
		"Low Policy 9 Policy 9 has no log Check FGT-004 Why it matters: Nobody can see it later.",
	} {
		i := strings.Index(text[last:], want)
		if i < 0 {
			t.Fatalf("%q is missing, or not in its place: %s", want, text)
		}
		last += i
	}
	if n := strings.Count(text, "Why it matters: Nobody can"); n != 2 {
		t.Errorf("the explanation of the log is there %d times, not once for each severity", n)
	}
	if n := strings.Count(text, "For all") + strings.Count(text, "For both"); n != 1 {
		t.Errorf("%d kinds with more than one finding", n)
	}
	if n := strings.Count(html.String(), `<li class="p-5">`); n != 8 {
		t.Errorf("%d kinds", n)
	}
	// Each form stands once, below its own finding.
	at := -1
	for _, want := range []string{">Policy 2<", `id="accept-1"`, ">Policy 4<", `id="accept-3"`, ">For both findings above<"} {
		i := strings.Index(html.String(), want)
		if i <= at || strings.Count(html.String(), want) != 1 {
			t.Errorf("%s is there %d times, or not in its place", want, strings.Count(html.String(), want))
		}
		at = i
	}
}

// Very many findings must not keep the server busy, whether they are of one kind, of none or all different.
func TestManyFindings(t *testing.T) {
	const many = 30_000
	for name, f := range map[string]func(i int) Finding{
		"one kind":  func(int) Finding { return Finding{ID: "A"} },
		"no kind":   func(int) Finding { return Finding{} },
		"all kinds": func(i int) Finding { return Finding{ID: strconv.Itoa(i)} },
	} {
		v := Review{Total: many}
		for i := range many {
			v.Findings = append(v.Findings, f(i))
		}
		start, shown := time.Now(), 0
		for _, g := range v.groups() {
			for _, k := range g.kinds {
				shown += len(k)
			}
		}
		if took := time.Since(start); shown != many || took > 2*time.Second {
			t.Errorf("%s: %d findings after %s", name, shown, took)
		}
	}
}
