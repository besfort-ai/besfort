package views

import (
	"strings"
	"testing"
	"time"
)

func TestPartName(t *testing.T) {
	for want, p := range map[string]Part{
		"no users": {Name: "users", Count: 0}, "2 users": {Name: "users", Count: 2}, "1 user": {Name: "users", Count: 1}, "1 policy": {Name: "policies", Count: 1}, "1 switch": {Name: "switches", Count: 1}, "1 mailbox": {Name: "mailboxes", Count: 1},
		"1 address": {Name: "addresses", Count: 1}, "aliases: 1": {Name: "aliases", Count: 1}, "caches: 1": {Name: "caches", Count: 1}, "1 access": {Name: "access", Count: 1}, "1 status": {Name: "status", Count: 1}, "1 data": {Name: "data", Count: 1}, "1 service": {Name: "services", Count: 1},
	} {
		if got := p.String(); got != want {
			t.Errorf("%+v is %q, want %q", p, got, want)
		}
	}
}

func TestNotComparedIsSaid(t *testing.T) {
	const same = "The same findings."
	for _, c := range []struct {
		alike, before int
		want, not     string
	}{
		{0, 0, same, "Not compared"},
		{1, 3, "Not compared, and not in these numbers: 1 finding about a rule without a name, with one that is not shown, or with the same one as another rule. The review before had 3. When", same},
		{2, 1, "Not compared, and not in these numbers: 2 findings about rules without a name, with one that is not shown, or with the same one as another rule. The review before had 1. When", same},
	} {
		var html strings.Builder
		if err := comparison(Comparison{AllBefore: true, AllNow: true, Alike: c.alike, AlikeBefore: c.before}).Render(t.Context(), &html); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html.String(), c.want) || strings.Contains(html.String(), c.not) {
			t.Errorf("%d and %d before: %s", c.alike, c.before, html.String())
		}
	}
}

// Only a page with a list of what is missing may point at it, and a review that failed leads to what helps.
func TestAReviewSaysWhatIsMissing(t *testing.T) {
	const list = "The list &#34;Not checked, or not completely&#34; above says what is missing."
	none := Review{Device: "sw1", Type: "Switch", At: time.Now(), Parts: []Part{{Name: "ports", Count: 5}}}
	if page := shown(t, ReviewPage(Page{}, User{}, none)); strings.Contains(page, "above says") || !strings.Contains(page, "This does not mean that everything is fine. The review only looks for certain mistakes.") {
		t.Errorf("nothing is missing: %s", page)
	}
	none.NotChecked = []Gap{{ID: "A-1", Reason: "the relay may not read it"}}
	if page := shown(t, ReviewPage(Page{}, User{}, none)); !strings.Contains(page, "This does not mean that everything is fine. "+list) || !strings.Contains(page, ">Not checked, or not completely<") {
		t.Errorf("a check is missing: %s", page)
	}
	failed := shown(t, ReviewPage(Page{}, User{}, Review{Device: "sw1", Type: "Switch", Problem: "No answer"}))
	if !strings.Contains(failed, `docs/problems.md#a-device-cannot-be-read" class="underline underline-offset-4">What to do about it</a>`) || !strings.Contains(failed, "Try again") {
		t.Errorf("a review that failed: %s", failed)
	}
}
