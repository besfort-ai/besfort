package views

import (
	"strings"
	"testing"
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
