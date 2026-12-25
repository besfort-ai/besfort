package views

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/a-h/templ"
)

func shown(t *testing.T, c templ.Component) string {
	t.Helper()
	var page strings.Builder
	if err := c.Render(context.Background(), &page); err != nil {
		t.Fatal(err)
	}
	return page.String()
}

// On a phone, what somebody comes for stands above the rest.
func TestWhatSomebodyComesForStandsFirst(t *testing.T) {
	admin := User{TenantName: "example.com"}
	relay := RelayStatus{MayChange: true, MayPause: true, Exists: true, Name: "office", Connected: true}
	for name, c := range map[string]struct {
		page  templ.Component
		order []string
	}{
		"relay":            {Relay(Page{}, admin, relay), []string{`id="relay-state"`, `action="/relay/pause"`, `action="/relay/code"`, `action="/relay/disconnect"`}},
		"without a relay":  {Relay(Page{}, admin, RelayStatus{MayChange: true, MayPause: true}), []string{`id="relay-state"`, `action="/relay/code"`, `action="/relay/pause"`}},
		"an AI client":     {Clients(Page{}, admin, "https://x.example/mcp", true, MostCalls{}, []Connection{{ID: "7", Name: "laptop"}}), []string{`href="#connect"`, `action="/clients/7/remove"`, `id="connect"`, `id="claude-add"`}},
		"without a client": {Clients(Page{Inside: true}, admin, "https://x.example/mcp", true, MostCalls{}, nil), []string{`id="connect"`, `id="claude-add"`, "Only your own network reaches this server", "No AI client is connected."}},
		"audit trail":      {Audit(Page{}, admin, AuditList{Calls: []AuditCall{{Number: 1}}}), []string{">Filter</summary>", `name="person"`, ">Filter</button>", "<table"}},
	} {
		page, at := shown(t, c.page), -1
		for _, want := range c.order {
			i := strings.Index(page, want)
			if i <= at || strings.Count(page, want) != 1 {
				t.Errorf("%s: %q is at %d, %d times, and has to come once after %d", name, want, i, strings.Count(page, want), at)
			}
			at = i
		}
	}
	if page := shown(t, Clients(Page{}, admin, "", true, MostCalls{}, nil)); strings.Contains(page, `href="#connect"`) {
		t.Error("without an AI client, a link leads to what is right below it")
	}
}

// Whoever filters sees by what. A click elsewhere must not hide what they chose: app.js leaves it open because of data-keep.
func TestTheFilterIsOpenWhileItFilters(t *testing.T) {
	for want, list := range map[string][]AuditList{
		`<details data-keep class="filter`:      {{}},
		`<details open data-keep class="filter`: {{Filtered: true}, {Notes: []string{"This is no day."}}},
	} {
		for _, l := range list {
			if page := shown(t, Audit(Page{}, User{}, l)); !strings.Contains(page, want) {
				t.Errorf("filtered %v, notes %v: no %s", l.Filtered, l.Notes, want)
			}
		}
	}
}

// The generated file has to hold both rules of input.css, outside of a layer. In one, the size of the field itself wins.
func TestStylesForPhones(t *testing.T) {
	css, err := os.ReadFile("../static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"@media (pointer:coarse){input,select,textarea{font-size:1rem}}", "@supports selector(::details-content){@media (min-width:40rem){.filter>summary{display:none}.filter::details-content{content-visibility:visible}}}"} {
		i := strings.Index(string(css), want)
		if i < 0 {
			t.Errorf("app.css has no %s", want)
		} else if before := string(css)[:i]; strings.Count(before, "{") != strings.Count(before, "}") {
			t.Errorf("%s stands inside of something else", want)
		}
	}
}
