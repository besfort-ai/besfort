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
		"an AI client":     {Clients(Page{}, admin, "https://x.example/mcp", true, MostCalls{}, RelayNow{}, []Connection{{ID: "7", Name: "laptop"}}), []string{`href="#connect"`, `action="/clients/7/remove"`, `id="connect"`, `id="claude-add"`}},
		"without a client": {Clients(Page{Inside: true}, admin, "https://x.example/mcp", true, MostCalls{}, RelayNow{}, nil), []string{`id="connect"`, `id="claude-add"`, "Only your own network reaches this server", "No AI client is connected."}},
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
	if page := shown(t, Clients(Page{}, admin, "", true, MostCalls{}, RelayNow{}, nil)); strings.Contains(page, `href="#connect"`) {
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

// On a phone the decision stands below the tool, and only there. A column of its own would cut longer words beside it.
func TestTheDecisionLeavesRoomForLongWords(t *testing.T) {
	page := shown(t, Audit(Page{}, User{}, AuditList{Calls: []AuditCall{{Number: 1, Tool: "list", Device: "EXCHANGESERVER01", Why: "No relay"}}}))
	_, row, _ := strings.Cut(page, `<tr id="call-1"`)
	parts := strings.Split(row, "<td")
	if len(parts) != 7 {
		t.Fatalf("%d cells: %s", len(parts)-1, row)
	}
	phone, wide := parts[2], parts[6]
	if page := shown(t, about(AuditCall{Change: "role_changed", Target: "<i>@example.com", Person: "Ann"})); page != "&lt;i&gt;@<wbr>example.com, by Ann" {
		t.Errorf("an address: %s", page)
	}
	for name, want := range map[string]bool{
		"the phone": strings.Contains(phone, `<div class="mt-1 sm:hidden"><span`) && strings.Contains(phone, ">Refused</span>") && strings.Contains(phone, ">No relay</span>"),
		"the wide":  strings.HasPrefix(wide, ` class="hidden px-3 py-3 sm:table-cell`) && strings.Contains(wide, ">Refused</span>") && strings.Contains(wide, ">No relay</span>"),
		"the title": strings.Contains(page, `<th scope="col" class="hidden w-24 px-3 py-3 font-medium sm:table-cell md:w-28 md:px-4">Decision</th>`),
	} {
		if !want {
			t.Errorf("%s: %s", name, page)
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
