package oauth_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAnAdminLowersTheLimitsOfAnAIClient(t *testing.T) {
	w := newWorld(t, nil)
	pat, ann, otto := w.signIn("pat@example.com"), w.signIn("ann@example.com"), w.signIn("otto@other.example") // the first one is the admin
	pat.relay(t.Context())
	c := w.client(ann.connect("Ann laptop").Access)
	id := regexp.MustCompile(`/clients/([^/"]+)/remove`).FindStringSubmatch(ann.open("/clients"))[1]
	set := func(who *person, id, minute, once string) int {
		t.Helper()
		res, err := who.http.PostForm(w.app+"/clients/"+id+"/limits", url.Values{"minute": {minute}, "once": {once}})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	read := &mcp.CallToolParams{Name: "list_firewall_rules", Arguments: map[string]any{"device": "lab"}}
	const lowered = "3 calls in a minute, 1 at the same time"

	if !strings.Contains(pat.open("/clients"), "These limits end with this connection") {
		t.Error("the form does not say how long the limits hold")
	}
	if ann.offers(id, "limits") || !pat.offers(id, "limits") || strings.Contains(pat.open("/clients"), ">Limits</dt>") {
		t.Error("the page offers limits to a viewer, not to an admin, or shows some that nobody set")
	}
	for what, got := range map[string][2]int{
		"a viewer, for their own":    {set(ann, id, "3", "1"), http.StatusForbidden},
		"an admin from outside":      {set(otto, id, "3", "1"), http.StatusNotFound},
		"no such connection":         {set(pat, "0190a000-0000-7000-8000-000000000000", "3", "1"), http.StatusNotFound},
		"no id":                      {set(pat, "x", "3", "1"), http.StatusNotFound},
		"none in a minute":           {set(pat, id, "0", "1"), http.StatusBadRequest},
		"none at the same time":      {set(pat, id, "3", "0"), http.StatusBadRequest},
		"more than a person may":     {set(pat, id, "61", "1"), http.StatusBadRequest},
		"more at once than a person": {set(pat, id, "3", "9"), http.StatusBadRequest},
		"a word":                     {set(pat, id, "many", "1"), http.StatusBadRequest},
		"nothing":                    {set(pat, id, "", ""), http.StatusBadRequest},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %d, want %d", what, got[0], got[1])
		}
	}
	if strings.Contains(pat.open("/clients"), ">Limits</dt>") {
		t.Fatal("a refused change counts")
	}

	if got := set(pat, id, " 3 ", "1"); got != http.StatusOK {
		t.Fatalf("lower limits: %d", got)
	}
	for who, page := range map[string]string{"the admin": pat.open("/clients"), "the person": ann.open("/clients")} {
		if !strings.Contains(page, lowered) {
			t.Errorf("%s does not see the limits", who)
		}
	}
	// The audit trail is read before the limits are taken back. After that, both sentences would be there
	// also with the numbers the wrong way round.
	const all = "60 calls in a minute, 8 at the same time"
	down, up := "Ann laptop of ann: now "+lowered+" (before: "+all+")", "Ann laptop of ann: now "+all+" (before: "+lowered+")"
	if page := html.UnescapeString(pat.open("/audit?kind=changes")); !strings.Contains(page, down) || strings.Contains(page, up) {
		t.Errorf("the audit trail does not say %q, or says the opposite", down)
	}
	// They count at once, for a client that was connected before.
	for n := range 4 {
		if res, err := c.CallTool(t.Context(), read); err != nil || res.IsError != (n == 3) {
			t.Errorf("call %d: %+v %v", n+1, res, err)
		}
	}
	for range 2 { // the second time nothing changes
		if got := set(pat, id, "60", "8"); got != http.StatusOK {
			t.Fatalf("the limits of the person again: %d", got)
		}
	}
	if res, err := c.CallTool(t.Context(), read); err != nil || res.IsError {
		t.Errorf("after that: %+v %v", res, err)
	}
	if strings.Contains(ann.open("/clients"), ">Limits</dt>") {
		t.Error("the page shows limits that are gone")
	}
	page := html.UnescapeString(pat.open("/audit?kind=changes"))
	for _, want := range []string{down, up} {
		if !strings.Contains(page, want) {
			t.Errorf("the audit trail does not show %q", want)
		}
	}
	if strings.Contains(page, "now "+all+" (before: "+all) {
		t.Error("a change of nothing is in the audit trail")
	}
	record := regexp.MustCompile(`href="(/audit/\d+)"[^>]*>[^<]*Limits`).FindStringSubmatch(page)
	if record == nil {
		t.Fatal("no link to the record")
	}
	if page := pat.open(record[1]); !strings.Contains(page, "Limits before") || !strings.Contains(page, "Limits after") || strings.Contains(page, "Role before") {
		t.Error("the record does not say what the limits were")
	}
}
