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

	if !strings.Contains(pat.open("/clients"), "The limits stay when this person signs in again with the same AI client") {
		t.Error("the form does not say how long the limits hold")
	}
	// Without a limit both fields are empty, and say how high a number can be.
	for field, most := range map[string]string{"minute": "300", "once": "8"} {
		if tag := regexp.MustCompile(`<input[^>]* name="` + field + `"[^>]*>`).FindString(pat.open("/clients")); !strings.Contains(tag, ` max="`+most+`"`) || strings.Contains(tag, " value=") || strings.Contains(tag, " required") {
			t.Errorf("the field %q: %s", field, tag)
		}
	}
	if page := pat.open("/clients"); !strings.Contains(page, "can make 60 calls in a minute, or 6 for each device of the relay if that is more, but at most 300. At the same time it is 8.") {
		t.Error("the form does not say what a person can make")
	}
	if ann.offers(id, "limits") || !pat.offers(id, "limits") || strings.Contains(pat.open("/clients"), ">Limits</dt>") {
		t.Error("the page offers limits to a viewer, not to an admin, or shows some that nobody set")
	}
	for what, got := range map[string][2]int{
		"a viewer, for their own":     {set(ann, id, "3", "1"), http.StatusForbidden},
		"an admin from outside":       {set(otto, id, "3", "1"), http.StatusNotFound},
		"no such connection":          {set(pat, "0190a000-0000-7000-8000-000000000000", "3", "1"), http.StatusNotFound},
		"no id":                       {set(pat, "x", "3", "1"), http.StatusNotFound},
		"none in a minute":            {set(pat, id, "0", "1"), http.StatusBadRequest},
		"none at the same time":       {set(pat, id, "3", "0"), http.StatusBadRequest},
		"more than a person ever may": {set(pat, id, "301", "1"), http.StatusBadRequest},
		"more at once than a person":  {set(pat, id, "3", "9"), http.StatusBadRequest},
		"a word":                      {set(pat, id, "many", "1"), http.StatusBadRequest},
		"a number below zero":         {set(pat, id, "", "-1"), http.StatusBadRequest},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %d, want %d", what, got[0], got[1])
		}
	}
	if res, err := pat.http.PostForm(w.app+"/clients/"+id+"/limits", url.Values{"once": {"1"}}); err != nil || res.StatusCode != http.StatusBadRequest {
		t.Errorf("a form without one of the fields: %+v %v", res, err)
	}
	if strings.Contains(pat.open("/clients"), ">Limits</dt>") {
		t.Fatal("a refused change counts")
	}

	// The numbers of a person are limits too: with more devices the person can make more calls, this client can't.
	if got := set(pat, id, "60", "8"); got != http.StatusOK || !strings.Contains(pat.open("/clients"), "60 calls in a minute, 8 at the same time") {
		t.Errorf("60 and 8 are no limits: %d", got)
	}
	// With many devices a number above 60 is one too, and the form shows what is saved.
	if got := set(pat, id, "300", "7"); got != http.StatusOK || !strings.Contains(pat.open("/clients"), "300 calls in a minute, 7 at the same time") {
		t.Errorf("300 is refused: %d", got)
	}
	for field, saved := range map[string]string{"minute": "300", "once": "7"} {
		if tag := regexp.MustCompile(`<input[^>]* name="` + field + `"[^>]*>`).FindString(pat.open("/clients")); !strings.Contains(tag, ` value="`+saved+`"`) {
			t.Errorf("the field %q does not show %s: %s", field, saved, tag)
		}
	}
	if got := set(pat, id, "", ""); got != http.StatusOK || strings.Contains(pat.open("/clients"), ">Limits</dt>") {
		t.Errorf("taken back: %d", got)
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
	const all = "no limits of its own"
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
		if got := set(pat, id, "", " "); got != http.StatusOK {
			t.Fatalf("no limits again: %d", got)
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

func TestTheNextConnectionKeepsTheLimits(t *testing.T) {
	w := newWorld(t, nil)
	pat, ann := w.signIn("pat@example.com"), w.signIn("ann@example.com") // the first one is the admin
	pat.relay(t.Context())
	// The card of a connection, from its name to its own form for removing it.
	card := func(who *person, name string) (id, text string) {
		t.Helper()
		_, page, _ := strings.Cut(who.open("/clients"), ">"+name+"<")
		m := regexp.MustCompile(`(?s)^(.*?)/clients/([^/"]+)/remove`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no %q on the page", name)
		}
		return m[2], m[1]
	}
	send := func(who *person, path string, form url.Values) {
		t.Helper()
		res, err := who.http.PostForm(w.app+path, form)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
	}
	set := func(name, minute, once string) {
		t.Helper()
		id, _ := card(pat, name)
		send(pat, "/clients/"+id+"/limits", url.Values{"minute": {minute}, "once": {once}})
	}
	remove := func(name string) {
		t.Helper()
		id, _ := card(ann, name)
		send(ann, "/clients/"+id+"/remove", nil)
	}
	limits := func(what, name, want string) {
		t.Helper()
		if _, text := card(ann, name); strings.Contains(text, ">Limits</dt>") != (want != "") || !strings.Contains(text, want) {
			t.Errorf("%s: want limits %q", what, want)
		}
	}

	ann.connect("first")
	limits("nobody set any", "first", "")
	set("first", "3", "1")
	remove("first")
	c := w.client(ann.connect("second").Access)
	limits("removed and connected again", "second", "3 calls in a minute, 1 at the same time")
	for n := range 4 {
		if res, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_firewall_rules", Arguments: map[string]any{"device": "lab"}}); err != nil || res.IsError != (n == 3) {
			t.Errorf("call %d: %+v %v", n+1, res, err)
		}
	}

	ann.connect("third") // while the second one still works
	set("third", "5", "")
	limits("another one of the same client", "second", "3 calls in a minute, 1 at the same time")
	ann.connect("fourth")
	limits("the ones that were set last", "fourth", "5 calls in a minute")
	set("second", "3", "1") // no change for this one, but now it is the last
	ann.connect("fifth")
	limits("the same limits saved again", "fifth", "3 calls in a minute, 1 at the same time")
	set("second", "3", "1") // now nothing changes
	ann.connect("sixth")
	limits("and once more", "sixth", "3 calls in a minute, 1 at the same time")
	// What changes only when it is connected again is in the audit trail too, also when it lifts the limits.
	set("fourth", "", "")
	set("fifth", "3", "1")
	set("fourth", "", "")
	ann.connect("seventh")
	limits("lifted again", "seventh", "")
	page := html.UnescapeString(pat.open("/audit?kind=changes"))
	for text, want := range map[string]int{
		"second of ann: now 3 calls in a minute, 1 at the same time, when it is connected again (before: 5 calls in a minute, when it is connected again)":  1,
		"second of ann: now 3 calls in a minute, 1 at the same time (before:":                                                                               0,
		"fourth of ann: now no limits of its own (before: 5 calls in a minute)":                                                                             1,
		"fifth of ann: now 3 calls in a minute, 1 at the same time, when it is connected again (before: no limits of its own, when it is connected again)":  1,
		"fourth of ann: now no limits of its own, when it is connected again (before: 3 calls in a minute, 1 at the same time, when it is connected again)": 1,
		", when it is connected again (before: ": 3,
	} {
		if got := strings.Count(page, text); got != 2*want { // the page has every text twice, once for a narrow window
			t.Errorf("%d times on the page, want %d: %s", got, 2*want, text)
		}
	}

	pat.connect("of pat")
	if _, text := card(pat, "of pat"); strings.Contains(text, ">Limits</dt>") {
		t.Error("the limits of one person count for another")
	}
	known := w.clientID
	w.clientID += "?another"
	ann.connect("another client")
	limits("another client", "another client", "")
	w.clientID = known

	// Ann's are the full ones by now, and pat and the other client have others. Saving each again
	// changes nothing, whichever row the database finds first.
	set("of pat", "7", "2")
	set("another client", "9", "3")
	records := func() int { return strings.Count(pat.open("/audit?kind=changes"), " (before: ") }
	was := records()
	for _, x := range [][3]string{{"of pat", "7", "2"}, {"another client", "9", "3"}, {"fourth", "", ""}} {
		set(x[0], x[1], x[2])
		if got := records(); got != was {
			t.Errorf("%s: the limits of another person or client make a record", x[0])
		}
	}

	set("fourth", "", "")
	ann.connect("fifth")
	limits("taken back", "fifth", "")
	set("fourth", "", "2")
	limits("only at the same time", "fourth", "2 calls at the same time")
}
