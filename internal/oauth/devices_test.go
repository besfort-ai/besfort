package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	xoauth2 "golang.org/x/oauth2"

	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/relay/pkg/link"
)

// devices connects a relay with these devices. Its one tool says which device it was asked for, and which
// ones the call may read. A relay that was there before is replaced.
func (p *person) devices(limits bool, names ...string) {
	p.t.Helper()
	r := &link.Relay{Server: p.app, Version: "v1.2.3", Limits: limits,
		Tools: []link.Tool{{Name: "read", Description: "Reads.", Access: link.ReadOnly, InputSchema: json.RawMessage(`{"type":"object","properties":{"device":{"type":"string"}}}`)}},
		Devices: func(context.Context) (list []link.Device) {
			for _, n := range names {
				list = append(list, link.Device{Name: n, Type: "FortiGate", Since: time.Now()})
			}
			return list
		},
		Run: func(_ context.Context, c link.Call) link.Result {
			var args struct{ Device string }
			_ = json.Unmarshal(c.Args, &args)
			return link.Result{Texts: []string{fmt.Sprintf("%q", c.Only)}, Device: args.Device}
		}}
	line := regexp.MustCompile(`besfort connect \S+ ([^\s<]+)`).FindStringSubmatch(html.UnescapeString(p.page("/relay/code", url.Values{})))
	if line == nil {
		p.t.Fatal("the page shows no line for the relay")
	}
	var err error
	if r.ID, r.Key, err = link.Enroll(p.t.Context(), p.app, link.Network{}, line[1], "server room"); err != nil {
		p.t.Fatal(err)
	}
	go func() { _ = r.Connect(p.t.Context()) }()
	last := regexp.MustCompile(`<h[23][^>]*><a [^>]*>` + regexp.QuoteMeta(html.EscapeString(names[len(names)-1])) + `</a></h[23]>`)
	for end := time.Now().Add(10 * time.Second); !last.MatchString(p.page("/devices", nil)); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			p.t.Fatal("the relay does not tell its devices")
		}
	}
}

func (p *person) post(path string, form url.Values) int {
	p.t.Helper()
	res, err := p.http.PostForm(p.app+path, form)
	if err != nil {
		p.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

var box = regexp.MustCompile(`<input type="checkbox" name="device" value="([^"]*)"( checked)?`)

// boxes are the devices that a page offers, and those with a tick.
func boxes(page string) (all, ticked []string) {
	for _, m := range box.FindAllStringSubmatch(page, -1) {
		all = append(all, html.UnescapeString(m[1]))
		if m[2] != "" {
			ticked = append(ticked, html.UnescapeString(m[1]))
		}
	}
	return all, ticked
}

func reads(t *testing.T, c *mcp.ClientSession, device string) (text string, ok bool) {
	t.Helper()
	res, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: "read", Arguments: map[string]any{"device": device}})
	if err != nil {
		t.Fatal(err)
	}
	return res.Content[len(res.Content)-1].(*mcp.TextContent).Text, !res.IsError // first it can say which device that was
}

// Without this, a click on "Allow" when the client connects again would let it read every device.
func TestTheNextConnectionStartsWithTheLastChoice(t *testing.T) {
	w := newWorld(t, nil)
	pat, eve := w.signIn("pat@example.com"), w.signIn("eve@example.com") // the first one is the admin
	pat.devices(true, "branch", "office")
	verifier := xoauth2.GenerateVerifier()
	offers := func(what string, who *person, want ...string) {
		t.Helper()
		page := who.page("/oauth/authorize?"+who.ask(verifier).Encode(), nil)
		some := strings.Contains(page, `value="some" checked`)
		if _, ticked := boxes(page); !slices.Equal(ticked, want) || some != (want != nil) || some == strings.Contains(page, `value="all" checked`) {
			t.Errorf("%s: the page has a tick at %q, want %q", what, ticked, want)
		}
	}
	allow := func(form url.Values) int {
		t.Helper()
		form.Set("answer", "allow")
		form.Set("name", "Eve laptop")
		res, err := eve.http.PostForm(eve.authorize+"?"+eve.ask(xoauth2.GenerateVerifier()).Encode(), form) // each request is answered once
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	allow(url.Values{"which": {"some"}, "device": {"branch"}})
	offers("connected again", eve, "branch")
	offers("another person", pat)
	client := w.clientID
	w.clientID += "?another"
	offers("another client", eve)
	w.clientID = client

	// The relay doesn't report the device now. The choice stays, and can be sent again.
	pat.devices(true, "office")
	offers("a device that is away", eve, "branch")
	if got := allow(url.Values{"which": {"some"}, "device": {"branch"}}); got != http.StatusSeeOther {
		t.Errorf("the last choice again: %d", got)
	}

	// A change on the page "AI clients" is the last choice too, and new limits leave it alone.
	eve.connect("Eve tablet") // every device
	offers("every device", eve)
	_, page, _ := strings.Cut(eve.open("/clients"), ">Eve tablet<")
	path := regexp.MustCompile(`/clients/[^/"]+/devices`).FindString(page)
	if got := eve.post(path, url.Values{"which": {"some"}, "device": {"office"}}); got != http.StatusOK {
		t.Fatalf("another choice: %d", got)
	}
	if got := pat.post(strings.TrimSuffix(path, "devices")+"limits", url.Values{"minute": {"3"}, "once": {"1"}}); got != http.StatusOK {
		t.Fatalf("limits: %d", got)
	}
	offers("changed later", eve, "office")
}

// From the choice on the page for agreeing to the calls, and to another choice later.
func TestAPersonChoosesTheDevices(t *testing.T) {
	w := newWorld(t, nil)
	pat, eve := w.signIn("pat@example.com"), w.signIn("eve@example.com") // the first one is the admin
	const odd = `<b>"core" & more</b>`
	pat.devices(true, "branch", "office", odd)

	verifier := xoauth2.GenerateVerifier()
	ask := eve.ask(verifier)
	page := eve.page("/oauth/authorize?"+ask.Encode(), nil)
	if all, ticked := boxes(page); !slices.Equal(all, []string{"branch", "office", odd}) || ticked != nil || !strings.Contains(page, `value="all" checked`) || strings.Contains(page, odd) {
		t.Errorf("the page offers %q, with a tick %q", all, ticked)
	}
	allow := func(form url.Values) (int, string) {
		form.Set("answer", "allow")
		form.Set("name", "Eve laptop")
		res, err := eve.http.PostForm(eve.authorize+"?"+ask.Encode(), form)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		to, err := res.Location()
		if err != nil {
			return res.StatusCode, ""
		}
		return res.StatusCode, to.Query().Get("code")
	}
	for what, form := range map[string]url.Values{
		"no choice": {}, "an unknown choice": {"which": {"most"}, "device": {"office"}}, "some, but none": {"which": {"some"}},
		"a device that isn't there": {"which": {"some"}, "device": {"office", "nowhere"}},
	} {
		if status, code := allow(form); status != http.StatusBadRequest || code != "" {
			t.Errorf("%s: %d, a code: %v", what, status, code != "")
		}
	}
	if strings.Contains(eve.open("/clients"), "Eve laptop") {
		t.Fatal("a wrong choice makes a connection")
	}
	_, code := allow(url.Values{"which": {"some"}, "device": {"office", "branch", "office"}})
	c := w.client(w.redeem(code, verifier).Access)
	if text, ok := reads(t, c, "office"); !ok || text != `["branch" "office"]` {
		t.Errorf("a chosen device: %v %s", ok, text)
	}
	if text, ok := reads(t, c, odd); ok || !strings.Contains(text, "may not read a device with this name") {
		t.Errorf("a device that was not chosen: %v %s", ok, text)
	} else if nowhere, _ := reads(t, c, "nowhere"); nowhere != text {
		t.Errorf("a device that is there gives %q, one that isn't %q", text, nowhere)
	}

	// The page of the connection. Only its person changes it.
	link := regexp.MustCompile(`/clients/[^/"]+/devices`)
	path := link.FindString(eve.open("/clients"))
	if path == "" || !strings.Contains(eve.open("/clients"), "branch, office") || !strings.Contains(pat.open("/clients"), "branch, office") {
		t.Fatal("the list does not show the choice")
	}
	if link.MatchString(pat.open("/clients")) {
		t.Error("an admin gets a link to choose for somebody else")
	}
	all := url.Values{"which": {"all"}}
	for what, got := range map[string]int{
		"an admin, for somebody else": pat.post(path, all), "somebody from outside": w.signIn("otto@other.example").post(path, all),
		"no such connection": eve.post("/clients/0190a000-0000-7000-8000-000000000000/devices", all), "no id": eve.post("/clients/x/devices", all),
	} {
		if got != http.StatusNotFound {
			t.Errorf("%s: %d", what, got)
		}
	}
	if p := pat.page(path, nil); strings.Contains(p, "branch") || strings.Contains(p, "Eve laptop") {
		t.Error("an admin sees the page of somebody else")
	}

	// Also without the page in front of it.
	var admin, owner store.User
	db := store.New(w.pool)
	tenants, err := db.Tenants(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range tenants {
		if err := db.InTenant(t.Context(), in.ID, func(tx pgx.Tx) error {
			rows, err := tx.Query(t.Context(), `SELECT id, tenant_id, email, role FROM users`)
			if err != nil {
				return err
			}
			var u store.User
			_, err = pgx.ForEachRow(rows, []any{&u.ID, &u.TenantID, &u.Email, &u.Role}, func() error {
				switch u.Email {
				case "pat@example.com":
					admin = u
				case "eve@example.com":
					owner = u
				}
				return nil
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	id := strings.Split(path, "/")[2]
	record := func(pgx.Tx, string, []string) error { return errors.New("changed") }
	if err := w.oauth.SetDevices(t.Context(), admin, id, nil, record); !errors.Is(err, oauth.ErrNoConnection) {
		t.Errorf("an admin changes the choice of somebody else: %v", err)
	}
	if err := w.oauth.SetDevices(t.Context(), owner, id, nil, record); err == nil || err.Error() != "changed" {
		t.Errorf("the person of the connection: %v", err)
	}

	// A device that the relay doesn't report now stays chosen, and can be taken out.
	pat.devices(true, "office", "warehouse")
	page = eve.open(path)
	if all, ticked := boxes(page); !slices.Equal(all, []string{"office", "warehouse", "branch"}) || !slices.Equal(ticked, []string{"office", "branch"}) ||
		strings.Count(page, "not reported by the relay") != 1 || !strings.Contains(page, `value="some" checked`) {
		t.Errorf("the page offers %q, with a tick %q", all, ticked)
	}
	if _, ok := reads(t, c, "warehouse"); ok {
		t.Error("a device that was added later is included")
	}
	if got := eve.post(path, url.Values{"which": {"some"}}); got != http.StatusBadRequest {
		t.Errorf("some, but none: %d", got)
	}
	if _, ok := reads(t, c, "office"); !ok {
		t.Error("a wrong choice changes something")
	}
	if got := eve.post(path, url.Values{"which": {"some"}, "device": {"warehouse", "branch"}}); got != http.StatusOK {
		t.Errorf("another choice: %d", got)
	}
	if _, ok := reads(t, c, "office"); ok {
		t.Error("the new choice does not count for a client that is connected")
	}
	if text, ok := reads(t, c, "warehouse"); !ok || text != `["branch" "warehouse"]` {
		t.Errorf("the new choice: %v %s", ok, text)
	}
	for range 2 { // the second time nothing changes
		if got := eve.post(path, all); got != http.StatusOK {
			t.Errorf("every device: %d", got)
		}
	}
	if text, ok := reads(t, c, odd); !ok || text != "[]" {
		t.Errorf("every device: %v %s", ok, text)
	}

	page = html.UnescapeString(pat.open("/audit?kind=changes"))
	for _, want := range []string{"Eve laptop of eve: now 2 devices (added: warehouse; removed: office): branch, warehouse (before: 2 devices: branch, office)", "Eve laptop of eve: now Every device (before: 2 devices: branch, warehouse)"} {
		if strings.Count(page, want) == 0 {
			t.Errorf("the audit trail does not show %q", want)
		}
	}
	if strings.Contains(page, "now Every device (before: Every device)") {
		t.Error("a choice that changes nothing is in the audit trail")
	}
}

// What people call a device is for the pages. An AI client gets the same as before, to the last character.
func TestAnAIClientGetsNoNameOfPeople(t *testing.T) {
	w := newWorld(t, nil)
	pat := w.signIn("pat@example.com")
	pat.devices(true, "branch", "office")
	token := pat.connect("Laptop").Access
	choose := regexp.MustCompile(`/clients/[^/"]+/devices`).FindString(pat.open("/clients"))
	if status := pat.post(choose, url.Values{"which": {"some"}, "device": {"office"}}); status != http.StatusOK {
		t.Fatalf("choosing a device: %d", status)
	}
	const name, note = "Main firewall", "Ask Kim first"
	gets := func() string {
		t.Helper()
		c := w.client(token) // each time a new one, because only a new one is greeted
		all := []any{c.InitializeResult()}
		tools, err := c.ListTools(t.Context(), nil)
		if err != nil || len(tools.Tools) != 1 {
			t.Fatalf("tools: %+v %v", tools, err)
		}
		all = append(all, tools)
		// One it may read, one it may not, none, and what people call the first one.
		for _, args := range []map[string]any{{"device": "office"}, {"device": "branch"}, {}, {"device": name}} {
			res, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: "read", Arguments: args})
			if err != nil || res.IsError != (args["device"] == "branch" || args["device"] == name) {
				t.Fatalf("%v: %+v %v", args, res, err)
			}
			all = append(all, res)
		}
		b, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := gets()
	for _, device := range []string{"office", "branch"} {
		if status := pat.post("/devices/device/name", url.Values{"device": {device}, "name": {name}, "note": {note}}); status != http.StatusOK {
			t.Fatalf("naming %s: %d", device, status)
		}
	}
	if after := gets(); after != before || !strings.Contains(after, "office") || strings.Contains(after, name) || strings.Contains(after, note) {
		t.Errorf("the AI client gets\n%s\nand before the devices had names\n%s", after, before)
	}
	// A person sees the name where they choose. What the form sends stays the name on the relay.
	for what, page := range map[string]string{"letting an AI client in": pat.page("/oauth/authorize?"+pat.ask(xoauth2.GenerateVerifier()).Encode(), nil), "choosing its devices": pat.page(choose, nil)} {
		if all, _ := boxes(page); !slices.Equal(all, []string{"branch", "office"}) || strings.Count(page, ">"+name+"<") != 2 {
			t.Errorf("%s offers %q: %s", what, all, page)
		}
	}
	if page := pat.open("/clients"); !strings.Contains(page, "office ("+name+")") {
		t.Errorf("the list of the AI clients: %s", page)
	}
}

// Without a list, or with an older relay, only every device can be chosen.
func TestNoChoiceOfDevices(t *testing.T) {
	w := newWorld(t, nil)
	pat := w.signIn("pat@example.com")
	path := "/oauth/authorize?" + w.ask(xoauth2.GenerateVerifier()).Encode()
	page := pat.page(path, nil)
	if all, _ := boxes(page); all != nil || strings.Contains(page, `value="some"`) || !strings.Contains(page, "No relay is connected right now") {
		t.Errorf("without a relay the page offers %q", all)
	}
	pat.devices(false, "office")
	page = pat.page(path, nil)
	if all, _ := boxes(page); all != nil || strings.Contains(page, `value="some"`) || !strings.Contains(page, "an admin has to update the relay first") {
		t.Errorf("with an older relay the page offers %q", all)
	}
}

// As many devices as a relay can have, with long names.
func TestFiveHundredDevices(t *testing.T) {
	w := newWorld(t, nil)
	pat := w.signIn("pat@example.com")
	var list []string
	for i := range link.MaxDevices {
		list = append(list, fmt.Sprintf("%03d-%s", i, strings.Repeat("ä", 60)))
	}
	pat.devices(true, list...)
	c := w.client(pat.connect("Claude").Access)
	path := regexp.MustCompile(`/clients/[^/"]+/devices`).FindString(pat.open("/clients"))
	if got := pat.post(path, url.Values{"which": {"some"}, "device": list}); got != http.StatusOK {
		t.Fatalf("500 devices: %d", got)
	}
	if text, ok := reads(t, c, list[499]); !ok || strings.Count(text, "-ä") != link.MaxDevices {
		t.Errorf("the last one: %v, %d names", ok, strings.Count(text, "-ä"))
	}
	if !strings.Contains(pat.open("/clients"), "and 495 more") {
		t.Error("the list does not say how many")
	}

	// One that the relay doesn't report now stays on the page, so there is one more to choose than fits.
	pat.devices(true, append(list[:499:499], "new")...)
	many := url.Values{"which": {"some"}, "device": append(slices.Clone(list), "new")}
	res, err := pat.http.PostForm(pat.app+path, many)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if b, err := io.ReadAll(res.Body); err != nil || res.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "At most 500 devices can be chosen one by one.") {
		t.Errorf("501 devices: %v, %d", err, res.StatusCode)
	}
	if text, ok := reads(t, c, list[499]); !ok {
		t.Errorf("a choice that is too long changes something: %s", text)
	}
}

// A form that Besfort can't take leads back to it, and app.js brings back what was typed. Who asks for a person that
// isn't there gets to the list of them.
func TestAWrongFormLeadsBack(t *testing.T) {
	w := newWorld(t, nil)
	pat := w.signIn("pat@example.com") // the first one is the admin
	pat.connect("Pat laptop")
	client := regexp.MustCompile(`/clients/[^/"]+/`).FindString(pat.open("/clients"))
	ask := "/oauth/authorize?" + pat.ask(xoauth2.GenerateVerifier()).Encode()
	const goBack = ` data-back class="[^"]*">Go back</a>`
	for name, c := range map[string]struct {
		path   string
		form   url.Values
		status int
		way    string
	}{
		"no name":                     {client + "rename", url.Values{"name": {" "}}, http.StatusBadRequest, `"/clients"` + goBack},
		"limits that are too high":    {client + "limits", url.Values{"minute": {"999999"}, "once": {""}}, http.StatusBadRequest, `"/clients"` + goBack},
		"no choice of devices":        {client + "devices", url.Values{"which": {"some"}}, http.StatusBadRequest, `"` + client + `devices"` + goBack},
		"no answer to the question":   {ask, url.Values{"name": {"x"}}, http.StatusBadRequest, `"` + regexp.QuoteMeta(html.EscapeString(ask)) + `"` + goBack},
		"no device for the AI client": {ask, url.Values{"answer": {"allow"}, "which": {"some"}}, http.StatusBadRequest, `"` + regexp.QuoteMeta(html.EscapeString(ask)) + `"` + goBack},
		"nobody with this number":     {"/users/00000000-0000-4000-8000-000000000001/remove", nil, http.StatusNotFound, `"/users" class="[^"]*">See the users</a>`},
		"no such role":                {"/users/x/role", url.Values{"role": {"boss"}}, http.StatusBadRequest, `"/users" class="[^"]*">See the users</a>`},
	} {
		res, err := pat.http.PostForm(w.app+c.path, c.form)
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != c.status || !regexp.MustCompile(`<a href=`+c.way).Match(page) {
			t.Errorf("%s: %d, without the way %s: %s", name, res.StatusCode, c.way, page)
		}
	}
}
