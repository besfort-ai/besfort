package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/findings"
	"github.com/besfort-ai/besfort/web/views"
)

// Somebody accepted a finding, and Besfort recognizes none on the page. Which ones can it be, and is it surely not there?
func TestWhetherAFindingCanBeTheAcceptedOne(t *testing.T) {
	bare := func(object string) views.Finding { return views.Finding{ID: "c", Severity: "low", Object: object} }
	known := func(names ...string) views.Finding {
		f := views.Finding{ID: "c", Severity: "low", Object: names[0][strings.LastIndex(names[0], "/")+1:], Objects: views.Objects{}}
		for _, n := range names {
			f.Objects[n] = strings.Repeat("a", 32)
		}
		return f
	}
	type page = []views.Finding
	const fgt, opn, sw, removed = "FortiGate", "OPNsense", "Switch", "(name not shown)"
	for _, x := range []struct {
		kind, accepted string // its names
		page           page
		unclear        string // the places of the findings that can be it, from 0 on
		gone           bool
	}{
		{fgt, "policy 7", page{known("root/policy 7")}, "", false}, // the relay's settings name the domain now
		{fgt, "interface port1", page{known("root/interface port1")}, "", false},
		{fgt, "a/policy 7", page{known("b/policy 7")}, "", true},
		{fgt, "a/policy 7", page{bare("policy 7 (Guests)"), bare("policy 70 (Guests)")}, "0", false},
		{fgt, "policy 7", page{bare("policy 7")}, "0", false},
		{fgt, "policy 7", page{bare("policy 7 " + removed), bare("policy 8 " + removed), bare(removed)}, "02", false},
		{fgt, "policy 7", page{bare("policy 8 (a/policy 7 b)"), known("policy 9")}, "", true},
		{fgt, "policy 7", page{bare("policy at place 3 of the list")}, "0", false},
		{fgt, "policy 7", page{known("policy 7", "policy 8")}, "", false},
		{fgt, "policy 20; policy 21", page{bare("policy 20"), bare("policies to port1")}, "01", false},
		{fgt, "policy 20; policy 21", page{known("policy 20"), bare("policies to port1")}, "1", false},
		{fgt, "policy 7; more", page{bare("policy 70")}, "0", false},
		{opn, "rule 1a2b3c4d (Help)", page{known("rule 5e6f7a8b (Help)")}, "", false}, // in the old form, with another setting
		{opn, "rule 3 (Help)", page{bare("rule 3 (Help)"), bare("rule 4")}, "01", false},
		{opn, "rule 3 (Help)", page{{ID: "c", Severity: "low", Object: "rule 4", Accepted: &views.Accepted{}}}, "", true},
		{opn, "port forward 1a2b3c4d (Desk)", page{bare("port forward 3 (Desk)")}, "0", false},
		{"Active Directory", "user old", page{bare("user new")}, "0", false},
		{sw, "port 1/1/1", page{bare("port 1/1/1"), bare("port 1/1/11")}, "0", false},
		{sw, "port 1/1/1 (in); port 1/1/1 (in, from 10 percent)", page{bare("port 1/1/11")}, "", true},
		{sw, "port 1/1/1 (in)", page{bare("port 1/1/1"), bare("port interface 5"), bare("port " + removed)}, "012", false},
		{sw, "port 1/1/1 (in)", page{known("port " + removed + " (in)"), bare("port [removed by relay: secret]")}, "1", false},
		{sw, "port " + removed, page{bare("port 1/1/1")}, "0", false},
		{sw, "port 1/1/1", page{{ID: "another", Severity: "low", Object: "port 1/1/1"}}, "", true},
	} {
		v := views.Review{Type: x.kind, Total: len(x.page), Findings: x.page}
		names, more := strings.CutSuffix(x.accepted, "; more")
		a := findings.Listed{ID: "1", Check: "c", About: strings.Split(names, "; ")}
		if more {
			a.More = 1
		}
		sayWhatIsLeft(&v, []findings.Listed{a}, nil)
		unclear := ""
		for i, f := range v.Findings {
			if f.Unclear {
				unclear += strconv.Itoa(i)
			}
		}
		if unclear != x.unclear || (v.NotFound == 1) != x.gone {
			t.Errorf("%s with %q accepted: it can be %q, not found: %d. %+v", x.kind, x.accepted, unclear, v.NotFound, x.page)
		}
		// One that shares an object with a finding was found, whatever its name is.
		if v.NotFound = 0; x.gone {
			if sayWhatIsLeft(&v, []findings.Listed{a}, map[string]bool{"1": true}); v.NotFound != 0 {
				t.Errorf("%s with %q accepted, and an object of it is there: not found", x.kind, x.accepted)
			}
		}
	}
}

// An admin can accept a finding of each kind of device that has a review. The answers are those of the relay for made-up
// devices, also with a finding that nobody can accept because the relay does not say what it is about.
func TestAcceptAFindingOfEachKind(t *testing.T) {
	kinds := []struct {
		device, kind, tool, file, changes string
		can                               int
	}{
		{"dom1", "Active Directory", "review_directory", "domain", "fc68cbbabbdf5f0ae5cb68d320d620f7", 4},
		{"opn1", "OPNsense", "review_firewall", "opnsense", "4fef8acc270b8def822596e8e14eecb5", 3},
		{"sw1", "Switch", "review_switch", "switch", "dc93d405938689e9003966be454a30d1", 4},
	}
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	var devices []link.Device
	var tools []link.Tool
	answers := map[string]string{}
	for _, k := range kinds {
		b, err := os.ReadFile("testdata/review-" + k.file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		answers[k.device] = string(b)
		devices = append(devices, link.Device{Name: k.device, Type: k.kind, Reachable: true, Since: time.Now()})
		tools = append(tools, link.Tool{Name: k.tool, Access: link.ReadOnly, InputSchema: json.RawMessage(`{"type":"object"}`)})
	}
	next := make(chan func(string) string, 1) // what happened to the answer meanwhile
	r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: tools,
		Devices: func(context.Context) []link.Device { return devices },
		Run: func(_ context.Context, c link.Call) link.Result {
			change := <-next
			var args struct{ Device string }
			if err := json.Unmarshal(c.Args, &args); err != nil || !c.Objects {
				return link.Result{Texts: []string{"nobody asked what the findings are about"}, Failed: true}
			}
			return link.Result{Texts: []string{change(answers[args.Device])}}
		}}
	connected, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	go func() { _ = r.Connect(connected) }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, page := p.get(t, &bob, "/devices"); strings.Contains(page, "Review this domain") {
			break
		} else if time.Now().After(end) {
			t.Fatal(page)
		}
	}
	const button, without = "Accept this finding", "here the relay can't tell Besfort when that happens. <a href"
	const ask = "Is a finding fine as it is? An admin of your organization can accept it."
	const lost, two = "This review did not find 1 accepted finding.", "This review did not find 2 accepted findings."
	const maybe = "Findings of this check were accepted before. Besfort can't tell whether this is one of them."
	form := regexp.MustCompile(`(?s)<form[^>]*action="` + acceptPath + `".*?</form>`)
	field := regexp.MustCompile(`<input type="hidden" name="([a-z]+)" value="([^"]*)"`)
	same := func(s string) string { return s }
	// An older relay sends the same findings, and not what they are about.
	objects := regexp.MustCompile(`(?s),\s*"objects": \{.*?\}`)
	older := func(s string) string { return objects.ReplaceAllString(s, "") }
	for _, k := range kinds {
		t.Run(k.kind, func(t *testing.T) {
			// open is the part with the open findings, done the part with the accepted ones.
			review := func(admin bool, meanwhile func(string) string) (open, done string) {
				t.Helper()
				next <- meanwhile
				who := bob
				if admin {
					who = p.alice
				}
				status, page := p.review(t, t.Context(), who, "device="+k.device)
				if status != 200 || strings.Contains(page, "cannot read") {
					t.Fatalf("%d %s", status, page)
				}
				open, done, _ = strings.Cut(page, `id="findings-accepted"`)
				return open, done
			}
			if _, page := p.get(t, &bob, "/devices/device?name="+k.device); !strings.Contains(page, `href="/devices/findings?device=`+k.device+`"`) {
				t.Errorf("the page of the device has no way to the accepted findings: %s", page)
			}
			var report struct {
				Findings []struct {
					ID, Title string
					Objects   map[string]string
				}
			}
			if err := json.Unmarshal([]byte(answers[k.device]), &report); err != nil {
				t.Fatal(err)
			}
			title := html.EscapeString(report.Findings[0].Title)
			if open, _ := review(true, older); strings.Contains(open, button) || strings.Contains(open, without) || !strings.Contains(open, title) || strings.Contains(open, "did not say what each finding is about") {
				t.Errorf("with an older relay: %s", open)
			}
			if open, _ := review(false, same); strings.Contains(open, button) || strings.Contains(open, without) || strings.Count(open, ask) != 1 {
				t.Errorf("a viewer gets the form, or not one word about who can accept: %s", open)
			}
			if open, _ := review(false, older); strings.Contains(open, ask) {
				t.Errorf("a viewer is sent to an admin who has no button either: %s", open)
			}
			open, _ := review(true, same)
			if strings.Contains(open, maybe) || strings.Contains(open, ask) || strings.Contains(open, "This review did not find") {
				t.Errorf("nobody accepted anything yet: %s", open)
			}
			if !strings.Contains(open, "AI clients still list the finding like any other.") {
				t.Errorf("nothing about AI clients: %s", open)
			}
			forms := form.FindAllString(open, -1)
			if len(forms) != k.can || strings.Count(open, button) != k.can {
				t.Fatalf("%d forms, not %d: %s", len(forms), k.can, open)
			}
			if n := strings.Count(open, without); n != len(report.Findings)-k.can {
				t.Errorf("%d findings say why they have no form: %s", n, open)
			}
			sent := url.Values{"reason": {"Known and fine"}}
			for _, m := range field.FindAllStringSubmatch(forms[0], -1) {
				sent.Set(m[1], html.UnescapeString(m[2]))
			}
			req, _ := http.NewRequestWithContext(t.Context(), "POST", p.url+acceptPath, strings.NewReader(sent.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("HX-Request", "true")
			req.AddCookie(p.cookies[p.alice.ID])
			res, err := client(t, false).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if page := body(t, res); !strings.Contains(page, "Accepted. The next review shows it") {
				t.Fatalf("%d %s", res.StatusCode, page)
			}

			// It holds for this finding only, also when another one is about the same port.
			open, done := review(true, same)
			if strings.Count(open, button) != k.can-1 || strings.Contains(open, title) || !strings.Contains(done, title) || !strings.Contains(done, "Known and fine") || strings.Contains(open+done, maybe) {
				t.Errorf("open: %s\n\naccepted: %s", open, done)
			}
			// The relay no longer says what this one is about, but it does for others.
			silent := func(s string) string {
				at := objects.FindStringIndex(s)
				return s[:at[0]] + s[at[1]:]
			}
			for _, admin := range []bool{true, false} {
				open, done = review(admin, silent)
				_, found, _ := strings.Cut(open, title)
				found, _, _ = strings.Cut(found, "<h4")
				if done != "" || !strings.Contains(found, maybe) || strings.Contains(found, without) != admin || strings.Count(open, maybe) != 1 || strings.Contains(open, lost) { // not at another one of this check
					t.Errorf("admin %v, without what it is about: %s", admin, open)
				}
			}
			if _, page := p.get(t, &bob, "/devices/findings?device="+k.device); !strings.Contains(page, ">"+report.Findings[0].ID+": ") || !strings.Contains(page, map[string]string{"FortiGate": "Review this firewall", "OPNsense": "Review this firewall", "Switch": "Review this switch", "Active Directory": "Review this domain"}[k.kind]) {
				t.Errorf("the list: %s", page)
			}
			// Something changed that the check looked at.
			open, done = review(true, func(s string) string { return strings.Replace(s, k.changes, strings.Repeat("ab", 16), 1) })
			if done != "" || strings.Count(open, button) != k.can || !strings.Contains(open, "something has changed since") || strings.Contains(open, maybe) || strings.Contains(open, lost) {
				t.Errorf("after a change: %s\n\n%s", open, done)
			}
			// Something new belongs to it.
			grown := func(s string) string {
				for i := range 5 {
					s = strings.Replace(s, `"objects": {`, fmt.Sprintf(`"objects": {"new %d": "%032x", `, i, i), 1)
				}
				return s
			}
			if open, _ = review(false, grown); !strings.Contains(open, "it is now also about new 0, new 1, new 2 and 2 more.") {
				t.Errorf("nothing about what is new: %s", open)
			}
			// The review no longer finds it, or can't say so.
			p.past(t, p.alice, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
				SELECT tenant_id, device, 'other', severity, objects, reason, user_name FROM accepted_findings WHERE device = '`+k.device+`'`)
			none := `{"ports_reviewed":2,"counts":{},"total":0,"notes":["n"],"findings":[],"not_checked":[]}`
			for answer, want := range map[string]string{
				none: two,
				strings.Replace(none, `"not_checked":[]`, `"not_checked":[{"id":"other","title":"t","reason":"r"}]`, 1): lost,
				strings.Replace(none, `"not_checked":[]`, `"not_checked":[{"title":"t","reason":"r"}]`, 1):              "",
				strings.Replace(none, `"total":0`, `"total":200`, 1):                                                    "",
				strings.Replace(none, `reviewed":2`, `reviewed":0`, 1):                                                  "",
			} {
				open, _ = review(false, func(string) string { return answer })
				if strings.Contains(open, "This review did not find") != (want != "") || !strings.Contains(open, want) {
					t.Errorf("not %q after %s: %s", want, answer, open)
				}
			}
			p.past(t, p.alice, `ALTER TABLE accepted_findings RENAME TO away`)
			if open, _ = review(false, func(string) string { return none }); strings.Contains(open, "cannot read right now") {
				t.Errorf("no finding is shown as open, so the note says nothing: %s", open)
			}
			p.past(t, p.alice, `ALTER TABLE away RENAME TO accepted_findings`)
			var left map[string]any // the same answer without the finding that was accepted
			if err := json.Unmarshal([]byte(answers[k.device]), &left); err != nil {
				t.Fatal(err)
			}
			rest := left["findings"].([]any)[1:]
			left["findings"], left["total"] = rest, len(rest)
			fixed, _ := json.Marshal(left)
			want := two
			if k.kind == "Switch" { // there is another finding of this check about the same port
				want = lost
			}
			if open, done = review(false, func(string) string { return string(fixed) }); done != "" || !strings.Contains(open, want) || strings.Contains(open, maybe) {
				t.Errorf("it is fixed, without %q: %s", want, open)
			}
			if open, done = review(false, same); !strings.Contains(done, lost) || strings.Contains(open, maybe) {
				t.Errorf("one of two is there: %s\n\n%s", open, done)
			}
			p.past(t, p.alice, `DELETE FROM accepted_findings WHERE check_id = 'other'`)
			// The last day is over.
			p.past(t, p.alice, `UPDATE accepted_findings SET until = (now() AT TIME ZONE 'UTC')::date - 1`)
			if open, _ = review(true, silent); strings.Contains(open, maybe) || strings.Contains(open, lost) || !strings.Contains(open, title) {
				t.Errorf("after the last day: %s", open)
			}
			if open, _ = review(false, grown); !strings.Contains(open, "that day has passed") || strings.Contains(open, "it is now also about") {
				t.Errorf("after the last day, with something new: %s", open)
			}
			p.past(t, p.alice, `UPDATE accepted_findings SET until = NULL`)
			// An older relay again: the page says why nothing is shown as accepted.
			if open, done = review(false, older); done != "" || !strings.Contains(open, "did not say what each finding is about") || strings.Contains(open, maybe) {
				t.Errorf("an older relay, after something was accepted: %s", open)
			}
		})
	}
}
