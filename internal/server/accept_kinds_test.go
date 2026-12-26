package server

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"
)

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
	const button, without = "Accept this finding", "This one can't be accepted. The relay did not say what it is about, so Besfort would not notice a later change."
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
			if open, _ := review(false, same); strings.Contains(open, button) || strings.Contains(open, without) {
				t.Errorf("a viewer gets the form: %s", open)
			}
			open, _ := review(true, same)
			if strings.Contains(open, maybe) {
				t.Errorf("nobody accepted anything yet: %s", open)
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
			unclear := 0 // of this check only
			for i, f := range report.Findings {
				if f.ID == report.Findings[0].ID && (i == 0 || len(f.Objects) == 0) {
					unclear++
				}
			}
			for _, admin := range []bool{true, false} {
				open, done = review(admin, silent)
				_, found, _ := strings.Cut(open, title)
				found, _, _ = strings.Cut(found, "<h4")
				if done != "" || !strings.Contains(found, maybe) || strings.Contains(found, without) != admin || strings.Count(open, maybe) != unclear {
					t.Errorf("admin %v, without what it is about: %s", admin, open)
				}
			}
			if _, page := p.get(t, &bob, "/devices/findings?device="+k.device); !strings.Contains(page, ">"+report.Findings[0].ID+": ") || !strings.Contains(page, map[string]string{"FortiGate": "Review this firewall", "OPNsense": "Review this firewall", "Switch": "Review this switch", "Active Directory": "Review this domain"}[k.kind]) {
				t.Errorf("the list: %s", page)
			}
			// Something changed that the check looked at.
			open, done = review(true, func(s string) string { return strings.Replace(s, k.changes, strings.Repeat("ab", 16), 1) })
			if done != "" || strings.Count(open, button) != k.can || !strings.Contains(open, "something has changed since") {
				t.Errorf("after a change: %s\n\n%s", open, done)
			}
			// The last day is over.
			p.past(t, p.alice, `UPDATE accepted_findings SET until = (now() AT TIME ZONE 'UTC')::date - 1`)
			if open, _ = review(true, silent); strings.Contains(open, maybe) || !strings.Contains(open, title) {
				t.Errorf("after the last day: %s", open)
			}
			p.past(t, p.alice, `UPDATE accepted_findings SET until = NULL`)
			// An older relay again: the page says why nothing is shown as accepted.
			if open, done = review(false, older); done != "" || !strings.Contains(open, "did not say what each finding is about") {
				t.Errorf("an older relay, after something was accepted: %s", open)
			}
		})
	}
}
