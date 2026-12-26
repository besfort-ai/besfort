package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/web/views"
)

// decisions are answers of the relay v0.4.0 for a simulated FortiGate with the name lab, by what they are about. "hidden"
// is of a newer relay, where people and public addresses stay in the relay.
func decisions(t *testing.T) map[string]link.Result {
	t.Helper()
	raw, err := os.ReadFile("testdata/decisions-fortigate.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]struct {
		Texts  []string
		Failed bool
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	out := map[string]link.Result{}
	for name, a := range all {
		out[name] = link.Result{Texts: a.Texts, Failed: a.Failed}
	}
	return out
}

func TestWhichRuleDecides(t *testing.T) {
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	bob := p.viewer(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	const schema = `{"type":"object","properties":{"device":{"type":"string"},"source_ip":{"type":"string"},"destination_ip":{"type":"string"},"port":{"type":"integer"},"protocol":{"type":"string"},"from_interface":{"type":"string"},"to_interface":{"type":"string"}}}`
	var answer atomic.Pointer[link.Result]
	run := func(context.Context, link.Call) link.Result { return *answer.Load() }
	connect := func(tools ...link.Tool) (stop func()) {
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: tools, Run: run, Devices: func(context.Context) []link.Device {
			return []link.Device{{Name: "fw1", Type: "FortiGate", Reachable: true, Since: time.Now()}, {Name: "off", Type: "FortiGate", Since: time.Now()}, {Name: "edge", Type: "OPNsense", Reachable: true, Since: time.Now()}}
		}}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _ = r.Connect(ctx) }()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, page := p.get(t, &bob, "/devices"); strings.Contains(page, "edge") {
				return func() {
					cancel()
					for hub.Open(p.alice.TenantID) != nil {
						time.Sleep(20 * time.Millisecond)
					}
				}
			} else if time.Now().After(end) {
				t.Fatal(page)
			}
		}
	}
	ask := func(form string) (int, string) {
		t.Helper()
		return p.press(t, t.Context(), bob, decidePath, form)
	}
	form := func(device string) bool {
		_, page := p.get(t, &bob, "/devices/device?name="+device)
		return strings.Contains(page, `action="/devices/rule"`)
	}
	const print = "device=fw1&source_ip=+10.0.0.5&destination_ip=10.0.0.140&port=9100&protocol=tcp&from_interface=&to_interface="

	// Without the tool there is no form, and nothing to ask.
	review := link.Tool{Name: "review_firewall", Access: link.ReadOnly, InputSchema: json.RawMessage(schema)}
	stop := connect(review)
	if form("fw1") {
		t.Error("without the tool the form is there")
	}
	if _, page := ask(print); !strings.Contains(page, "no such tool") {
		t.Errorf("the tool is missing: %s", page)
	}
	stop()
	stop = connect(review, link.Tool{Name: "find_deciding_rule", Access: link.ReadOnly, InputSchema: json.RawMessage(schema)})
	for device, want := range map[string]bool{"fw1": true, "off": false, "edge": false} {
		if form(device) != want {
			t.Errorf("%s: the form is there: %v", device, !want)
		}
	}

	allowed := decisions(t)["allowed"]
	allowed.Texts[0] = strings.Replace(allowed.Texts[0], `"device":"lab"`, `"device":"fw1"`, 1)
	answer.Store(&allowed)
	before := p.lastRecord(t, bob).Seq
	if status, page := ask(print); status != http.StatusOK || !strings.Contains(page, "The rules allow it") || !strings.Contains(page, "From 10.0.0.5 to 10.0.0.140, port 9100, TCP.") {
		t.Errorf("%d %s", status, page)
	}
	if rec := p.lastRecord(t, bob); rec.Seq != before+1 || rec.UserID != bob.ID || rec.Client != "Besfort in the browser" || rec.Tool != "find_deciding_rule" || rec.Device != "fw1" || rec.Decision != audit.Allowed || rec.Outcome != audit.OK ||
		string(rec.Args) != `{"destination_ip":"10.0.0.140","device":"fw1","port":9100,"protocol":"tcp","source_ip":"10.0.0.5"}` {
		t.Errorf("record %+v with %s", rec, rec.Args)
	}

	// What is missing is said at the field, and no call goes out.
	before = p.lastRecord(t, bob).Seq
	for typed, want := range map[string]string{
		"device=fw1&destination_ip=10.0.0.140&port=1&protocol=tcp":                                             `id="rule-source_ip-wrong"`,
		"device=fw1&source_ip=10.0.0.5&port=1&protocol=tcp":                                                    `id="rule-destination_ip-wrong"`,
		"device=fw1&source_ip=1&destination_ip=2&port=65536&protocol=tcp":                                      `id="rule-port-wrong"`,
		"device=fw1&source_ip=1&destination_ip=2&port=0&protocol=tcp":                                          `id="rule-port-wrong"`,
		"device=fw1&source_ip=1&destination_ip=2&port=1&protocol=icmp":                                         `id="rule-protocol-wrong"`,
		"device=fw1&source_ip=1&destination_ip=2&port=1&protocol=tcp&to_interface=" + strings.Repeat("x", 101): `id="rule-to_interface-wrong"`,
	} {
		if status, page := ask(typed); status != http.StatusBadRequest || strings.Count(page, `-wrong" class`) != 1 || !strings.Contains(page, want) {
			t.Errorf("%s: %d %s", typed, status, page)
		}
	}
	for _, typed := range []string{"device=edge&type=FortiGate", "device=other&type=FortiGate", "device=nas&type=x", ""} {
		if status, page := ask(typed); status != http.StatusNotFound {
			t.Errorf("%q: %d %s", typed, status, page)
		}
	}
	if status, _ := p.press(t, t.Context(), bob, decidePath, strings.Repeat("x", maxForm+1)); status != http.StatusBadRequest {
		t.Errorf("a form that is too large: %d", status)
	}
	if status, page := p.get(t, &bob, decidePath); status != http.StatusSeeOther {
		t.Errorf("the answer has an address: %d %s", status, page)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, p.url+decidePath, strings.NewReader(print))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(p.cookies[bob.ID])
	if r, err := client(t, false).Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("a form of another website: %v %v", r, err)
	}
	if n := p.lastRecord(t, bob).Seq; n != before {
		t.Errorf("%d calls that never were", n-before)
	}

	// The checks of every call hold here too.
	_, _ = p.post(t, p.alice, "/relay/pause")
	if _, page := ask(print); !strings.Contains(page, "All AI access of your organization is paused") || !strings.Contains(page, `value="10.0.0.140"`) {
		t.Errorf("paused: %s", page)
	}
	_, _ = p.post(t, p.alice, "/relay/resume")
	hubOnly := p.srv.relays
	p.srv.relays = signsOut{hubOnly, func() { _ = p.st.RevokeSession(t.Context(), p.cookies[bob.ID].Value) }}
	if _, page := ask(print); !strings.Contains(page, "no longer signed in to Besfort: sign in and try again") {
		t.Errorf("signed out: %s", page)
	}
	p.srv.relays = hubOnly
	if status, _ := ask(print); status != http.StatusSeeOther {
		t.Errorf("without a sign-in: %d", status)
	}
	bob = p.viewer(t)
	if status, page := p.press(t, t.Context(), p.carol, decidePath, print+"&type=FortiGate"); status != http.StatusOK || !strings.Contains(page, "No relay is connected") {
		t.Errorf("another organization: %d %s", status, page)
	}
	stop()
	if _, page := ask(print + "&type=FortiGate"); !strings.Contains(page, "is not connected") || strings.Contains(page, "The rules") {
		t.Errorf("the relay is away: %s", page)
	}
}

// shownDecision is the page for an answer.
func shownDecision(t *testing.T, res link.Result) (views.Decision, string) {
	t.Helper()
	v := views.Decision{Question: views.RuleQuestion{Device: "lab", Fields: map[string]string{"source_ip": "10.0.0.5", "destination_ip": "192.0.2.10", "port": "443", "protocol": "udp"}}, At: time.Now()}
	readDecision(&v, res)
	var page strings.Builder
	if err := views.DecisionPage(views.Page{}, views.User{}, v).Render(t.Context(), &page); err != nil {
		t.Fatal(err)
	}
	return v, page.String()
}

const certain = "The rules allow it|The rules deny it|The rules send it into a VPN|The rule that decides"

func TestEachKindOfDecision(t *testing.T) {
	all := decisions(t)
	const notes = "not what the FortiGate did"
	for name, want := range map[string][]string{
		"allowed":           {"The rules allow it", "The rule that decides", "Office to printers", "Number 2, place 2 in the list. Its action: allow.", notes, "comes in on lan and goes out on printers.", "looked at 2 rules", "Rules that nearly fit", "Guests", "All else fits. It is for traffic that goes out on another interface.", "This FortiGate has 7.4.8."},
		"denied":            {"The rules deny it", "The rule that decides", "No printing for guests", "Its action: deny.", "It fits too, but it stands further down in the list."},
		"no-rule":           {"The rules deny it", ">No rule fits<", "What no rule allows, the firewall blocks.", "This port doesn&#39;t belong to its services."},
		"same-end":          {"The rules allow it", "The first rule that fits for sure", "The result is the same either way.", "Rules above it that can fit too", "Office to the print server", "whether the address where the traffic goes to belongs to it"},
		"above-deny":        {">Not known<", "the relay can&#39;t say what happens to this traffic", "The first rule that fits for sure", "does not say what happens to the traffic", "Block some people", "whether its schedule holds at the moment; whether the person is one of its users", "<code>may_come_first</code>"},
		"only-maybe":        {">Not known<", "No rule fits for sure", "This does not mean that the traffic is blocked.", "Rules that can fit", "Staff web"},
		"itself":            {">Not known<", "is an address of the FortiGate itself", "looked at 1 rule that is"},
		"deny-maybe":        {"The rules deny it", "No rule fits for sure", "The rules below that can fit deny it too.", ">Rules that can fit<", "Interns stay inside"},
		"many":              {"The rules allow it", "The result is the same either way.", "Team 20", "3 more rules like these are not shown.", "Number 30, place 24"},
		"no-action":         {">Not known<", "What its action does is not known.", "The first rule that fits for sure", "Office to the internet", "Number 3, place 1 in the list. Its action: not known."},
		"port-fwd-many":     {">Not known<", "Shop 20", "1 more rule like these is not shown."},
		"port-fwd-maybe":    {">Not known<", "The outside address of a virtual IP is not known, and destination_ip can be that one.", "belongs to a virtual IP, or can belong to one.", "Virtual IP Floating, address inside: 10.0.0.150"},
		"hidden":            {">Not known<", "Web server of public-", "Some names here stand in for what the relay hides.", "public-abc-1 for a public IP address"},
		"port-fwd":          {">Not known<", "Rules for the port forward", "Virtual IP Shop, address inside: 10.0.0.150", "Old web server", "whether it leads to the interface of the address inside"},
		"vpn":               {"The rules send it into a VPN", "Its action: send into a VPN."},
		"odd-action":        {">Not known<", "Its action: not known.", "What its action does is not known."},
		"no-id":             {"Number not known, place 1"},
		"names":             {"&lt;b&gt;Bold&lt;/b&gt;&lt;script&gt;alert(1)&lt;/script&gt;", "[removed by relay: text looked like instructions to an AI]", "took out 1 text "},
		"new-version":       {"FortiOS 8.0.3 is untested with this relay"},
		"needs-to":          {"&#34;Goes out on&#34; is needed: the address is in no network of an interface.", "For the internet, take the one that leads there.", `aria-describedby="rule-to_interface-wrong rule-to_interface-hint" aria-invalid="true" autofocus`, `value="192.0.2.10"`, `<option value="udp" selected>`},
		"needs-from":        {"&#34;Comes in on&#34; is needed", `id="rule-from_interface-wrong"`},
		"no-such-interface": {`id="rule-to_interface-wrong"`, ">lab has no interface with this name, and no zone with interfaces in it.<"},
		"no-address":        {"&#34;From address&#34; must be one IP address", "&#34;To address&#34; must be one IP address"},
		"mixed":             {"&#34;From address&#34; and &#34;To address&#34; must both be IPv4 or both be IPv6"},
	} {
		v, page := shownDecision(t, all[name])
		for _, s := range want {
			if !strings.Contains(page, s) {
				t.Errorf("%s: no %q: %s", name, s, page)
			}
		}
		for s := range strings.SplitSeq(certain, "|") {
			if strings.Contains(page, s) && (v.Result == views.NotKnown || all[name].Failed) {
				t.Errorf("%s: it says %q", name, s)
			}
		}
		if strings.Contains(page, "<script>alert") || strings.Contains(page, "no words for") || strings.Contains(page, "list_interfaces") || v.Problem != "" {
			t.Errorf("%s: %s", name, page)
		}
		if strings.Contains(page, "Some names here stand in") != (name == "hidden") {
			t.Errorf("%s: what it says about hidden names: %s", name, page)
		}
		delete(all, name)
	}
	if len(all) > 0 {
		t.Errorf("nobody looks at %d answers", len(all))
	}
	for reason, want := range map[string]string{"the call took longer than 60 seconds and was stopped: try again": "The call took longer than 60 seconds", "invalid arguments: something new": "Invalid arguments: something new"} {
		if _, page := shownDecision(t, link.Result{Texts: []string{reason}, Failed: true}); !strings.Contains(page, "There is no answer") || !strings.Contains(page, want) || !strings.Contains(page, `value="10.0.0.5"`) {
			t.Errorf("%s: %s", reason, page)
		}
	}
}

// What the page can't read is no decision. What contradicts itself is no yes and no no, but it can be "not known".
func TestDecisionThatNobodyCanRead(t *testing.T) {
	all := decisions(t)
	const shown, notCertain, never = "shown", "not as a yes or a no", "never"
	const maybe, fits = `{"place":1,"action":"accept","unsure":["users"]}`, "it fits, but stands further down"
	const head = `{"result":"accept","from_interface":"a","to_interface":"b","rules_checked":60,"decision_note":"n"`
	const plain = head + `,"place":2,"rule":{"action":"accept"}`
	near := func(place int, why string) string {
		return fmt.Sprintf(`{"place":%d,"action":"deny","why":%q}`, place, why)
	}
	nears := func(n int) string {
		var list []string
		for i := range n {
			list = append(list, near(3+i, "w"))
		}
		return strings.Join(list, ",")
	}
	denied := func(more string) string { return strings.Replace(head, `"accept"`, `"deny"`, 1) + more + `}` }
	first := func(from, to string) string {
		return plain + `,"may_come_first":[` + strings.Replace(maybe, from, to, 1) + `]}`
	}
	for text, want := range map[string]string{
		plain + `}`:                              shown,
		plain + `,"device":"lab"}`:               shown,
		plain + `,"nearly":[` + nears(50) + `]}`: shown,
		plain + `,"nearly":[` + nears(51) + `]}`: never,
		plain + `,"nearly":[` + near(1, "everything fits but service") + `,` + near(3, fits) + `]}`: shown,
		first("", ""): shown,
		denied(""):    shown,
		denied(`,"may_come_first":[` + strings.Replace(maybe, "accept", "deny", 1) + `],"nearly":[` + near(2, "everything fits but service") + `]`): shown,

		// The rules that can come first.
		first("accept", "deny"):        notCertain,
		first("accept", "another one"): notCertain,
		first("accept", ""):            notCertain,
		first(`:1`, `:2`):              notCertain, // it is the one that decides
		first(`:1`, `:3`):              notCertain, // it doesn't stand above
		first(`"users"`, ``):           notCertain, // no reason
		plain + `,"may_come_first":[` + maybe + `,` + maybe + `]}`:            notCertain,
		plain + `,"more_may_come_first":3}`:                                   notCertain, // which ones?
		plain + `,"may_come_first":[` + maybe + `],"more_may_come_first":59}`: notCertain, // it looked at 60
		denied(`,"may_come_first":[` + maybe + `]`):                           notCertain,

		// The rule that decides.
		strings.Replace(plain, `"rule":{`, `"rule":{"unsure":["users"],`, 1) + `}`:                  notCertain,
		strings.Replace(plain, `"rule":{`, `"rule":{"why":"everything fits but service",`, 1) + `}`: notCertain,
		strings.Replace(plain, `"rule":{"action":"accept"}`, `"rule":{"action":"deny"}`, 1) + `}`:   notCertain,
		strings.Replace(plain, `"rule":{"action":"accept"}`, `"rule":{}`, 1) + `}`:                  notCertain,
		head + `}`: notCertain, // nothing allows it
		strings.Replace(head, `"accept"`, `"ipsec"`, 1) + `}`: notCertain,
		denied(`,"place":2`):                                     notCertain,
		strings.Replace(plain, `:60`, `:0`, 1) + `}`:             notCertain,
		strings.Replace(plain, `"n"`, `"Not known: x"`, 1) + `}`: notCertain,

		// The rules that nearly fit.
		plain + `,"nearly":[` + near(1, fits) + `]}`:                          notCertain,
		plain + `,"nearly":[` + near(2, "everything fits but service") + `]}`: notCertain,
		plain + `,"nearly":[` + near(1, "something new") + `]}`:               notCertain,
		plain + `,"nearly":[` + near(3, "") + `]}`:                            notCertain,
		denied(`,"nearly":[` + near(3, fits) + `]`):                           notCertain,

		// With a virtual IP nobody knows.
		plain + `,"virtual_ip_rules":[{"place":1,"action":"accept","virtual_ip":"v"}]}`: notCertain,
		plain + `,"more_virtual_ip_rules":1}`:                                           notCertain,

		first(`"users"`, `"users"`+strings.Repeat(`,"users"`, 60)):                  never,
		plain + `,"nearly":[` + near(3, strings.Repeat("w", 501)) + `]}`:            never,
		plain + `,"nearly":[` + near(-3, "w") + `]}`:                                never,
		plain + `,"more_may_come_first":-1}`:                                        never,
		plain + `,"more_virtual_ip_rules":-1}`:                                      never,
		strings.Replace(plain, `"place":2`, `"place":0`, 1) + `}`:                   never,
		strings.Replace(plain, `"place":2`, `"place":2000000`, 1) + `}`:             never,
		strings.Replace(plain, `"rule":{`, `"rule":{"id":-1,`, 1) + `}`:             never,
		strings.Replace(plain, `"n"`, `""`, 1) + `}`:                                never,
		strings.Replace(plain, `"n"`, `"`+strings.Repeat("n", 20_001)+`"`, 1) + `}`: never,
		strings.Replace(plain, `"rules_checked":60,`, ``, 1) + `}`:                  never,
		strings.Replace(plain, `"from_interface":"a",`, ``, 1) + `}`:                never,
		strings.Replace(plain, `"result":"accept"`, `"result":"allow"`, 1) + `}`:    never,
		strings.ReplaceAll(plain, `"accept"`, `"allow"`) + `}`:                      never, // also when the rule has the same word
		`{"result":"accept"}`: never,
		`null`:                never,
		`no JSON`:             never,
	} {
		for _, known := range []bool{true, false} {
			if !known {
				text = regexp.MustCompile(`"result":"(accept|deny|ipsec)"`).ReplaceAllString(text, `"result":"not known"`)
			}
			v, page := shownDecision(t, link.Result{Texts: []string{text}})
			ok := want == shown || want == notCertain && !known
			cant := strings.Contains(page, "Besfort can&#39;t read this answer")
			if ok && (cant || v.Result == "") || !ok && (!cant || v.Result != "") {
				t.Errorf("read %v, want %s: %.300s", !cant, want, text)
			}
			for s := range strings.SplitSeq(certain, "|") {
				if (!ok || !known) && strings.Contains(page, s) {
					t.Errorf("it says %q for %.300s", s, text)
				}
			}
		}
	}
	// These have a reason of their own, and an update doesn't help.
	for text, want := range map[string]string{
		`{"truncated":true,"message":"m"}`: "The answer is too large for the relay to send",
		plain + `,"truncated":true}`:       "The answer is too large for the relay to send",
		plain + `,"device":"fw2"}`:         "The relay answered about another device",
	} {
		if v, page := shownDecision(t, link.Result{Texts: []string{text}}); v.Result != "" || !strings.Contains(page, want) || strings.Contains(page, "updates") || strings.Contains(page, "The rules") {
			t.Errorf("%s: %s", text, page)
		}
	}
	// What the page leaves out it counts, also when none is there.
	if _, page := shownDecision(t, link.Result{Texts: []string{strings.Replace(plain, `"accept"`, `"not known"`, 1) + `,"more_may_come_first":3}`}}); !strings.Contains(page, "3 more rules like these are not shown.") || strings.Contains(page, "<ul class=\"mt-3") {
		t.Errorf("more rules without one: %s", page)
	}
	// The words about hidden names are text of the relay, and not more than fits on a page.
	if v, page := shownDecision(t, link.Result{Texts: []string{plain + `}`, `{"hidden_notice":"<b>` + strings.Repeat("é", 3000) + `"}`}}); len([]rune(v.Hidden)) != 2000 || !strings.Contains(page, "&lt;b&gt;éé") {
		t.Errorf("the words about hidden names: %d", len(v.Hidden))
	}
	if v, _ := shownDecision(t, link.Result{}); v.Problem == "" {
		t.Error("an answer without a text was read")
	}
	// A word that a newer relay has is shown as it is, and an action that nobody knows is never an allow or a deny.
	odd := all["above-deny"]
	odd.Texts = []string{strings.NewReplacer(`"schedule","users"`, `"moon"`, `"action":"deny"`, `"action":"another one"`).Replace(odd.Texts[0])}
	if _, page := shownDecision(t, odd); !strings.Contains(page, "something that Besfort has no words for (moon)") || strings.Count(page, "Its action: not known.") != 1 {
		t.Errorf("new words: %s", page)
	}
}
