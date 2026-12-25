package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/web/views"
)

// madeReview makes a review out of "check severity object" for each finding, or "check severity object = title".
func madeReview(kind string, at time.Time, total int, all ...string) views.Review {
	v := views.Review{Type: kind, At: at, Total: total}
	for _, f := range all {
		p := strings.SplitN(f, " ", 3)
		object, title, _ := strings.Cut(p[2], " = ")
		v.Findings = append(v.Findings, views.Finding{ID: p[0], Severity: p[1], Object: object, Title: cmp.Or(title, "t")})
	}
	return v
}

func TestCompare(t *testing.T) {
	then := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	now := then.Add(time.Hour)
	var hundred []string
	for i := range views.FindingsOnPage {
		hundred = append(hundred, fmt.Sprintf("F-1 low policy %d", i))
	}
	for name, c := range map[string]struct {
		kind              string
		before, after     []string
		totalWas, totalIs int      // 0: all of them are on the page
		openWas, openIs   []string // checks that could not be done
		want              string   // new | may be new | different from before | gone | not known
	}{
		"nothing changed":        {"FortiGate", []string{"F-1 high policy 1"}, []string{"F-1 high policy 1"}, 0, 0, nil, nil, "||||"},
		"one new, one gone":      {"FortiGate", []string{"F-1 high policy 1", "F-2 low policy 1"}, []string{"F-1 high policy 1", "F-1 high policy 2"}, 0, 0, nil, nil, "F-1 policy 2|||F-2 policy 1|"},
		"all gone":               {"FortiGate", []string{"F-1 high policy 1", "F-1 high policy 2"}, nil, 0, 0, nil, nil, "|||F-1 policy 1,F-1 policy 2|"},
		"the first ones":         {"FortiGate", nil, []string{"F-1 high policy 1"}, 0, 0, nil, nil, "F-1 policy 1||||"},
		"more serious":           {"FortiGate", []string{"F-1 low policy 1"}, []string{"F-1 high policy 1"}, 0, 0, nil, nil, "||F-1 policy 1 low||"},
		"a second one":           {"Switch", []string{"S-1 low port 3 = in"}, []string{"S-1 medium port 3 = out", "S-1 low port 3 = in"}, 0, 0, nil, nil, "S-1 port 3||||"},
		"one of two is gone":     {"Switch", []string{"S-1 medium port 3 = out", "S-1 low port 3 = in"}, []string{"S-1 low port 3 = in"}, 0, 0, nil, nil, "|||S-1 port 3|"},
		"the same text twice":    {"Switch", []string{"S-1 medium port 3", "S-1 low port 3"}, []string{"S-1 low port 3"}, 0, 0, nil, nil, "|||S-1 port 3|"},
		"both more serious":      {"Switch", []string{"S-1 low port 3 = in", "S-1 medium port 3 = out"}, []string{"S-1 medium port 3 = in", "S-1 high port 3 = out"}, 0, 0, nil, nil, "||S-1 port 3 low,S-1 port 3 medium||"},
		"other texts too":        {"Active Directory", []string{"A-1 low domain x = b", "A-1 medium domain x = 90 days"}, []string{"A-1 medium domain x = 91 days"}, 0, 0, nil, nil, "||A-1 domain x 90 days|A-1 domain x|"},
		"another one instead":    {"FortiGate", []string{"F-5 low policy 3 = plain"}, []string{"F-5 low policy 3 = encrypted"}, 0, 0, nil, nil, "||F-5 policy 3 plain||"},
		"the check wasn't done":  {"FortiGate", []string{"F-1 high policy 1", "F-2 low policy 1"}, nil, 0, 0, nil, []string{"F-2"}, "|||F-1 policy 1|F-2 policy 1"},
		"it wasn't done before":  {"FortiGate", nil, []string{"F-1 high policy 1", "F-2 low policy 1"}, 0, 0, []string{"F-2"}, nil, "F-1 policy 1|F-2 policy 1|||"},
		"it was done in part":    {"FortiGate", []string{"F-2 low policy 1"}, []string{"F-2 low policy 1"}, 0, 0, []string{"F-2"}, []string{"F-2"}, "||||"},
		"another policy":         {"FortiGate", []string{"F-1 high policy 9 (Shop)"}, []string{"F-1 high policy 10 (Shop)"}, 0, 0, nil, nil, "F-1 policy 10 (Shop)|||F-1 policy 9 (Shop)|"},
		"more before than shown": {"FortiGate", hundred, []string{"F-1 low policy 0", "F-1 low policy 700"}, 250, 0, nil, nil, "|||99|"},
		"more now than shown":    {"FortiGate", []string{"F-1 low policy 0", "F-9 low policy 0"}, hundred, 0, 101, nil, nil, "99||||"},
		"more both times":        {"FortiGate", hundred, hundred[1:], 250, 240, nil, nil, "||||"},
	} {
		if c.totalWas == 0 {
			c.totalWas = len(c.before)
		}
		if c.totalIs == 0 {
			c.totalIs = len(c.after)
		}
		old, v := madeReview(c.kind, then, c.totalWas, c.before...), madeReview(c.kind, now, c.totalIs, c.after...)
		for _, id := range c.openWas {
			old.NotChecked = append(old.NotChecked, views.Gap{ID: id, Reason: "a"}, views.Gap{ID: id, Reason: "b"})
		}
		for _, id := range c.openIs {
			v.NotChecked = append(v.NotChecked, views.Gap{ID: id})
		}
		s, large := seen(old)
		compare(&v, s)
		if s == "" || large || v.Compared == nil {
			t.Errorf("%s: not compared, with %q", name, s)
			continue
		}
		var parts [5][]string
		for _, f := range v.Findings {
			if f.New {
				parts[0] = append(parts[0], f.ID+" "+f.Object)
			}
			if f.MaybeNew != "" {
				parts[1] = append(parts[1], f.ID+" "+f.Object)
			}
			if f.WasSeverity+f.WasTitle != "" {
				parts[2] = append(parts[2], f.ID+" "+f.Object+" "+f.WasSeverity+f.WasTitle)
			}
		}
		if n := v.Compared; n.New != len(parts[0]) || n.MaybeNew != len(parts[1]) || n.Changed != len(parts[2]) || !n.At.Equal(then) {
			t.Errorf("%s: %+v", name, n)
		}
		for i, l := range [][]views.PastFinding{v.Compared.Gone, v.Compared.Unsure} {
			for _, f := range l {
				parts[3+i] = append(parts[3+i], f.Check+" "+f.Object)
				if (f.Why != "") != (i == 1) {
					t.Errorf("%s: why nobody can tell: %q", name, f.Why)
				}
			}
		}
		var got []string
		for _, p := range parts {
			if len(p) > 50 {
				p = []string{fmt.Sprint(len(p))}
			}
			got = append(got, strings.Join(p, ","))
		}
		if got := strings.Join(got, "|"); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}

	// What makes no sense is not compared, and never an error for the person.
	good := `{"at":1766656800,"total":1,"list":[["F-1","low","policy 1","t"]],"open":["F-2"]}`
	for name, bad := range map[string]string{
		"nothing": "", "no JSON": "x", "null": "null", "no time": `{"total":0,"list":[]}`, "a time to come": strings.Replace(good, "1766656800", "99999999999", 1),
		"too small a total": strings.Replace(good, `"total":1`, `"total":0`, 1), "an empty text": strings.Replace(good, "policy 1", "", 1),
		"a long text": strings.Replace(good, "policy 1", strings.Repeat("a", maxSeenText+1), 1), "too many": `{"at":1766656800,"total":101,"list":[` + strings.Repeat(`,["F-1","low","p","t"]`, 101)[1:] + `]}`,
		"an empty check": strings.Replace(good, "F-2", "", 1), "too many checks": strings.Replace(good, `"F-2"`, strings.Repeat(`"F-2",`, maxSeenOpen)+`"F-2"`, 1),
		"too large": good + strings.Repeat(" ", maxSeen),
	} {
		v := madeReview("FortiGate", now, 1, "F-1 low policy 1")
		if compare(&v, bad); v.Compared != nil {
			t.Errorf("%s was compared", name)
		}
	}
	v := madeReview("FortiGate", now, 1, "F-1 low policy 1")
	if compare(&v, good); v.Compared == nil {
		t.Error("the good one was not compared")
	}
	// An OPNsense, where a rule has only a place in the list. A relay that doesn't say what a finding is about, another
	// page of the review, and one that is far too large.
	old, second := madeReview("FortiGate", now, 1, "F-1 low "), madeReview("FortiGate", now, 201, "F-1 low policy 1")
	second.From = 100
	places := madeReview("OPNsense", now, 1, "F-1 low rule 3 (Shop)")
	large := madeReview("FortiGate", now, views.FindingsOnPage)
	for i := range views.FindingsOnPage {
		large.Findings = append(large.Findings, views.Finding{ID: "F-1", Severity: "low", Object: fmt.Sprint(i), Title: strings.Repeat("ä", maxSeenText/2)})
	}
	open := madeReview("FortiGate", now, 0)
	for i := range maxSeenOpen + 1 {
		open.NotChecked = append(open.NotChecked, views.Gap{ID: fmt.Sprint(i)})
	}
	for name, v := range map[string]*views.Review{"an OPNsense": &places, "without an object": &old, "the second page": &second} {
		s, large := seen(*v)
		if compare(v, good); v.Compared != nil || s != "" || large {
			t.Errorf("%s was compared", name)
		}
	}
	for name, v := range map[string]views.Review{"long texts": large, "very many checks": open} {
		if s, tooLong := seen(v); s != "" || !tooLong {
			t.Errorf("%s: a page takes along %d bytes", name, len(s))
		}
	}
	// A review without a result takes along what the page before did, for the next try.
	failed := views.Review{Problem: "p", At: now}
	if compare(&failed, good); failed.Seen != good || failed.Compared != nil {
		t.Errorf("after a failed one: %+v", failed)
	}
}

func TestReviewAgainSaysWhatChanged(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	answer := make(chan link.Result, 1)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	relay := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1",
		Tools: []link.Tool{{Name: "review_firewall", Access: link.ReadOnly, InputSchema: json.RawMessage(`{"type":"object","properties":{"device":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}}}`)}},
		Run:   func(context.Context, link.Call) link.Result { return <-answer },
		Devices: func(context.Context) []link.Device {
			return []link.Device{{Name: "fw1", Type: "FortiGate", Reachable: true, Since: time.Now()}}
		}}
	go func() { _ = relay.Connect(t.Context()) }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, page := p.get(t, &bob, "/devices"); strings.Contains(page, "Review this firewall") {
			break
		} else if time.Now().After(end) {
			t.Fatal(page)
		}
	}
	takesAlong := regexp.MustCompile(`name="seen" value="([^"]*)"`)
	review := func(findings string, total int, notChecked, seen string) (page, next string) {
		t.Helper()
		answer <- link.Result{Texts: []string{fmt.Sprintf(`{"policies_reviewed":3,"counts":{},"total":%d,"notes":["n"],"not_checked":[%s],"findings":[%s]}`, total, notChecked, findings)}}
		status, page := p.review(t, t.Context(), bob, url.Values{"device": {"fw1"}, "seen": {seen}}.Encode())
		if status != 200 {
			t.Fatalf("status %d: %s", status, page)
		}
		if m := takesAlong.FindStringSubmatch(page); m != nil {
			next = html.UnescapeString(m[1])
		}
		return page, next
	}
	const one = `{"id":"FGT-001","severity":"high","object":"policy 1","title":"Policy 1 (<b>a</b>) is open"}`
	const two = `{"id":"FGT-002","severity":"low","object":"policy 2","title":"t2"}`
	const gap = `{"id":"FGT-001","title":"g","reason":"r"}`
	first, next := review(one, 1, "", "")
	if strings.Contains(first, "Since the review before") || next == "" || !strings.Contains(first, "also says what is new and what is gone") {
		t.Fatalf("the first review, which takes along %q: %s", next, first)
	}
	_, afterGap := review("", 0, gap, "")
	for name, c := range map[string]struct {
		findings, gaps, seen string
		want, not            []string
	}{
		"another one":     {two, "", next, []string{"Since the review before", "1 new, 1 gone.", ">Gone<", "Policy 1 (&lt;b&gt;a&lt;/b&gt;) is open", "Check FGT-001, high", ">New</span>"}, []string{">Not known<", "<b>a"}},
		"none":            {"", "", next, []string{"0 new, 1 gone.", "No findings in what was checked"}, []string{">New<"}},
		"the same":        {one, "", next, []string{"The same findings."}, []string{">New<", ">Gone<", "Before:"}},
		"less serious":    {strings.Replace(one, "high", "low", 1), "", next, []string{"0 new, 0 gone. 1 of the others is different from before.", "Severity before:</strong> high"}, []string{">New<", "Before:</strong> P"}},
		"another text":    {strings.Replace(one, "is open", "has no log", 1), "", next, []string{"1 of the others is different", "Before:</strong> Policy 1 (&lt;b&gt;a&lt;/b&gt;) is open"}, []string{">New<", "Severity before"}},
		"it was not done": {"", gap, next, []string{"0 new, 0 gone.", ">Not known<", "could not be done this time"}, []string{">Gone<", "The same findings"}},
		"done now":        {one, "", afterGap, []string{"0 new, 0 gone. 1 may be new.", "May be new:</strong> The review before could not do"}, []string{">New<", "The same findings"}},
	} {
		page, _ := review(c.findings, strings.Count(c.findings, "{"), c.gaps, c.seen)
		for _, want := range c.want {
			if !strings.Contains(page, want) {
				t.Errorf("%s: without %q: %s", name, want, page)
			}
		}
		for _, not := range c.not {
			if strings.Contains(page, not) {
				t.Errorf("%s: with %q: %s", name, not, page)
			}
		}
	}

	// The largest one that a page takes along comes through, also when a browser writes each character as three.
	var many []string
	for i := range views.FindingsOnPage {
		many = append(many, fmt.Sprintf(`{"id":"FGT-001","severity":"high","object":"policy %d","title":"%s"}`, i, strings.Repeat("Ж", 205)))
	}
	page, large := review(strings.Join(many, ","), len(many), "", "")
	if len(large) < maxSeen*9/10 {
		t.Fatalf("it takes along only %d bytes: %.300s", len(large), page)
	}
	if page, _ = review(strings.Join(many, ","), len(many), "", large); !strings.Contains(page, "The same findings.") {
		t.Errorf("a large one is not compared: %.3000s", page)
	}
	if page, _ = review(strings.Replace(one, "Policy 1", strings.Repeat("a", maxSeenText+1), 1), 1, "", ""); !strings.Contains(page, "texts of this one are too long") || strings.Contains(page, "also says what is new") {
		t.Errorf("a text that is too long: %s", page)
	}
	if status, page := p.review(t, t.Context(), bob, url.Values{"device": {"fw1"}, "seen": {strings.Repeat("x", maxReviewForm)}}.Encode()); status != 400 || !strings.Contains(page, "The form is too large") {
		t.Errorf("a form that is far too large: %d %s", status, page)
	}
	review(one, 1, "", next)
	// What the page took along is in no record.
	if rec := p.lastRecord(t, bob); string(rec.Args) != `{"device":"fw1","limit":100,"offset":0}` && string(rec.Args) != `{"device":"fw1","limit":100}` {
		t.Errorf("arguments %s", rec.Args)
	}
}
