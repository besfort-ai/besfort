package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// reviewTool has the tool that reviews a type of device.
var reviewTool = map[string]string{"FortiGate": "review_firewall", "OPNsense": "review_firewall", "Switch": "review_switch", "Active Directory": "review_directory"}

const reviewPath = "/devices/review"

// reviewTime is a bit more than the longest time a call may take.
const reviewTime = 90 * time.Second

// reviewDevice reviews one device and shows the result. It is not stored. The review itself has the
// time of a call, everything before and after it the time of a page.
func (s *Server) reviewDevice(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.pageLimit)
	defer cancel()
	u := s.needUser(w, r.WithContext(ctx))
	if u == nil {
		return
	}
	if err := r.ParseForm(); err != nil { // smallForms says how large it can be
		s.problemWay(w, r, http.StatusBadRequest, "Nothing was reviewed", "The form is too large or broke off. Start the review on the page \"Devices\".", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	name, kind, tool := s.toolFor(u.TenantID, r.PostForm, reviewTool)
	from, _ := strconv.Atoi(r.PostFormValue("from"))
	from = min(max(from, 0), 1_000_000)
	if tool == "" {
		s.problemWay(w, r, http.StatusNotFound, "Nothing to review", "The relay does not know this device, or cannot review it. Look at the page \"Devices\" again.", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	args, err := json.Marshal(map[string]any{"device": name, "offset": from, "limit": views.FindingsOnPage})
	if err != nil {
		s.problemWay(w, r, http.StatusBadRequest, "Nothing to review", "This is not the name of a device.", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	v := readReview(s.askRelay(w, r, *u, tool, args, s.findings != nil))
	v.Device, v.Type, v.At = name, kind, time.Now().UTC()
	v.Seen, v.TooLong = seen(v)
	compare(&v, r.PostFormValue("seen"))
	ctx, cancel = context.WithTimeout(r.Context(), s.pageLimit)
	defer cancel()
	r = r.WithContext(ctx)
	v.Called = s.called(ctx, u.TenantID)[name].Name
	s.markAccepted(ctx, *u, &v)
	if p, ok := s.userPage(w, r, u, "Review of "+name, "devices"); ok {
		s.render(w, r, http.StatusOK, views.ReviewPage(p, viewUser(*u), v))
	}
}

// toolFor returns the device that a form names, its kind, and the tool of tools for it. Without a tool there is nothing to ask.
func (s *Server) toolFor(tenantID string, form url.Values, tools map[string]string) (name, kind, tool string) {
	name, kind = form.Get("device"), form.Get("type")
	list, _, connected := s.relays.Devices(tenantID)
	if connected { // without a relay only the page knows, and the kind only chooses one of these tools
		kind = ""
		if i := slices.IndexFunc(list, func(d link.Device) bool { return d.Name == name }); i >= 0 {
			kind = list[i].Type
		}
	}
	if name == "" {
		return name, kind, ""
	}
	return name, kind, tools[kind]
}

// askRelay runs a tool for the person who pressed a button. The answer can take longer than a page.
func (s *Server) askRelay(w http.ResponseWriter, r *http.Request, u store.User, tool string, args json.RawMessage, objects bool) link.Result {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(reviewTime))
	return s.ai.FromPage(r.Context(), u, func(ctx context.Context) (bool, error) {
		now, err := s.currentUser(r.WithContext(ctx))
		return now != nil, err
	}, tool, args, objects)
}

// pageFindings are the findings that one page shows. A relay sends no more, because the page asks for so many.
// Of an answer with more, only the number of them is kept.
type pageFindings struct {
	first []views.Finding // nil when the answer has no list
	all   int
}

func (p *pageFindings) UnmarshalJSON(b []byte) error {
	var all []struct{} // takes no memory for what is in it
	if err := json.Unmarshal(b, &all); err != nil || all == nil {
		return err
	}
	var first [views.FindingsOnPage]views.Finding // Go leaves out what has no place in it
	if err := json.Unmarshal(b, &first); err != nil {
		return err
	}
	p.first, p.all = first[:min(len(all), len(first))], len(all)
	return nil
}

// mostGaps is more than an answer has room for when each one names a check and a reason.
const mostGaps = 10_000

// pageGaps are the checks that could not be done. The page shows them all, so it never leaves one out silently.
type pageGaps []views.Gap

func (p *pageGaps) UnmarshalJSON(b []byte) error {
	var all []struct{}
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	if len(all) > mostGaps {
		return errors.New("this is no review")
	}
	return json.Unmarshal(b, (*[]views.Gap)(p))
}

// readReview turns the relay's answer into what the page shows. Everything in it can come from
// the device, so it stays text.
func readReview(res link.Result) views.Review {
	const unreadable = "The relay sent an answer that Besfort cannot read. Whoever runs the relay's computer updates the relay. Then try again."
	if len(res.Texts) == 0 {
		return views.Review{Problem: unreadable}
	}
	if res.Failed {
		return views.Review{Problem: failure(res.Texts[0])}
	}
	var a struct {
		Truncated bool `json:"truncated"`
		// Version says that the firewall's software is not a tested one, so that values can be wrong.
		Version    string         `json:"version_note"`
		Hostname   string         `json:"hostname"`
		Domain     string         `json:"domain"`
		Firmware   string         `json:"firmware"`
		Release    string         `json:"version"`
		Counts     map[string]int `json:"counts"`
		Findings   pageFindings   `json:"findings"`
		Notes      []string       `json:"notes"`
		NotChecked pageGaps       `json:"not_checked"`
		Checks     []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
			Fix    string `json:"fix"`
		} `json:"checks"`
		Total  *int `json:"total"`
		Offset int  `json:"offset"`
	}
	if err := json.Unmarshal([]byte(res.Texts[0]), &a); err != nil {
		return views.Review{Problem: unreadable}
	}
	if a.Truncated {
		return views.Review{Problem: "The result is larger than the relay may send. On the relay's computer, \"besfort review --device NAME\" shows all of it. NAME is the name of this device."}
	}
	parts, ok := reviewed(res.Texts[0])
	counted := 0
	for _, n := range a.Counts {
		ok = ok && n >= 0
		counted += n
	}
	// Without the notes nobody would know what was not checked.
	if !ok || a.Findings.first == nil || len(a.Notes) == 0 || a.Offset < 0 || a.Total == nil || *a.Total < 0 || *a.Total == 0 && counted > 0 || *a.Total < a.Offset+a.Findings.all && a.Findings.all > 0 {
		return views.Review{Problem: unreadable}
	}
	findings := a.Findings.first
	if a.Version != "" {
		a.Notes = slices.Insert(a.Notes, 0, a.Version)
	}
	// Why something matters is there once for each check, and so is how to fix it, unless the finding has its own way.
	reason, fix := map[string]string{}, map[string]string{}
	for _, c := range a.Checks {
		reason[c.ID], fix[c.ID] = c.Reason, c.Fix
	}
	for i := range findings {
		f := &findings[i]
		f.Why, f.Recommendation = reason[f.ID], cmp.Or(f.Recommendation, fix[f.ID])
	}
	slices.SortStableFunc(findings, func(x, y views.Finding) int { return cmp.Compare(x.Rank(), y.Rank()) })
	v := views.Review{Hostname: cmp.Or(a.Hostname, a.Domain), Firmware: cmp.Or(a.Firmware, a.Release), Parts: parts, Counts: a.Counts, Findings: findings,
		Notes: a.Notes, NotChecked: a.NotChecked, Total: *a.Total, From: a.Offset}
	v.Removed = removed(res.Texts[1:])
	return v
}

// failure is the reason why there is no answer, as a page shows it.
func failure(reason string) string {
	text := []rune(reason + " ")
	text[0] = unicode.ToUpper(text[0])
	return string(text[:min(len(text), 500)])
}

// removed is how many texts the relay took out. It can say more than one thing beside an answer.
func removed(beside []string) (most int) {
	for _, text := range beside {
		var n struct {
			Removed int `json:"removed_total"`
		}
		_ = json.Unmarshal([]byte(text), &n)
		most = max(most, n.Removed)
	}
	return most
}

// partName is what a review counts, such as "policies", "access_points" or "ipv6_rules".
var partName = regexp.MustCompile(`^([a-z][a-z0-9]*(?:_[a-z0-9]+)*)_reviewed$`)

// reviewed reads what the review looked at, and how much of it. Each kind of device has its own parts:
// a firewall has "policies_reviewed", a switch "ports_reviewed". It is not ok when one of them is no count.
func reviewed(answer string) (parts []views.Part, ok bool) {
	var all map[string]json.RawMessage
	_ = json.Unmarshal([]byte(answer), &all) // it was read before
	for _, key := range slices.Sorted(maps.Keys(all)) {
		m := partName.FindStringSubmatch(key)
		if m == nil {
			continue
		}
		n := -1 // also for null
		if err := json.Unmarshal(all[key], &n); err != nil || n < 0 {
			return nil, false
		}
		part := views.Part{Name: strings.ReplaceAll(m[1], "_", " "), Count: n}
		for _, in := range []string{"enabled", "on", "up"} { // how many of them do something, such as "ports_up"
			var some *int
			if json.Unmarshal(all[m[1]+"_"+in], &some) == nil && some != nil && 0 <= *some && *some <= n {
				part.Some = strconv.Itoa(*some) + " " + in
				break
			}
		}
		parts = append(parts, part)
	}
	return parts, true
}
