package server

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/web/views"
)

// reviewTool has the tool that reviews a type of device.
var reviewTool = map[string]string{"FortiGate": "review_firewall", "Active Directory": "review_directory"}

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
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	name, kind := r.PostFormValue("device"), r.PostFormValue("type")
	from, _ := strconv.Atoi(r.PostFormValue("from"))
	from = min(max(from, 0), 1_000_000)
	list, _, connected := s.relays.Devices(u.TenantID)
	i := slices.IndexFunc(list, func(d link.Device) bool { return d.Name == name })
	if connected { // without a relay only the page knows, and the kind only chooses one of these tools
		kind = ""
		if i >= 0 {
			kind = list[i].Type
		}
	}
	tool := reviewTool[kind]
	if tool == "" || name == "" {
		s.problemWay(w, r, http.StatusNotFound, "Nothing to review", "The relay does not know this device, or cannot review it. Look at the page \"Devices\" again.", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(reviewTime)) // longer than for a page
	args, err := json.Marshal(map[string]any{"device": name, "offset": from, "limit": views.FindingsOnPage})
	if err != nil {
		s.problemWay(w, r, http.StatusBadRequest, "Nothing to review", "This is not the name of a device.", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	res := s.ai.FromPage(r.Context(), *u, func(ctx context.Context) (bool, error) {
		now, err := s.currentUser(r.WithContext(ctx))
		return now != nil, err
	}, tool, args, s.findings != nil)
	v := readReview(res)
	v.Device, v.Type, v.At = name, kind, time.Now().UTC()
	ctx, cancel = context.WithTimeout(r.Context(), s.pageLimit)
	defer cancel()
	r = r.WithContext(ctx)
	s.markAccepted(ctx, *u, &v)
	if p, ok := s.userPage(w, r, u, "Review of "+name, "devices"); ok {
		s.render(w, r, http.StatusOK, views.ReviewPage(p, viewUser(*u), v))
	}
}

// readReview turns the relay's answer into what the page shows. Everything in it can come from
// the device, so it stays text.
func readReview(res link.Result) views.Review {
	const unreadable = "The relay sent an answer that Besfort cannot read. Whoever runs the relay's computer updates the relay. Then try again."
	if len(res.Texts) == 0 {
		return views.Review{Problem: unreadable}
	}
	if res.Failed {
		text := []rune(res.Texts[0] + " ")
		text[0] = unicode.ToUpper(text[0])
		return views.Review{Problem: string(text[:min(len(text), 500)])}
	}
	var a struct {
		Truncated bool `json:"truncated"`
		// Version says that the firewall's software is not a tested one, so that values can be wrong.
		Version    string          `json:"version_note"`
		Hostname   string          `json:"hostname"`
		Domain     string          `json:"domain"`
		Firmware   string          `json:"firmware"`
		Release    string          `json:"version"`
		Counts     map[string]int  `json:"counts"`
		Findings   []views.Finding `json:"findings"`
		Notes      []string        `json:"notes"`
		NotChecked []views.Gap     `json:"not_checked"`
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
	if !ok || a.Findings == nil || len(a.Notes) == 0 || a.Offset < 0 || a.Total == nil || *a.Total < 0 || *a.Total == 0 && counted > 0 || *a.Total < a.Offset+len(a.Findings) && len(a.Findings) > 0 {
		return views.Review{Problem: unreadable}
	}
	a.Findings = a.Findings[:min(len(a.Findings), views.FindingsOnPage)] // no relay sends more, because the page asks for so many
	if a.Version != "" {
		a.Notes = slices.Insert(a.Notes, 0, a.Version)
	}
	// Why something matters is there once for each check, and so is how to fix it, unless the finding has its own way.
	reason, fix := map[string]string{}, map[string]string{}
	for _, c := range a.Checks {
		reason[c.ID], fix[c.ID] = c.Reason, c.Fix
	}
	for i := range a.Findings {
		f := &a.Findings[i]
		f.Why, f.Recommendation = reason[f.ID], cmp.Or(f.Recommendation, fix[f.ID])
	}
	slices.SortStableFunc(a.Findings, func(x, y views.Finding) int { return cmp.Compare(x.Rank(), y.Rank()) })
	v := views.Review{Hostname: cmp.Or(a.Hostname, a.Domain), Firmware: cmp.Or(a.Firmware, a.Release), Parts: parts, Counts: a.Counts, Findings: a.Findings,
		Notes: a.Notes, NotChecked: a.NotChecked, Total: *a.Total, From: a.Offset}
	if len(res.Texts) > 1 {
		var n struct {
			Removed int `json:"removed_total"`
		}
		_ = json.Unmarshal([]byte(res.Texts[1]), &n)
		v.Removed = max(n.Removed, 1)
	}
	return v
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
		parts = append(parts, views.Part{Name: strings.ReplaceAll(m[1], "_", " "), Count: n})
	}
	return parts, true
}
