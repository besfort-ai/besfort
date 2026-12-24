package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"
	"unicode"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/web/views"
)

// reviewTool has the tool that reviews a type of device.
var reviewTool = map[string]string{"FortiGate": "review_firewall"}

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
	name := r.PostFormValue("device")
	from, _ := strconv.Atoi(r.PostFormValue("from"))
	from = min(max(from, 0), 1_000_000)
	list, _, connected := s.relays.Devices(u.TenantID)
	i := slices.IndexFunc(list, func(d link.Device) bool { return d.Name == name })
	tool := reviewTool["FortiGate"]
	switch {
	case connected && i >= 0:
		tool = reviewTool[list[i].Type]
	case connected || name == "":
		tool = ""
	}
	if tool == "" {
		s.problem(w, r, http.StatusNotFound, "Nothing to review", "The relay does not know this device, or cannot review it. Look at the page \"Devices\" again.")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(reviewTime)) // longer than for a page
	args, err := json.Marshal(map[string]any{"device": name, "offset": from, "limit": views.FindingsOnPage})
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "Nothing to review", "This is not the name of a device.")
		return
	}
	res := s.ai.FromPage(r.Context(), *u, func(ctx context.Context) (bool, error) {
		now, err := s.currentUser(r.WithContext(ctx))
		return now != nil, err
	}, tool, args)
	v := readReview(res)
	v.Device, v.At = name, time.Now().UTC()
	ctx, cancel = context.WithTimeout(r.Context(), s.pageLimit)
	defer cancel()
	r = r.WithContext(ctx)
	if p, ok := s.userPage(w, r, u, "Review of "+name, "devices"); ok {
		s.render(w, r, http.StatusOK, views.ReviewPage(p, viewUser(*u), v))
	}
}

// readReview turns the relay's answer into what the page shows. Everything in it can come from
// the device, so it stays text.
func readReview(res link.Result) views.Review {
	const unreadable = "The relay sent an answer that Besfort cannot read. Update the relay and try again."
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
		Firmware   string          `json:"firmware"`
		Policies   int             `json:"policies_reviewed"`
		Counts     map[string]int  `json:"counts"`
		Findings   []views.Finding `json:"findings"`
		Notes      []string        `json:"notes"`
		NotChecked []views.Gap     `json:"not_checked"`
		Checks     []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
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
	// Without the notes nobody would know what was not checked.
	if a.Findings == nil || len(a.Notes) == 0 || a.Total == nil || *a.Total < a.Offset+len(a.Findings) && len(a.Findings) > 0 {
		return views.Review{Problem: unreadable}
	}
	if a.Version != "" {
		a.Notes = slices.Insert(a.Notes, 0, a.Version)
	}
	why := map[string]string{}
	for _, c := range a.Checks {
		why[c.ID] = c.Reason
	}
	for i := range a.Findings {
		a.Findings[i].Why = why[a.Findings[i].ID]
	}
	slices.SortStableFunc(a.Findings, func(x, y views.Finding) int { return cmp.Compare(x.Rank(), y.Rank()) })
	v := views.Review{Hostname: a.Hostname, Firmware: a.Firmware, Policies: a.Policies, Counts: a.Counts, Findings: a.Findings,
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
