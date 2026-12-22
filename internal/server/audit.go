package server

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/web/views"
)

// AuditLog is what the audit page needs. *audit.Log implements it.
type AuditLog interface {
	List(ctx context.Context, tenantID string, f audit.Filter) ([]audit.Record, bool, error)
	Choices(ctx context.Context, tenantID string) (audit.Choices, error)
}

const dayFormat = "2006-01-02"

// auditFilter reads the filters from the address. A value that makes no sense is left out,
// and a note says so.
func auditFilter(query string) (f audit.Filter, notes []string) {
	q, err := url.ParseQuery(query)
	if err != nil {
		notes = append(notes, "A part of the address could not be read and was left out.")
	}
	text := func(name string) string {
		v := strings.ReplaceAll(q.Get(name), "\r\n", "\n")                                          // browsers send line breaks this way
		if !utf8.ValidString(v) || strings.Contains(v, "\x00") || utf8.RuneCountInString(v) > 400 { // no name in a record is like that
			notes = append(notes, "One filter in the address is not valid or too long and was left out.")
			return ""
		}
		return v
	}
	f = audit.Filter{UserID: text("person"), Device: text("device"), Tool: text("tool"), Search: strings.TrimSpace(text("q"))}
	switch d := text("decision"); d {
	case "", audit.Allowed, audit.Denied:
		f.Decision = d
	default:
		notes = append(notes, "The address asks for an unknown decision. Allowed and refused calls are shown.")
	}
	if d := text("day"); d != "" {
		day, err := time.Parse(dayFormat, d)
		if err != nil || day.IsZero() {
			notes = append(notes, "The day in the address is not a valid date. All days are shown.")
		} else {
			f.Day = day
		}
	}
	if b := text("before"); b != "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n < 1 {
			notes = append(notes, "The address asks for an unknown page. The newest calls are shown.")
		} else {
			f.Before = n
		}
	}
	return f, notes
}

// auditQuery is the address of a filtered list, without the page.
func auditQuery(f audit.Filter) url.Values {
	q := url.Values{}
	for name, v := range map[string]string{"person": f.UserID, "device": f.Device, "tool": f.Tool, "decision": f.Decision, "q": f.Search} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if !f.Day.IsZero() {
		q.Set("day", f.Day.Format(dayFormat))
	}
	return q
}

func (s *Server) auditFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "reading the audit trail failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "The audit trail could not be read. Try again in a minute.")
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		http.Redirect(w, r, "/signin", http.StatusSeeOther)
		return
	}
	f, notes := auditFilter(r.URL.RawQuery)
	records, more, err := s.audit.List(r.Context(), u.TenantID, f)
	if err != nil {
		s.auditFailed(w, r, err)
		return
	}
	choices, err := s.audit.Choices(r.Context(), u.TenantID)
	if err != nil {
		s.auditFailed(w, r, err)
		return
	}
	q := auditQuery(f)
	v := views.AuditList{
		Notes:    notes,
		Filtered: len(q) > 0,
		People:   options(choices.Users, f.UserID, choices.Cut),
		Devices:  options(choices.Devices, f.Device, choices.Cut),
		Tools:    options(choices.Tools, f.Tool, choices.Cut),
		Decision: f.Decision,
		Search:   f.Search,
		Day:      q.Get("day"),
		Empty:    len(choices.Tools) == 0,
		Cut:      choices.Cut,
	}
	for _, rec := range records {
		v.Calls = append(v.Calls, viewCall(rec))
	}
	if f.Before > 0 {
		v.NewestURL = "/audit?" + q.Encode()
	}
	if more {
		q.Set("before", strconv.FormatInt(records[len(records)-1].Seq, 10))
		v.OlderURL = "/audit?" + q.Encode()
	}
	s.render(w, r, http.StatusOK, views.Audit(s.page("Audit trail"), viewUser(*u), v))
}

// options marks the chosen value. It stays in the list when no record has it. cut means that
// the list lacks values, so a missing one can have calls.
func options(choices []audit.Choice, chosen string, cut bool) []views.Option {
	var out []views.Option
	found := chosen == ""
	for _, c := range choices {
		out = append(out, views.Option{Value: c.Value, Label: c.Label, Selected: c.Value == chosen})
		found = found || c.Value == chosen
	}
	if !found {
		label := chosen
		if !cut {
			label += " (no calls)"
		}
		out = append(out, views.Option{Value: chosen, Label: label, Selected: true})
	}
	return out
}

func viewCall(r audit.Record) views.AuditCall {
	c := views.AuditCall{
		Number: r.Seq, Time: r.Time, Person: r.User, Client: r.Client, Device: r.Device, Tool: r.Tool,
		Allowed: r.Decision == audit.Allowed, Failed: r.Outcome != audit.OK,
	}
	if c.Person == "" {
		c.Person = r.UserID
	}
	return c
}
