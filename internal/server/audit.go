package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// AuditLog is what the audit pages need. *audit.Log implements it.
type AuditLog interface {
	List(ctx context.Context, tenantID string, f audit.Filter) ([]audit.Record, bool, error)
	Get(ctx context.Context, tenantID string, seq int64) (audit.Record, error)
	Choices(ctx context.Context, tenantID string) (audit.Choices, error)
	Refused(ctx context.Context, tenantID string, since time.Time) (n int, all bool, err error)
	Busiest(ctx context.Context, tenantID string, since time.Time, least int) ([]audit.Busy, error)
	VerifyPart(ctx context.Context, tenantID string, c *audit.Check) error
	AppendChange(ctx context.Context, tx pgx.Tx, tenantID string, c audit.Change) error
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
	f = audit.Filter{UserID: text("person"), Client: text("client"), Device: text("device"), Tool: text("tool"), Search: strings.TrimSpace(text("q"))}
	switch d := text("decision"); d {
	case "", audit.Allowed, audit.Denied:
		f.Decision = d
	default:
		notes = append(notes, "The address asks for an unknown decision. Allowed and refused calls are shown.")
	}
	switch k := text("kind"); k {
	case "", "calls", "changes":
		f.Kind = k
	default:
		notes = append(notes, "The address asks for something else than calls or changes. Both are shown.")
	}
	if d := text("day"); d != "" {
		zone, err := time.LoadLocation(text("zone")) // of the browser. Empty is UTC
		if err != nil || zone == time.Local {
			notes = append(notes, "The address asks for an unknown time zone. The day is one in UTC.")
			zone = time.UTC
		}
		// Noon, because there are days without midnight: the clock goes from 23:59 to 01:00.
		day, err := time.ParseInLocation(dayFormat+" 15", d+" 12", zone)
		if err != nil || day.Year() == 1 {
			notes = append(notes, "The day in the address is not a valid date. All days are shown.")
		} else {
			f.Day = day
		}
	}
	if b := text("before"); b != "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n < 1 {
			notes = append(notes, "The address asks for an unknown page. The newest records are shown.")
		} else {
			f.Before = n
		}
	}
	return f, notes
}

// auditQuery is the address of a filtered list, without the page.
func auditQuery(f audit.Filter) url.Values {
	q := url.Values{}
	for name, v := range map[string]string{"person": f.UserID, "client": f.Client, "device": f.Device, "tool": f.Tool, "decision": f.Decision, "kind": f.Kind, "q": f.Search} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if !f.Day.IsZero() {
		q.Set("day", f.Day.Format(dayFormat))
		if zone := f.Day.Location(); zone != time.UTC {
			q.Set("zone", zone.String())
		}
	}
	return q
}

func (s *Server) auditFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, audit.ErrBusy) {
		s.log.WarnContext(r.Context(), "the audit trail is busy, too many long reads at the same moment", "err", err)
		s.problem(w, r, http.StatusServiceUnavailable, "The audit trail is busy", "Too many people read it at the same moment. Try again in a few seconds.")
		return
	}
	s.log.ErrorContext(r.Context(), "reading the audit trail failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "The audit trail could not be read. Try again in a minute.")
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	f, notes := auditFilter(r.URL.RawQuery)
	// Both read many records, so they run at the same time when there are enough connections.
	var choices audit.Choices
	var choicesErr, crash error
	var wg sync.WaitGroup
	wg.Go(func() {
		// A panic here would stop the whole server, because recoverer only sees the request.
		defer func() {
			if v := recover(); v != nil {
				crash = fmt.Errorf("%v\n%s", v, debug.Stack())
			}
		}()
		choices, choicesErr = s.audit.Choices(r.Context(), u.TenantID)
	})
	records, more, err := s.audit.List(r.Context(), u.TenantID, f)
	wg.Wait()
	if crash != nil {
		panic(crash)
	}
	if err := errors.Join(err, choicesErr); err != nil {
		s.auditFailed(w, r, err)
		return
	}
	q, called := auditQuery(f), s.called(r.Context(), u.TenantID)
	v := views.AuditList{
		Notes:    notes,
		Filtered: len(q) > 0,
		People:   options(choices.Users, f.UserID, choices.Cut),
		Clients:  options(choices.Clients, f.Client, choices.Cut),
		Devices:  calledToo(called, options(choices.Devices, f.Device, choices.Cut)),
		Tools:    options(choices.Tools, f.Tool, choices.Cut),
		Decision: f.Decision,
		Kind:     f.Kind,
		Search:   f.Search,
		Day:      q.Get("day"),
		Zone:     q.Get("zone"),
		Empty:    len(choices.Users) == 0,
		Cut:      choices.Cut,
	}
	for _, rec := range records {
		c := viewCall(rec)
		c.Called = called[rec.Device].Name
		v.Calls = append(v.Calls, c)
	}
	if f.Before > 0 {
		v.NewestURL = "/audit?" + q.Encode()
	}
	if more {
		q.Set("before", strconv.FormatInt(records[len(records)-1].Seq, 10))
		v.OlderURL = "/audit?" + q.Encode()
	}
	if p, ok := s.userPage(w, r, u, "Audit trail", "audit"); ok {
		s.render(w, r, http.StatusOK, views.Audit(p, viewUser(*u), v))
	}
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
			label += " (no records)"
		}
		out = append(out, views.Option{Value: chosen, Label: label, Selected: true})
	}
	return out
}

func viewCall(r audit.Record) views.AuditCall {
	c := views.AuditCall{
		Number: r.Seq, Time: r.Time, Person: r.User, PersonID: r.UserID, Client: r.Client, Relay: r.Relay, Device: r.Device,
		Tool: r.Tool, Allowed: r.Decision == audit.Allowed, Reason: r.Reason, Failed: r.Outcome != audit.OK,
		Duration: (time.Duration(r.DurationMS) * time.Millisecond).String(), ResultBytes: r.ResultBytes, ResultSHA256: r.ResultSHA256,
		Organization: r.Organization, PrevHash: r.PrevHash, Hash: r.Hash,
		Role: r.Role, ConnectionID: r.ConnectionID, RelayVersion: r.RelayVersion, ReadOnly: r.Access == "read", Canceled: r.Outcome == audit.Canceled,
		Change: r.Change, Target: r.Target, TargetID: r.TargetID, From: r.From, To: r.To,
	}
	if c.Person == "" {
		c.Person = r.UserID
	}
	if n := gateway.WhatNext(r.Reason); n != nil && r.Change == "" && r.Outcome != audit.OK {
		c.Why, c.Next, c.NextURL, c.NextLabel = n.Short, n.Text, n.URL, n.Label
	}
	var args bytes.Buffer
	if len(r.Args) > 0 && json.Indent(&args, r.Args, "", "  ") == nil {
		c.Args = args.String()
	}
	return c
}

// auditRecord shows one record. The check of the whole chain takes longer, so the page asks
// for it on its own at .../chain. Without scripts that address is a page as well.
func (s *Server) auditRecord(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	seq, notNumber := strconv.ParseInt(r.PathValue("number"), 10, 64)
	wantChain := strings.HasSuffix(r.URL.Path, "/chain")
	onlyChain := wantChain && r.Header.Get("HX-Request") == "true"
	var rec audit.Record
	err := notNumber
	if err == nil {
		rec, err = s.audit.Get(r.Context(), u.TenantID, seq)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			if onlyChain {
				s.log.ErrorContext(r.Context(), "checking the audit trail failed", "err", err)
				s.render(w, r, http.StatusOK, views.ChainResult(views.AuditChain{Failed: true, URL: r.URL.Path}))
				return
			}
			s.auditFailed(w, r, err)
			return
		}
	}
	if err != nil {
		if !onlyChain {
			s.problemWay(w, r, http.StatusNotFound, "Not found", "There is no record with this number in the last 7 days.", views.Way{URL: "/audit", Text: "See the audit trail"})
			return
		}
		seq = 0 // there is no such record, so a made-up number starts no check beside the one a minute
	}
	var chain *views.AuditChain
	if wantChain {
		ctx, cancel := context.WithTimeout(r.Context(), s.chainLimit)
		defer cancel()
		c, err := s.checkChain(ctx, u.TenantID, seq)
		if err != nil {
			s.log.ErrorContext(r.Context(), "checking the audit trail failed", "err", err)
			c = views.AuditChain{Failed: true}
		}
		chain = &c
		c.URL = r.URL.Path
		if onlyChain {
			s.render(w, r, http.StatusOK, views.ChainResult(c))
			return
		}
	}
	if p, ok := s.userPage(w, r, u, fmt.Sprintf("Record %d", seq), "audit"); ok {
		c := viewCall(rec)
		c.Now, c.Called = s.deviceNow(u.TenantID, rec), s.called(r.Context(), u.TenantID)[rec.Device].Name
		s.render(w, r, http.StatusOK, views.AuditRecord(p, viewUser(*u), c, chain))
	}
}

// deviceNow says whether a device answers at the moment, for a call that the relay answered with an error. It says
// nothing when the relay is away or doesn't know the device any more.
func (s *Server) deviceNow(tenantID string, r audit.Record) string {
	if s.relays == nil || r.Device == "" || !gateway.FromTheRelay(r.Reason) {
		return ""
	}
	list, _, _ := s.relays.Devices(tenantID)
	for _, d := range list {
		switch {
		case d.Name != r.Device:
		case d.Reachable:
			return "At the moment, the relay can read " + d.Name + ". If it was away before, ask again."
		case d.Problem != "":
			return "At the moment, the relay can't read " + d.Name + ": " + d.Problem
		default:
			return "At the moment, the relay can't read " + d.Name + "."
		}
	}
	return ""
}

// chainAge is how long one check of a chain is shown again, counted from its start. For a long chain it counts from its end.
const chainAge = time.Minute

// longChainAge is how long the check of a long chain counts, before it begins again at the first record. Until then
// only what came since is checked, and the page says when the check began.
const longChainAge = 10 * time.Minute

// chainCheck is how far the check of one organization's records is, and its last result. Everybody of the organization
// shares it, so opening many records costs one check. It only goes on while somebody looks at a record.
type chainCheck struct {
	mu          sync.Mutex
	result      views.AuditChain
	covers      int64     // the last record that is part of the result
	until       time.Time // how long the result is shown again
	check       audit.Check
	began, last time.Time // when it began, and when it last went on
	long        bool      // it took more than one request
	asked       time.Time // when somebody last looked
}

// forgetChains drops the checks that nobody asked for in a long time. The next one begins at the first record anyway.
func (s *Server) forgetChains() {
	s.chains.Range(func(tenantID, v any) bool {
		if c := v.(*chainCheck); c.mu.TryLock() { // otherwise it goes on right now
			if time.Since(c.asked) > longChainAge {
				s.chains.CompareAndDelete(tenantID, v)
			}
			c.mu.Unlock()
		}
		return true
	})
}

// checkChain goes on with the check for s.chainPart, and says how far it is. The result covers the record seq: when that one
// came after the last check, what is new since then is checked first.
func (s *Server) checkChain(ctx context.Context, tenantID string, seq int64) (views.AuditChain, error) {
	s.forgetChains()
	v, _ := s.chains.LoadOrStore(tenantID, &chainCheck{asked: time.Now()})
	c := v.(*chainCheck)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = time.Now()
	if time.Now().Before(c.until) && (c.result.Broken || seq <= c.covers) {
		return c.result, nil
	}
	left := !c.check.Done && time.Since(c.last) > chainAge
	age := chainAge
	if c.long {
		age = longChainAge
	}
	old := c.check.Done && time.Since(c.began) >= age
	more := c.check.Done && !old // only what came since is checked, so the page says when the check began
	if left || old {
		c.check, c.began, c.long = audit.Check{}, time.Now().UTC(), false
	}
	for end := time.Now().Add(s.chainPart); ; {
		err := s.audit.VerifyPart(ctx, tenantID, &c.check)
		now := time.Now().UTC()
		if b := (*audit.BrokenError)(nil); errors.As(err, &b) {
			c.result, c.until = views.AuditChain{Checked: now, Broken: true, BrokenAt: b.Seq, Reason: b.Reason}, now.Add(chainAge)
			c.check, c.last = audit.Check{}, time.Time{} // the next one looks at everything again
			return c.result, nil
		}
		if err != nil {
			if !c.long {
				c.last = time.Time{} // nobody has heard of this check yet, so the next one begins at the first record
			}
			return views.AuditChain{}, err
		}
		c.last = now
		if c.check.Done {
			c.result, c.covers, c.until = views.AuditChain{Checked: now, Records: c.check.Records}, c.check.Last, c.began.Add(chainAge)
			if c.long {
				c.until = now.Add(chainAge)
			}
			if c.long || more {
				c.result.Began = c.began
			}
			return c.result, nil
		}
		if now.After(end) {
			c.long = true
			return views.AuditChain{Running: true, Records: c.check.Records, Of: c.check.Records + c.check.Left}, nil
		}
	}
}
