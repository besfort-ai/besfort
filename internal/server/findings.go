package server

import (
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
	"unicode/utf8"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/findings"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// Findings keeps which findings an admin accepted.
type Findings interface {
	List(ctx context.Context, tenantID, device string) ([]findings.Listed, error)
	About(ctx context.Context, tenantID, device string, checks, names, prints []string) ([]findings.Accepted, error)
	Without(ctx context.Context, tenantID string, known []string, most int) ([]findings.Kept, error)
	Accept(ctx context.Context, by store.User, a findings.Accepted) error
	TakeBack(ctx context.Context, by store.User, id string) error
	TakeBackAll(ctx context.Context, by store.User, device string) error
}

// WithFindings lets admins accept findings. Call it before Handler.
func (s *Server) WithFindings(f Findings) *Server {
	s.findings = f
	return s
}

const (
	askForFindings = "Ask an admin of your organization to accept a finding or to take that back."
	acceptPath     = "/devices/findings/accept"
)

var errNoDevice = errors.New("the relay does not have this device now")

func acceptedView(a findings.Accepted, now time.Time) *views.Accepted {
	return &views.Accepted{Reason: a.Reason, By: a.By, At: a.At.UTC(), Until: a.Until, Over: findings.Over(a.Until, now)}
}

// markAccepted says at each finding whether somebody accepted it, and gives an admin the form to do it.
func (s *Server) markAccepted(ctx context.Context, u store.User, v *views.Review) {
	if s.findings == nil || v.Problem != "" {
		return
	}
	checks, names, prints := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, f := range v.Findings {
		if findings.CanAccept(f.ID, f.Severity, f.Objects) {
			checks[f.ID] = true
			for name, print := range f.Objects {
				names[name], prints[print] = true, true
			}
		}
	}
	// Both are read before the first finding is marked: without one of them, all findings have to be open.
	all, err := s.findings.List(ctx, u.TenantID, v.Device)
	var list []findings.Accepted
	if err == nil && len(checks) > 0 {
		list, err = s.findings.About(ctx, u.TenantID, v.Device, slices.Collect(maps.Keys(checks)), slices.Collect(maps.Keys(names)), slices.Collect(maps.Keys(prints)))
	}
	if err != nil {
		s.log.ErrorContext(ctx, "reading the accepted findings failed", "tenant", u.TenantID, "err", err)
		if len(v.Findings) > 0 {
			v.Notes = slices.Insert(v.Notes, 0, "Besfort cannot read right now which findings were accepted. So all of them are shown as open.")
		}
		return
	}
	now := time.Now()
	holds, met := map[string]bool{}, map[string]bool{}                       // for a finding of this page, and is about the same as one
	first := func(fits func(a *findings.Accepted) bool) *findings.Accepted { // the newest
		for i := range list {
			if fits(&list[i]) {
				return &list[i]
			}
		}
		return nil
	}
	for i := range v.Findings {
		if ctx.Err() != nil {
			return // nobody waits for the page any more
		}
		f := &v.Findings[i]
		if a := first(func(a *findings.Accepted) bool {
			return a.Covers(f.ID, f.Severity, f.Objects) && !findings.Over(a.Until, now)
		}); a != nil {
			f.Accepted, holds[a.ID] = acceptedView(*a, now), true
		}
		for j := range list {
			met[list[j].ID] = met[list[j].ID] || list[j].About(f.ID, f.Objects)
		}
	}
	sayWhatIsLeft(v, slices.DeleteFunc(all, func(a findings.Listed) bool { return holds[a.ID] || findings.Over(a.Until, now) }), met)
	if len(checks) == 0 {
		sayWhatIsMissing(v)
		return
	}
	asked := false
	for i := range v.Findings {
		if ctx.Err() != nil {
			return // nobody waits for the page any more
		}
		f := &v.Findings[i]
		if f.Accepted != nil {
			continue
		}
		if !findings.CanAccept(f.ID, f.Severity, f.Objects) {
			f.NoForm = u.Role == store.Admin
			continue
		}
		if a := first(func(a *findings.Accepted) bool { return a.About(f.ID, f.Objects) && !holds[a.ID] }); a != nil {
			f.Before = acceptedView(*a, now)
			f.Before.Worse = a.Worse(f.ID, f.Severity, f.Objects)
			added := a.Added(f.Objects)
			f.Before.About = added[:min(len(added), 3)]
			f.Before.More = len(added) - len(f.Before.About)
		}
		if u.Role == store.Admin {
			objects, _ := json.Marshal(f.Objects)
			f.Form = &views.AcceptForm{Number: i + 1, Device: v.Device, Check: f.ID, Severity: f.Severity, Title: f.Title, Objects: string(objects), Today: now.UTC().Format(time.DateOnly)}
		} else if !asked {
			f.AskAdmin, asked = true, true
		}
	}
}

// sayWhatIsLeft looks at the accepted findings that no finding of the page is known to be. Each can be one for which the
// relay doesn't say what it is about, or the review didn't find it. met are those that share an object with a finding.
func sayWhatIsLeft(v *views.Review, left []findings.Listed, met map[string]bool) {
	byCheck, skipped := map[string][]int{}, map[string]bool{}
	about := make([]thing, len(v.Findings))
	for i, f := range v.Findings {
		if f.Accepted != nil {
			continue
		}
		byCheck[f.ID] = append(byCheck[f.ID], i)
		if about[i] = oneThing(v.Type, f.Object); len(f.Objects) > 0 {
			about[i] = oneThing(v.Type, slices.Collect(maps.Keys(f.Objects))...)
		}
	}
	for _, g := range v.NotChecked {
		skipped[g.ID] = true
	}
	whole := len(v.Findings) == v.Total && !skipped[""] // otherwise it can be on another page
	for _, a := range left {
		was := thing{}
		if a.More == 0 {
			was = oneThing(v.Type, a.About...)
		}
		found := met[a.ID]
		for _, i := range byCheck[a.Check] {
			if was.differs(about[i]) {
				continue
			}
			found = true
			if f := &v.Findings[i]; !findings.CanAccept(f.ID, f.Severity, f.Objects) {
				f.Unclear = true
			}
		}
		if whole && !found && !skipped[a.Check] {
			v.NotFound++
		}
	}
}

// thing is a policy of a FortiGate or a port of a switch. It is empty for everything that can get another name, and when
// a finding is about more than one.
type thing struct{ domain, name string }

var (
	policyName = regexp.MustCompile(`^(?:([^ /]+)/)?policy ([0-9]+)(?: .*)?$`)
	portName   = regexp.MustCompile(`^port (.+?)(?: \((?:in|out)(?:, from [0-9]+ percent)?\))?$`)
	noName     = regexp.MustCompile(`^interface [0-9]+$|\(name not shown\)|\[removed`) // the relay counts a port without a name
)

func oneThing(kind string, names ...string) (one thing) {
	for i, n := range names {
		var t thing
		if m := policyName.FindStringSubmatch(n); kind == "FortiGate" && m != nil {
			t = thing{m[1], m[2]}
		} else if m := portName.FindStringSubmatch(n); kind == "Switch" && m != nil && !noName.MatchString(m[1]) {
			t.name = m[1]
		}
		if t.name == "" || i > 0 && t != one {
			return thing{}
		}
		one = t
	}
	return one
}

// differs says whether two are surely not the same.
func (t thing) differs(other thing) bool {
	return t.name != "" && other.name != "" && (t.name != other.name || t.domain != "" && other.domain != "" && t.domain != other.domain)
}

// sayWhatIsMissing is for an answer without what the findings are about. A relay leaves it out when the answer would
// get too large with it, and v0.1.0 never sends it. One note at the top is enough then.
func sayWhatIsMissing(v *views.Review) {
	hides := false
	for i := range v.Findings {
		hides, v.Findings[i].Unclear = hides || v.Findings[i].Unclear, false
	}
	if hides {
		v.Notes = slices.Insert(v.Notes, 0, "The relay did not say what each finding is about, for example because there are very many. So Besfort can't tell which ones were accepted. All are shown as open, and none can be accepted here.")
	}
}

// findingAccept stores what an admin accepted. The form is a part of a review that nobody stored, so
// the answer replaces only the form.
func (s *Server) findingAccept(w http.ResponseWriter, r *http.Request) {
	u := s.admin(w, r, askForFindings)
	if u == nil {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.problemWay(w, r, http.StatusBadRequest, "Nothing was accepted", "The form is too large or broke off. Review the device again.", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	form := views.AcceptForm{Device: r.PostForm.Get("device"), Check: r.PostForm.Get("check"), Severity: r.PostForm.Get("severity"), Title: r.PostForm.Get("title"), Objects: r.PostForm.Get("objects"),
		Reason: strings.TrimSpace(r.PostForm.Get("reason")), Until: r.PostForm.Get("until"), Today: time.Now().UTC().Format(time.DateOnly)}
	form.Number, _ = strconv.Atoi(r.PostForm.Get("number"))
	a := findings.Accepted{Device: form.Device, Check: form.Check, Severity: form.Severity, Reason: form.Reason}
	err := json.Unmarshal([]byte(form.Objects), &a.Objects)
	if err == nil && form.Until != "" {
		var day time.Time
		day, err = time.Parse(time.DateOnly, form.Until)
		a.Until = &day
	}
	devices, _, _ := s.relays.Devices(u.TenantID)
	switch {
	case err != nil:
		err = findings.ErrInvalid
	case !slices.ContainsFunc(devices, func(d link.Device) bool { return d.Name == form.Device }):
		err = errNoDevice // otherwise a form made by hand could store any number of names
	default:
		err = s.findings.Accept(r.Context(), *u, a)
	}
	part := r.Header.Get("HX-Request") == "true"
	switch {
	case err == nil && part:
		s.log.InfoContext(r.Context(), "a finding was accepted", "tenant", u.TenantID, "user", u.ID)
		s.render(w, r, http.StatusOK, views.FindingAccepted(form.Number, form.Device))
		return
	case err == nil:
		http.Redirect(w, r, acceptedPage(form.Device), http.StatusSeeOther)
		return
	case errors.Is(err, findings.ErrInvalid):
		form.Wrong = "Nothing was accepted. Write a reason of up to 250 characters, and choose today or a later day."
	case errors.Is(err, errNoDevice):
		form.Wrong = "Nothing was accepted, because the relay is not connected or no longer has this device. Try again in a minute."
	case errors.Is(err, findings.ErrFull):
		form.Wrong = "Nothing was accepted, because too much is already for this device or for your organization. Take back what is no longer needed."
	case errors.Is(err, findings.ErrNotAdmin):
		form.Wrong = "Nothing was accepted, because you are no longer an admin. " + askForFindings
	default:
		s.log.ErrorContext(r.Context(), "accepting a finding failed", "tenant", u.TenantID, "err", err)
		form.Wrong = "Nothing was accepted, because Besfort cannot store it at the moment. Try again in a minute."
	}
	if part {
		s.render(w, r, http.StatusOK, views.AcceptFinding(form)) // htmx shows no answer with an error status
		return
	}
	s.problemWay(w, r, http.StatusBadRequest, "Nothing was accepted", strings.TrimPrefix(form.Wrong, "Nothing was accepted. ")+" Go back to try again.", back(r))
}

// findingsPage lists what was accepted for a device. Everybody in the organization may see it.
func (s *Server) findingsPage(w http.ResponseWriter, r *http.Request) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	device := r.URL.Query().Get("device")
	if !deviceName(device) {
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
		return
	}
	list, err := s.findings.List(r.Context(), u.TenantID, device)
	if err != nil {
		s.findingsFailed(w, r, err)
		return
	}
	var shown []views.Accepted
	for _, a := range list {
		shown = append(shown, views.Accepted{ID: a.ID, Check: a.Check, About: a.About, More: a.More, Reason: a.Reason, By: a.By, At: a.At.UTC(), Until: a.Until, Over: findings.Over(a.Until, time.Now())})
	}
	kind := "" // of a device that the relay still has and can review
	devices, _, _ := s.relays.Devices(u.TenantID)
	i := slices.IndexFunc(devices, func(d link.Device) bool { return d.Name == device })
	if i >= 0 && reviewTool[devices[i].Type] != "" {
		kind = devices[i].Type
	}
	gone := s.deviceGone(u.TenantID, device)
	if p, ok := s.userPage(w, r, u, "Accepted findings of "+device, "devices"); ok {
		s.render(w, r, http.StatusOK, views.AcceptedFindings(p, viewUser(*u), device, s.called(r.Context(), u.TenantID)[device].Name, kind, i >= 0, gone, u.Role == store.Admin, shown))
	}
}

// deviceName says whether a device can be called that.
func deviceName(name string) bool {
	return name != "" && utf8.ValidString(name) && !strings.ContainsRune(name, 0)
}

// deviceGone says whether the relay is connected and has no device with this name.
func (s *Server) deviceGone(tenantID, device string) bool {
	devices, told, connected := s.relays.Devices(tenantID)
	return connected && !told.IsZero() && !slices.ContainsFunc(devices, func(d link.Device) bool { return d.Name == device })
}

// goneDevices returns the devices that the relay no longer has, but that still have accepted findings.
func (s *Server) goneDevices(ctx context.Context, tenantID string, list []link.Device, called map[string]names.Name) (gone []views.GoneDevice, more bool) {
	const most = 20
	if s.findings == nil {
		return nil, false
	}
	var known []string
	for _, d := range list {
		known = append(known, d.Name)
	}
	kept, err := s.findings.Without(ctx, tenantID, known, most+1)
	if err != nil { // the list of devices is worth more than this part
		s.log.ErrorContext(ctx, "reading the accepted findings failed", "tenant", tenantID, "err", err)
		return nil, false
	}
	for _, k := range kept[:min(len(kept), most)] {
		gone = append(gone, views.GoneDevice{Name: k.Device, Called: called[k.Device].Name, Accepted: k.Number})
	}
	return gone, len(kept) > most
}

func (s *Server) findingOpen(w http.ResponseWriter, r *http.Request) {
	u := s.admin(w, r, askForFindings)
	if u == nil {
		return
	}
	s.takenBack(w, r, s.findings.TakeBack(r.Context(), *u, r.PathValue("id")))
}

// findingsOpen takes back everything of a device that is gone. While the relay has it, or nobody knows, each one is
// still needed.
func (s *Server) findingsOpen(w http.ResponseWriter, r *http.Request) {
	u := s.admin(w, r, askForFindings)
	if u == nil {
		return
	}
	device := r.PostFormValue("device")
	if !deviceName(device) {
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
		return
	}
	if !s.deviceGone(u.TenantID, device) {
		s.problemWay(w, r, http.StatusConflict, "Nothing was taken back", "This works only while the relay is connected and has no device with this name. You can still take back one after the other.", views.Way{URL: acceptedPage(device), Text: "See the accepted findings"})
		return
	}
	s.takenBack(w, r, s.findings.TakeBackAll(r.Context(), *u, device))
}

func acceptedPage(device string) string { return "/devices/findings?device=" + url.QueryEscape(device) }

func (s *Server) takenBack(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, findings.ErrNotAdmin):
		s.problem(w, r, http.StatusForbidden, "Only an admin can do this", askForFindings)
	case err != nil && !errors.Is(err, findings.ErrNotFound): // somebody else took it back a moment ago
		s.findingsFailed(w, r, err)
	default:
		http.Redirect(w, r, acceptedPage(r.PostFormValue("device")), http.StatusSeeOther)
	}
}

func (s *Server) findingsFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "accepted findings failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot read or change the accepted findings at the moment. Try again in a minute.")
}
