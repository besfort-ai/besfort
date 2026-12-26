package server

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// DeviceNames keeps what people call the devices.
type DeviceNames interface {
	All(ctx context.Context, tenantID string) (map[string]names.Name, error)
	Set(ctx context.Context, by store.User, to names.Name, known []string) error
}

// WithNames lets admins name devices. Call it before Handler.
func (s *Server) WithNames(n DeviceNames) *Server {
	s.names = n
	return s
}

// called returns what people call the devices, by their names on the relay. A page is worth more than these, so it
// shows without them when they can't be read.
func (s *Server) called(ctx context.Context, tenantID string) map[string]names.Name {
	if s.names == nil {
		return nil
	}
	all, err := s.names.All(ctx, tenantID)
	if err != nil {
		s.log.ErrorContext(ctx, "reading the names of the devices failed", "tenant", tenantID, "err", err)
	}
	return all
}

// withCalled is the name of a device on the relay, and in brackets what people call it.
func withCalled(device string, called map[string]names.Name) string {
	if name := called[device].Name; name != "" {
		return device + " (" + name + ")"
	}
	return device
}

func (s *Server) nameDevice(w http.ResponseWriter, r *http.Request) {
	const ask = "Ask an admin of your organization to name a device."
	u := s.admin(w, r, ask)
	if u == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.problemWay(w, r, http.StatusBadRequest, "Nothing was saved", "The form is too large or broke off.", views.Way{URL: "/devices", Text: "See the devices"})
		return
	}
	form := views.NameForm{Device: r.PostForm.Get("device"), Name: r.PostForm.Get("name"), Note: r.PostForm.Get("note")}
	list, _, _ := s.relays.Devices(u.TenantID)
	var known []string
	for _, d := range list {
		known = append(known, d.Name)
	}
	var err error
	status, to := http.StatusBadRequest, "/devices/device?name="+url.QueryEscape(form.Device)
	switch name := names.Clean(form.Name); {
	case r.PostForm.Get("gone") != "" && slices.Contains(known, form.Device): // the page was open while the device came back
		form.Wrong = "Nothing was removed, because the relay has this device again. Its own page has its name and its note."
	case r.PostForm.Get("gone") != "" && s.deviceGone(u.TenantID, form.Device):
		to = "/devices" // its own page is gone, too
		err = s.names.Set(r.Context(), *u, names.Name{Device: form.Device}, known)
	case !slices.Contains(known, form.Device): // otherwise a form made by hand could name anything
		form.Wrong = "Nothing was saved, because the relay is not connected or no longer has this device. Try again in a minute."
	case name != form.Device && slices.ContainsFunc(known, func(other string) bool { return other != form.Device && strings.EqualFold(other, name) }):
		form.Wrong = "Nothing was saved, because another device has this name on the relay. Choose another one, or people mix them up."
	default:
		err = s.names.Set(r.Context(), *u, names.Name{Device: form.Device, Name: form.Name, Note: form.Note}, known)
	}
	switch {
	case form.Wrong != "":
	case err == nil:
		if r.Header.Get("HX-Request") == "true" {
			w.Header().Set("HX-Redirect", to)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	case errors.Is(err, names.ErrInvalid):
		form.Wrong = "Nothing was saved. A name has up to 60 characters and a note up to 200, and none that nobody can see. Some emoji hold such a character."
	case errors.Is(err, audit.ErrNotAdmin):
		status, form.Wrong = http.StatusForbidden, "Nothing was saved, because you are no longer an admin. "+ask
	default:
		s.log.ErrorContext(r.Context(), "naming a device failed", "tenant", u.TenantID, "err", err)
		status, form.Wrong = http.StatusServiceUnavailable, "Nothing was saved, because Besfort cannot store it at the moment. Try again in a minute."
	}
	if r.Header.Get("HX-Request") == "true" {
		s.render(w, r, http.StatusOK, views.NameDevice(form)) // htmx shows no answer with an error status
		return
	}
	s.problemWay(w, r, status, "Nothing was saved", strings.TrimPrefix(form.Wrong, "Nothing was saved. ")+" Go back to try again.", back(r))
}

// namesWithoutDevice returns the names of devices that the relay no longer has, so that an admin can remove them.
func namesWithoutDevice(called map[string]names.Name, list []link.Device) (gone []views.GoneName, more bool) {
	const most = 20
	left := maps.Clone(called)
	for _, d := range list {
		delete(left, d.Name)
	}
	devices := slices.Sorted(maps.Keys(left))
	for _, d := range devices[:min(len(devices), most)] {
		gone = append(gone, views.GoneName{Device: d, Called: left[d].Name, About: left[d].Note})
	}
	return gone, len(devices) > most
}

// calledToo adds to the choices of a filter what people call the devices.
func calledToo(called map[string]names.Name, list []views.Option) []views.Option {
	for i, o := range list {
		if name := called[o.Value].Name; name != "" {
			list[i].Label += " (" + name + ")"
		}
	}
	return list
}
