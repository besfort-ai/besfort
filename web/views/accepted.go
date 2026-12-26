package views

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// until is empty without an end. It is a day, and no moment, so it is the same everywhere.
func (a Accepted) until() string {
	if a.Until == nil {
		return ""
	}
	return ", until " + a.Until.Format("2 January 2006")
}

func acceptedURL(device string) string { return "/devices/findings?device=" + url.QueryEscape(device) }

// about names the first objects, and says how many more there are.
func (a Accepted) about() string {
	s := strings.Join(a.About, ", ")
	if a.More > 0 {
		s += " and " + strconv.Itoa(a.More) + " more"
	}
	return s
}

// open returns the findings of the page that nobody accepted, or no longer.
func (v Review) open() (out []Finding) {
	for _, f := range v.Findings {
		if f.Accepted == nil {
			out = append(out, f)
		}
	}
	return out
}

// accepted returns the others.
func (v Review) accepted() (out []Finding) {
	for _, f := range v.Findings {
		if f.Accepted != nil {
			out = append(out, f)
		}
	}
	return out
}

func (f Finding) before() string {
	switch {
	case f.Before.Over:
		return "It is open again, because that day has passed."
	case f.Before.Worse:
		return "It is open again, because it is more serious now."
	case len(f.Before.About) > 0:
		return "It is open again, because it is now also about " + f.Before.about() + "."
	}
	return "That doesn't hold for this finding: it is about more than that, or something has changed since."
}

// Objects is what a finding is about. In a form that Besfort doesn't know it stays empty: the finding is still worth
// reading, and can't be accepted.
type Objects map[string]string

// UnmarshalJSON never fails.
func (o *Objects) UnmarshalJSON(b []byte) error {
	var known map[string]string
	if json.Unmarshal(b, &known) == nil {
		*o = known
	}
	return nil
}
