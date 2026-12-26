package views

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
)

// AuditList is the page with the calls of the last 7 days.
type AuditList struct {
	Calls                 []AuditCall
	Empty                 bool // there is no call at all, whatever the filter
	Filtered              bool
	Cut                   bool     // the lists of the filters do not hold every value
	Notes                 []string // what was wrong in the address
	People, Clients       []Option
	Devices, Tools        []Option
	Decision, Search, Day string
	Zone                  string // the time zone of the day, empty for UTC
	Kind                  string // "calls", "changes" or both
	OlderURL, NewestURL   string // empty when there is no such page
}

// Option is one entry of a select field.
type Option struct {
	Value, Label string
	Selected     bool
}

// AuditCall is one call of an AI client, or one change by a person.
type AuditCall struct {
	Number                       int64
	Time                         time.Time // UTC
	Person, PersonID, Client     string
	Relay, Device, Tool          string
	Allowed, Failed              bool
	Reason, Duration, Args       string
	Why                          string // the reason in a few words, "" if the call worked
	Next, NextURL, NextLabel     string // what somebody can do about it
	Now                          string // how the device is at the moment
	Called                       string // what people call it now, mostly empty
	ResultBytes                  int64
	ResultSHA256, PrevHash, Hash string
	Organization                 string
	Role, ConnectionID           string // empty in records from before these were kept
	RelayVersion                 string
	ReadOnly, Canceled           bool
	Change                       string // empty for a call
	Target, TargetID, From, To   string // whom or what it was done to, and the roles or devices before and after
}

// changes says in words what was changed.
var changes = map[string]string{
	"role_changed": "Role changed", "person_removed": "Person removed", "person_restored": "Person let in again", "person_signed_out": "Person signed out",
	"client_removed": "AI client removed", "client_limits_changed": "Limits of an AI client changed", "client_devices_changed": "Devices of an AI client changed",
	"finding_accepted": "Finding accepted", "finding_open_again": "Finding open again",
	"device_named": "Device named", "relay_connected": "Relay connected", "relay_disconnected": "Relay disconnected",
	"ai_paused": "AI access paused", "ai_resumed": "AI access resumed",
}

// Title is the tool, or what was changed.
func (c AuditCall) Title() string {
	if c.Change == "" {
		return c.Tool
	}
	if t := changes[c.Change]; t != "" {
		return t
	}
	return c.Change
}

// title is Title for a page. The name of a tool may go on in the next line after an underscore, not
// in the middle of a word.
func title(c AuditCall) templ.Component {
	return templ.Raw(strings.ReplaceAll(templ.EscapeString(c.Title()), "_", "_<wbr>"))
}

// about is inShort for a page. An email address goes on in the next line after its @, before a phone cuts a word in it.
func about(c AuditCall) templ.Component {
	return templ.Raw(strings.ReplaceAll(templ.EscapeString(c.inShort()), "@", "@<wbr>"))
}

// Subject is the device, or whom or what a change was made to.
func (c AuditCall) Subject() string {
	if c.Change == "" {
		return c.Device
	}
	if c.To != "" {
		if c.Change == "finding_accepted" {
			return c.Target
		}
		if c.Change == "client_limits_changed" || c.Change == "device_named" || c.Change == "client_devices_changed" {
			return c.Target + ": now " + c.To + " (before: " + c.From + ")"
		}
		return c.Target + ": " + User{Role: c.From}.RoleLabel() + " to " + User{Role: c.To}.RoleLabel()
	}
	return c.Target
}

// URL is the page of this call.
func (c AuditCall) URL() string { return "/audit/" + strconv.FormatInt(c.Number, 10) }

// Field is one line of a record.
type Field struct {
	Name, Value string
	Time        time.Time // in place of the value
	Code        bool      // an id or a hash
}

// Fields are the parts of the record, without the arguments.
func (c AuditCall) Fields() []Field {
	decision := "Allowed"
	if !c.Allowed {
		decision = "Refused"
	}
	at := Field{Name: "Time", Time: c.Time}
	if c.Time.Unix() == 0 {
		at = Field{Name: "Time", Value: "Not a valid time"}
	}
	if c.Change != "" {
		what, from, to := "Role", User{Role: c.From}.recordedRole(), User{Role: c.To}.recordedRole()
		switch c.Change {
		case "client_limits_changed":
			what, from, to = "Limits", c.From, c.To
		case "client_devices_changed":
			what, from, to = "Devices", c.From, c.To
		case "device_named":
			what, from, to = "Name", c.From, c.To
		case "finding_accepted":
			what, from, to = "Finding", "open", c.To
		}
		fields := []Field{
			at,
			{Name: "Who did it", Value: c.Person},
			{Name: "Person id", Value: c.PersonID, Code: true},
			{Name: "Role", Value: User{Role: c.Role}.recordedRole()},
			{Name: "Change", Value: c.Title()},
		}
		// A pause is not about somebody or something, and only some changes have a before and an after.
		if c.Target != "" {
			fields = append(fields, Field{Name: "To whom or what", Value: c.Target})
		}
		if c.TargetID != "" {
			fields = append(fields, Field{Name: "Its id", Value: c.TargetID, Code: true})
		}
		if c.From != "" || c.To != "" {
			fields = append(fields, Field{Name: what + " before", Value: from}, Field{Name: what + " after", Value: to})
		}
		return append(fields,
			Field{Name: "Organization id", Value: c.Organization, Code: true},
			Field{Name: "Hash of the record before", Value: c.PrevHash, Code: true},
			Field{Name: "Hash of this record", Value: c.Hash, Code: true})
	}
	access := ""
	if c.ReadOnly {
		access = "Only reads"
	}
	return []Field{
		at,
		{Name: "Person", Value: c.Person},
		{Name: "Person id", Value: c.PersonID, Code: true},
		{Name: "Role", Value: User{Role: c.Role}.recordedRole()},
		{Name: "AI client", Value: c.Client},
		{Name: "AI client id", Value: c.ConnectionID, Code: true},
		{Name: "Relay", Value: c.Relay},
		{Name: "Version of the relay", Value: c.RelayVersion},
		{Name: "Device", Value: c.Device},
		{Name: "Tool", Value: c.Tool},
		{Name: "Access", Value: access},
		{Name: "Decision", Value: decision},
		{Name: "Reason", Value: c.Reason},
		{Name: "Outcome", Value: c.Outcome()},
		{Name: "Duration", Value: c.Duration},
		{Name: "Size of the result", Value: size(c.ResultBytes)},
		{Name: "SHA-256 of the result", Value: c.ResultSHA256, Code: true},
		{Name: "Organization id", Value: c.Organization, Code: true},
		{Name: "Hash of the record before", Value: c.PrevHash, Code: true},
		{Name: "Hash of this record", Value: c.Hash, Code: true},
	}
}

// Outcome says in a few words how the call ended.
func (c AuditCall) Outcome() string {
	switch {
	case !c.Allowed:
		return "The call did not run"
	case c.Canceled:
		return "The call was stopped before it was done"
	case c.Failed:
		return "The call failed"
	}
	return "The call worked"
}

// ended is how a call that did not work ended, and why, in a few words.
func (c AuditCall) ended() string {
	how := ""
	switch {
	case c.Change != "" || c.Allowed && !c.Failed && !c.Canceled:
		return ""
	case c.Canceled:
		how = "Stopped"
	case !c.Allowed:
		return c.Why
	default:
		how = "Failed"
	}
	if c.Why != "" {
		how += ": " + strings.ToLower(c.Why[:1]) + c.Why[1:]
	}
	return how
}

// named reports whether a record on this page shows what people call its device.
func (v AuditList) named() bool {
	return slices.ContainsFunc(v.Calls, func(c AuditCall) bool { return c.Called != "" })
}

// inShort is what the list shows below the title on a phone. What people call the device has a line of its own, because in
// this one it could look like the name of a person.
func (c AuditCall) inShort() string {
	switch {
	case c.Change == "":
		return orDash(c.Device) + ", " + c.Person + ", " + orDash(c.Client)
	case c.Subject() == "":
		return "By " + c.Person
	}
	return c.Subject() + ", by " + c.Person
}

// AuditChain is the result of checking an organization's records.
type AuditChain struct {
	Checked  time.Time
	Began    time.Time // only for a check that took longer
	Records  int64
	Running  bool // it goes on, and Records of about Of are checked
	Of       int64
	URL      string // the page that goes on with it
	Broken   bool
	BrokenAt int64 // the first broken record; a forged one can have any number
	Reason   string
	Failed   bool // the check itself did not work
}

// thousands writes 1234567 as 1,234,567.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

func size(bytes int64) string {
	if bytes == 1 {
		return "1 byte"
	}
	return strconv.FormatInt(bytes, 10) + " bytes"
}
