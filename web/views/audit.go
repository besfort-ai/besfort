package views

import "time"

// AuditList is the page with the calls of the last 7 days.
type AuditList struct {
	Calls                  []AuditCall
	Empty                  bool // there is no call at all, whatever the filter
	Filtered               bool
	Cut                    bool     // the lists of the filters do not hold every value
	Notes                  []string // what was wrong in the address
	People, Devices, Tools []Option
	Decision, Search, Day  string
	OlderURL, NewestURL    string // empty when there is no such page
}

// Option is one entry of a select field.
type Option struct {
	Value, Label string
	Selected     bool
}

// AuditCall is one call of an AI client.
type AuditCall struct {
	Number                       int64
	Time                         time.Time // UTC
	Person, Client, Device, Tool string
	Allowed, Failed              bool
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}
