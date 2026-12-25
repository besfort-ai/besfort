package views

import "testing"

func TestPartName(t *testing.T) {
	for want, p := range map[string]Part{
		"no users": {Name: "users", Count: 0}, "2 users": {Name: "users", Count: 2}, "1 user": {Name: "users", Count: 1}, "1 policy": {Name: "policies", Count: 1}, "1 switch": {Name: "switches", Count: 1}, "1 mailbox": {Name: "mailboxes", Count: 1},
		"1 address": {Name: "addresses", Count: 1}, "aliases: 1": {Name: "aliases", Count: 1}, "caches: 1": {Name: "caches", Count: 1}, "1 access": {Name: "access", Count: 1}, "1 status": {Name: "status", Count: 1}, "1 data": {Name: "data", Count: 1}, "1 service": {Name: "services", Count: 1},
	} {
		if got := p.String(); got != want {
			t.Errorf("%+v is %q, want %q", p, got, want)
		}
	}
}
