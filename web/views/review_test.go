package views

import "testing"

func TestPartName(t *testing.T) {
	for want, p := range map[string]Part{
		"no users": {"users", 0}, "2 users": {"users", 2}, "1 user": {"users", 1}, "1 policy": {"policies", 1}, "1 switch": {"switches", 1}, "1 mailbox": {"mailboxes", 1},
		"1 address": {"addresses", 1}, "aliases: 1": {"aliases", 1}, "caches: 1": {"caches", 1}, "1 access": {"access", 1}, "1 status": {"status", 1}, "1 data": {"data", 1}, "1 service": {"services", 1},
	} {
		if got := p.String(); got != want {
			t.Errorf("%+v is %q, want %q", p, got, want)
		}
	}
}
