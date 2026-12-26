package server

import (
	"strings"
	"testing"
	"time"
)

func TestTheStartPageSaysWhenTheSecretEnds(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	const secret = "The client secret for the sign-in with Microsoft "
	const before, after = secret + "ends on 24 December 2028. From then on, nobody can sign in with it.", secret + "ended on 24 December 2028, "
	last := time.Date(2028, 12, 24, 0, 0, 0, 0, time.UTC)
	look := func(now time.Time) string {
		if l := p.srv.secretLook(now); l != nil {
			return l.Text
		}
		return ""
	}
	if look(last) != "" {
		t.Error("without a day")
	}
	p.srv.WithSecretEnds(last)
	for moment, want := range map[string]string{
		"2028-11-23T23:59:00Z": "", "2028-11-24T00:01:00Z": before, "2028-12-24T09:00:00Z": before, "2028-12-25T11:59:00Z": before,
		"2028-12-25T12:01:00Z": after, "2029-06-01T00:00:00Z": after,
	} {
		at, err := time.Parse(time.RFC3339, moment)
		if err != nil {
			t.Fatal(err)
		}
		if got := look(at); want == "" && got != "" || !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q", moment, got)
		}
	}

	p.srv.WithSecretEnds(time.Now().AddDate(0, 0, 31))
	if _, page := p.get(t, &p.alice, "/"); strings.Contains(page, secret) {
		t.Error("too early")
	}
	p.srv.WithSecretEnds(time.Now().AddDate(0, 0, 20))
	if _, page := p.get(t, &p.alice, "/"); !strings.Contains(page, secret) || !strings.Contains(page, `docs/setup.md#renew-the-secret"`) {
		t.Errorf("an admin does not learn it: %s", page)
	}
	if _, page := p.get(t, &bob, "/"); strings.Contains(page, secret) {
		t.Errorf("a viewer can do nothing about it: %s", page)
	}
}
