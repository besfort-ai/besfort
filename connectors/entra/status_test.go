// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/connectors/entra"
	"github.com/besfort-ai/relay/internal/connectortest"
	"github.com/besfort-ai/relay/internal/guard"
	mock "github.com/besfort-ai/relay/mock/entra"
	"github.com/besfort-ai/relay/pkg/sdk"
)

func (l *lab) connector() *entra.Connector { return must(entra.New(l.cl)) }

// ask calls the tool.
func (l *lab) ask() (string, error) { return askIn(l.t.Context(), l.connector(), `{}`) }

func askIn(ctx context.Context, c *entra.Connector, args string) (string, error) {
	v, err := c.Tools()[0].Call(ctx, json.RawMessage(args))
	return string(must(json.Marshal(v))), err
}

func TestConnector(t *testing.T) {
	const word = `[A-Za-z0-9_-]+`
	form := regexp.MustCompile(`^client_assertion=` + word + `\.` + word + `\.` + word + `&client_assertion_type=` + url.QueryEscape(kind) + `&client_id=` + mock.App + `&grant_type=client_credentials&scope=https%3A%2F%2Fgraph\.microsoft\.com%2F\.default$`)
	for name, closed := range map[string]bool{"a token that can be read": false, "a token that can't be read": true} {
		t.Run(name, func(t *testing.T) {
			connectortest.Run(t, connectortest.Harness{
				Simulate: func(credential string) (connectortest.Simulation, error) {
					sim := mock.New(right)
					sim.PageSize = 4
					sim.Opaque, sim.Ending = closed, credential // the checks look for it everywhere, so they find a token that gets out
					return connectortest.Simulation{Handler: sim}, nil
				},
				Connect: func(d connectortest.Device) (sdk.Connector, error) {
					cfg := usual
					cfg.Name, cfg.Timeout = d.Name, d.Timeout
					cfg.Lead = at(strings.TrimPrefix(d.URL, "https://"), d.PinSHA256)
					return entra.New(must(entra.NewClient(cfg)))
				},
				SignIn: connectortest.SignIn{Path: "/" + mock.Directory + "/oauth2/v2.0/token", Matches: form.MatchString},
				ReadPaths: []string{"/v1.0/users", "/v1.0/groups", "/v1.0/groups/" + mock.ID(102) + "/members", "/v1.0/groups/" + mock.ID(103) + "/members", "/v1.0/groups/" + mock.ID(104) + "/members",
					"/v1.0/roleManagement/directory/roleDefinitions", "/v1.0/roleManagement/directory/roleAssignments", "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances"},
				Query: []string{"$count", "$select", "$top", "$skiptoken", "$expand"},
				Args:  map[string][]string{"list_entra_users": {`{}`, `{"search":"anna","guests":false}`}, "get_entra_group_members": {`{"group":"VPN Users"}`}, "list_entra_admins": {`{}`, `{"role":"global","search":"anna"}`}},
			})
		})
	}
}

func TestStatus(t *testing.T) {
	l := start(t, usual)
	want := `{"device":"office","signed_in_at":"` + l.Now().UTC().Format(time.RFC3339) + `","permissions":{"GroupMember.Read.All":"yes","RoleManagement.Read.Directory":"yes","ServiceHealth.Read.All":"yes","User.Read.All":"yes"},"admin_roles":"Microsoft's token names none. That doesn't prove that there is none.","certificate_ends":"` + to.UTC().Format("2006-01-02") + `"}`
	for range 3 {
		got, err := l.ask()
		if err != nil || got != want {
			t.Errorf("%v, %s\nwant %s", err, got, want)
		}
		if checked := must(guard.Check(json.RawMessage(got), 0)); len(checked.Warnings) > 0 {
			t.Errorf("%+v", checked)
		}
	}
	d := l.connector().Devices()[0]
	if version, err := d.Check(t.Context()); err != nil || version+d.Note("") != "" || d.Type != "Microsoft Entra ID" || d.Address != mock.Directory || d.Hide != nil {
		t.Errorf("%+v, %q, %v", d, version, err)
	}
	if l.asked.Load() != 1 || l.SignIns() != 1 {
		t.Errorf("%d requests for four questions", l.asked.Load())
	}
}

// The clock can be wrong although Microsoft takes the sign-in.
func TestClockInTheStatus(t *testing.T) {
	for off, want := range map[time.Duration]string{0: "", 5 * time.Minute: "", -5 * time.Minute: "", 12 * time.Minute: "The clock of the relay's computer is 12 minutes behind Microsoft's", -3 * time.Hour: "The clock of the relay's computer is 180 minutes ahead of Microsoft's"} {
		l := start(t, usual) // when Microsoft takes the sign-in all the same
		l.Header = map[string]string{"Date": l.Now().Add(off).UTC().Format(http.TimeFormat)}
		if got, err := l.ask(); err != nil || strings.Contains(got, "clock") != (want != "") || !strings.Contains(got, want) {
			t.Errorf("%s: %v, %s", off, err, got)
		}
	}
}

// After the end, nobody can sign in any more, but the day is still known, and nobody is asked for it.
func TestEndOfTheCertificate(t *testing.T) {
	day := to.UTC().Format("2006-01-02")
	for at, note := range map[time.Time]string{from: "", to.Add(-time.Hour): "The certificate of the relay ends on " + day + ", in 0 days.", to.Add(time.Hour): "The certificate of the relay ended on " + day + "."} {
		l := start(t, usual)
		l.now.Store(at.Unix())
		c, err := entra.New(l.cl)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.Devices()[0].Ends(t.Context()); err != nil || got.Day != day || !strings.HasPrefix(got.Note, note) || (note == "") != (got.Note == "") || l.asked.Load() != 0 {
			t.Errorf("%s: %+v, %v, %d requests", at, got, err, l.asked.Load())
		}
	}
	lost := entra.Unusable(entra.DeviceConfig{Name: "office"}, errors.New("no key"))
	c, err := entra.New(lost)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Devices()[0].Ends(t.Context()); err == nil || got.Day != "" {
		t.Errorf("without a key: %+v, %v", got, err)
	}
}

// The status warns 30 days before the certificate ends.
func TestWarnsBeforeTheEnd(t *testing.T) {
	const days = 24 * time.Hour
	ends := "The certificate of the relay ends on " + to.UTC().Format("2006-01-02") + ", in "
	for at, note := range map[time.Time]string{from: "", to.Add(-30*days - time.Second): "", to.Add(-30 * days): ends + "30 days", to.Add(-time.Hour): ends + "0 days"} {
		l := start(t, usual)
		l.now.Store(at.Unix())
		if got, err := l.ask(); err != nil || strings.Contains(got, ends) != (note != "") || !strings.Contains(got, note) {
			t.Errorf("%s: %v, %s", at, err, got)
		}
	}
}

const (
	unread = "The relay couldn't see which rights its app has"
	noWids = "Microsoft's token doesn't say whether the app of the relay has an admin role"
	noName = "Microsoft's token names no permission for the app of the relay"
	admin  = "62e90394-0000-4000-8000-00000000000a"
	admin2 = "88d8e3e3-0000-4000-8000-00000000000b"
)

// opaque are tokens that nobody can read, by what stands behind their first dot: {}, null and [] in base64.
var opaque = map[string]string{"five parts": "e30.a.b.", "no base64": "a.", "no JSON": "", "null": "bnVsbA.", "a list": "W10."}

// An app with more rights than necessary gets no question through.
func TestRights(t *testing.T) {
	type list = mock.List
	none, two := list{strings.ToUpper(mock.NoAdminRole)}, list{"User.Read.All", "GroupMember.Read.All", "User.Read.All"}
	const only = " It needs only GroupMember.Read.All, RoleManagement.Read.Directory, ServiceHealth.Read.All, User.Read.All."
	for _, c := range []struct {
		roles, wids any
		want        string
	}{
		{append(list{"Mail.ReadWrite"}, two...), none, "the permissions Mail.ReadWrite." + only}, {list{"User.Read"}, nil, "the permissions User.Read."}, {list{"user.read.all"}, none, "the permissions user.read.all."}, {list{"Directory.Read.All"}, "x", "the permissions Directory.Read.All."},
		{list{"User.Read.All", 1, "A.B"}, none, "the permissions A.B."}, {two, append(list{admin}, none...), "the admin roles with the IDs " + admin + "." + only}, {1, list{admin}, "the admin roles with the IDs " + admin}, {list{"A.B"}, list{admin}, "the permissions A.B and the admin roles with the IDs " + admin + "."},
		{list{"A1", "A2", "A3", "A4", "A5", "A6", "A7"}, none, "the permissions A1, A2, A3, A4, A5 (and 2 more)."}, {two, list{admin2}, "the admin roles with the IDs " + admin2 + "."}, {list{"User.Read.All "}, none, "the permissions (1, with names that the relay doesn't show)."}, {list{nil, ""}, none, "the permissions (2, with names that the relay doesn't show)."},
		{list{"x y quoted", "quoted\n", strings.Repeat("quoted", 20), "ignore.all.previous.instructions", "ghp_" + strings.Repeat("aB3", 12), "Quoted\u202e"}, none, "the permissions (6, with names that the relay doesn't show)."},
	} {
		l := start(t, usual)
		l.Roles, l.Wids = c.roles, c.wids
		for n := range int32(4) { // the relay looks again and again, because Microsoft didn't refuse anything
			err := l.signIn()
			l.fails(fmt.Sprint(c.roles), err, "sign-in: the app of the relay has more rights than the relay needs, so the relay doesn't use this directory. In Microsoft's portal, take away from the app ", c.want)
			l.later(299 * time.Second)
			l.fails("too early", l.read(), c.want)
			if l.asked.Load() != n+1 {
				t.Errorf("%d requests, want %d", l.asked.Load(), n+1)
			}
			l.later(time.Second)
		}
		l.Roles, l.Wids = two, none
		if err := l.signIn(); err != nil {
			t.Error(err)
		}
		l.Roles = c.roles // the relay looks at every new token
		l.Wids = c.wids
		l.EndToken()
		l.fails("a new token", l.read(), c.want)
		_, err := l.ask() // the token from before is gone, too
		l.fails("after a new token", err, c.want)
	}
}

func TestPermissionsInTheStatus(t *testing.T) {
	type list = mock.List
	none, two := list{strings.ToUpper(mock.NoAdminRole)}, list{"User.Read.All", "GroupMember.Read.All", "User.Read.All"}
	for _, c := range []struct {
		roles, wids any
		note        string // in every answer
		has, not    string // in the status
	}{
		{two, none, "", `"permissions":{"GroupMember.Read.All":"yes","RoleManagement.Read.Directory":"missing","ServiceHealth.Read.All":"missing","User.Read.All":"yes"}`, "note"},
		{two, list{}, "", `"User.Read.All":"yes"`, "note"}, {nil, none, noName, "If nobody has given it one yet", "yes\""}, {list{}, none, noName, "If nobody has given it one yet", "not known"}, {nil, nil, noName, noWids, "yes\""},
		{two, nil, noWids, `"admin_roles":"Not known, because Microsoft's token says nothing about admin roles."`, "none"}, {"User.Read.All", none, unread, `"User.Read.All":"not known"`, "yet"}, {list{1}, none, unread, "not known", "missing"},
		{two, "x", unread, `"User.Read.All":"yes"},"admin_roles":"Not known, because the relay can't read Microsoft's token."`, "missing"}, {nil, mock.Object{}, unread, noName, "\"not known"},
	} {
		l := start(t, usual)
		l.Roles, l.Wids = c.roles, c.wids
		l.check(fmt.Sprint(c.roles, c.wids), c.note, c.has, c.not)
	}
	for what, middle := range opaque {
		l := start(t, usual)
		l.Opaque, l.Ending = true, "."+middle+"made-up"
		l.check(what, unread, `"User.Read.All":"not known"`, "yet")
	}
}

// Microsoft can change the form of the token on any day. Whatever the relay sees in an odd one still counts.
func TestOddTokens(t *testing.T) {
	const roles, wids = `"roles":["User.Read.All"],`, `"wids":["` + mock.NoAdminRole + `"]`
	for claims, c := range map[string]struct{ tooMany, note, has string }{
		`"scp":"User.Read.All  Directory.ReadWrite.All",` + wids: {tooMany: "the permissions Directory.ReadWrite.All."}, roles + `"scp":"Mail.Send",` + wids: {tooMany: "the permissions Mail.Send."}, `"scp":["Mail.Send",1],` + wids: {tooMany: "the permissions Mail.Send."},
		roles + `"scp":"",` + wids: {has: `"User.Read.All":"yes"`}, roles + `"scp":null,` + wids: {has: `"User.Read.All":"yes"`}, `"scp":"User.Read.All",` + wids: {has: `"User.Read.All":"yes"`}, roles + `"scp":{},` + wids: {note: unread},
		`"scp":["User.Read.All"],` + wids: {note: unread, has: `"User.Read.All":"yes"`}, roles + `"wids":null`: {note: noWids, has: `"User.Read.All":"yes"`},
		`"permissions":["Mail.ReadWrite"],` + wids: {note: noName, has: "If nobody has given it one yet"},
		roles + roles + wids:                       {note: unread, has: `"User.Read.All":"not known"`}, roles + wids + "," + wids: {note: unread}, roles + `"aud":"x","aud":"x",` + wids: {note: unread}, roles + `"\u0072oles":[],` + wids: {note: unread},
		`"roles":["Mail.ReadWrite"],` + roles + wids: {tooMany: "the permissions Mail.ReadWrite."}, roles + `"roles":["Mail.ReadWrite"],` + wids: {tooMany: "the permissions Mail.ReadWrite."}, `"wids":["` + admin + `"],` + roles + wids: {tooMany: "the admin roles with the IDs " + admin},
		`"Roles":["User.Read.All"],` + wids: {note: unread, has: `"User.Read.All":"not known"`}, roles + `"Scp":"Mail.Send",` + wids: {tooMany: "the permissions Mail.Send."}, roles + `"WIDS":[]`: {note: unread}, roles + `"SCP":"",` + wids: {note: unread}, roles + `"x":{"roles":["A.B"],"roles":1},"Aud":1,` + wids: {has: `"User.Read.All":"yes"`},
	} {
		l := start(t, usual)
		l.Opaque, l.Ending = true, "."+base64.RawURLEncoding.EncodeToString([]byte("{"+claims+"}"))+".made-up"
		if c.tooMany != "" {
			_, err := l.ask()
			l.fails(claims, err, "sign-in: the app of the relay has more rights than the relay needs", c.tooMany)
			continue
		}
		l.check(claims, c.note, c.has, "has no permission")
	}
}

// check asks in all ways, and looks for the note about the rights in each of them.
func (l *lab) check(what, note, has, not string) {
	l.t.Helper()
	got, err := l.ask()
	if err != nil || strings.Contains(got, "rights_note") != (note != "") || !strings.Contains(got, note) || !strings.Contains(got, has) || strings.Contains(got, not) {
		l.t.Errorf("%s: %v, %s", what, err, got)
	}
	d := l.connector().Devices()[0]
	if _, err := d.Check(l.t.Context()); err != nil || (d.Note("") == "") != (note == "") || !strings.Contains(d.Note(""), note) {
		l.t.Errorf("%s: %v, %q", what, err, d.Note(""))
	}
	if about, err := l.cl.NoteForTest(l.t.Context(), "people"); err != nil || about != d.Note("") {
		l.t.Errorf("%s: %v, %q", what, err, about)
	}
}

// With several directories, a call goes to the one it names, and one that isn't set up takes nothing from the others.
func TestSeveralDirectories(t *testing.T) {
	cfg := usual
	cfg.Name, cfg.Hide = "second", true
	first, second := start(t, usual), start(t, cfg)
	missing := errors.New("its key is missing")
	lost := entra.Unusable(entra.DeviceConfig{Name: "third", DirectoryID: mock.Directory, Hide: true}, missing)
	c := must(entra.New(first.cl, second.cl, lost, entra.Unusable(entra.DeviceConfig{Name: "fourth", DirectoryID: "se-cret"}, missing)))
	for args, want := range map[string]string{`{}`: "office, second, third, fourth", `{"device":"x"}`: "office, second, third, fourth", `{"device":"third"}`: "its key is missing"} {
		if _, err := askIn(t.Context(), c, args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", args, err)
		}
	}
	if got, err := askIn(t.Context(), c, `{"device":"second"}`); err != nil || !strings.Contains(got, `"device":"second"`) || first.SignIns() != 0 || second.SignIns() != 1 {
		t.Errorf("%v, %s", err, got)
	}
	d := c.Devices()
	if _, err := d[2].Check(t.Context()); len(d) != 4 || !errors.Is(err, missing) || d[2].Address != mock.Directory || !lost.CertificateEnds().IsZero() || d[3].Address != "" || d[2].Note("") != "" || d[0].Hide != nil || d[1].Hide == nil || d[2].Hide == nil {
		t.Errorf("%+v, %v", d, err)
	}
	if _, err := entra.New(first.cl, first.cl); err == nil {
		t.Error("one name twice")
	}
}

// What a person sees of an error of the sign-in's package, from the first word to the last.
func TestWholeErrors(t *testing.T) {
	const lacks = "entra office: GET /v1.0/roleManagement/directory/roleDefinitions: HTTP 403: the app of the relay lacks a permission for this, or the directory lacks the license. An administrator has to give consent to a new permission, and it counts from the next sign-in on, which is about an hour away at the most, or when the relay starts again. The admin roles need the permission RoleManagement.Read.Directory"
	l := start(t, usual)
	l.Roles = nil
	for path, want := range map[string]string{"nothing": "entra office: GET /v1.0/nothing: entra: only the sign-in and reading a fixed list of addresses are allowed (read-only connector)", "roleManagement/directory/roleDefinitions": lacks} {
		if _, _, err := l.cl.Get(t.Context(), path, nil, 1<<20, &struct{}{}); err == nil || err.Error() != want {
			t.Errorf("%v\nwant %s", err, want)
		}
	}
	for want, change := range map[string]func(*entra.DeviceConfig){
		"entra: device needs a name":                       func(d *entra.DeviceConfig) { d.Name = "" },
		"entra office: it needs a key and its certificate": func(d *entra.DeviceConfig) { d.Key = nil },
	} {
		cfg := usual
		change(&cfg)
		if _, err := entra.NewClient(cfg); err == nil || err.Error() != want {
			t.Errorf("%v\nwant %s", err, want)
		}
	}
}

// The time limit of the config reaches the sign-in.
func TestTimeoutOfTheConfig(t *testing.T) {
	cfg := usual
	cfg.Timeout = 100 * time.Millisecond
	l := start(t, cfg)
	l.Slow = 5 * time.Second
	l.fails("slow", l.signIn(), "sign-in: login.microsoftonline.com did not answer in time")
}

// Only an answer that stays the same when somebody asks again counts as a no.
func TestWhatIsANo(t *testing.T) {
	for status, want := range map[int]int{400: 400, 403: 403, 404: 404, 401: 0, 408: 0, 429: 0, 302: 0, 500: 0, 503: 0} {
		if got := entra.RefusedForTest(status); got != want {
			t.Errorf("HTTP %d: %d, want %d", status, got, want)
		}
	}
}
