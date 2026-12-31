// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package microsoft_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/microsoft"
	mock "github.com/besfort-ai/besfort/mock/entra"
)

// other is a made-up second service, with another host, path and list, and with a header of its own.
var other = microsoft.Service[string]{
	Kind: "madeup", Host: "second.example", Base: "/made-up/2/",
	Readable: []microsoft.Address{
		{Path: regexp.MustCompile(`^things$`), Query: regexp.MustCompile(`^$`)},
		{Path: regexp.MustCompile(`^marked$`), Query: regexp.MustCompile(`^$`), Header: "X-Made-Up", Value: "yes"},
	},
	Rights: graph.Rights, Forbidden: func(path string) string { return ": made up, for " + path },
}

// Two services in the same directory, for the same app and under the same name, share nothing.
func TestTwoServices(t *testing.T) {
	first, second := start(t, usual), startAs(t, other, usual)
	first.Opaque, second.Opaque = true, true // nothing but the guard's own list knows these tokens
	second.Answers["/made-up/2/things"], second.Answers["/made-up/2/marked"] = mock.Object{}, mock.Object{}
	var got []string
	second.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" {
			got = append(got, r.Host+r.URL.RequestURI()+" "+r.Header.Get("X-Made-Up"))
		}
		return false
	}
	read := func(path string) error {
		_, _, err := second.cl.Get(t.Context(), path, nil, 1<<20, &struct{}{})
		return err
	}
	for range 3 {
		for _, err := range []error{first.read(), read("things"), read("marked")} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if first.SignIns() != 1 || second.SignIns() != 1 || first.Wrong()+second.Wrong() != 0 || first.Token() == second.Token() {
		t.Errorf("%d and %d sign-ins, %d and %d wrong requests", first.SignIns(), second.SignIns(), first.Wrong(), second.Wrong())
	}
	if len(got) != 6 || got[0] != "second.example/made-up/2/things " || got[1] != "second.example/made-up/2/marked yes" {
		t.Errorf("%q", got)
	}
	// The guard keeps the last two tokens and signed texts of each, however often the other one signs in.
	kept := second.secrets()
	for range 3 {
		first.later(time.Hour)
		if err := first.signIn(); err != nil {
			t.Fatal(err)
		}
	}
	if err := read("things"); err != nil || first.SignIns() != 4 || second.SignIns() != 1 || len(kept) != 6 {
		t.Errorf("%d and %d sign-ins, %v", first.SignIns(), second.SignIns(), err)
	}
	for _, secret := range kept {
		if text, _ := guard.Error(errors.New("made up " + secret)); strings.Contains(text, secret) {
			t.Errorf("the guard has forgotten %s", secret)
		}
	}
	first.Refuse = 700027
	first.later(time.Hour)
	first.fails("the first one", first.signIn(), "sign-in: HTTP 400, AADSTS700027")
	if err := read("things"); err != nil {
		t.Errorf("a refused sign-in of the other service counts here, too: %v", err)
	}
	second.Answers = nil
	if err := read("things"); err == nil || err.Error() != "madeup office: GET /made-up/2/things: HTTP 404" {
		t.Errorf("%v", err)
	}
}

// Microsoft can call a service something else than its host, for example with a slash at the end.
func TestNameInTheSignIn(t *testing.T) {
	named := other
	named.Resource = "https://" + other.Host + "/"
	l := startAs(t, named, usual)
	if err := l.signIn(); err == nil {
		t.Error("the simulation takes any name")
	}
	l = startAs(t, named, usual)
	l.Resource = named.Resource
	if err := l.signIn(); err != nil || l.Wrong() != 0 {
		t.Error(err)
	}
}

// How much was read counts for the limit of a tool, so it is right with an error, too.
func TestHowMuchWasRead(t *testing.T) {
	for what, c := range map[string]struct {
		codes []int
		body  string
		most  int
		want  int
	}{
		"an answer":           {[]int{200}, "{}", 100, 2},
		"no JSON":             {[]int{200}, "made up", 100, 7},
		"too large":           {[]int{200}, strings.Repeat("a", 500), 100, 101},
		"a no":                {[]int{403}, "made up", 100, 7},
		"a token that ended":  {[]int{401, 200}, "{}", 100, 4},
		"no token counts":     {[]int{401, 401}, "made up", 100, 14},
		"nothing in a server": {[]int{503}, "", 100, 0},
	} {
		l, n := startAs(t, other, usual), 0
		l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != "GET" {
				return false
			}
			w.WriteHeader(c.codes[n])
			_, _ = io.WriteString(w, c.body)
			n++
			return true
		}
		read, _, err := l.cl.Get(t.Context(), "things", nil, c.most, &struct{}{})
		if read != c.want || n != len(c.codes) || (err == nil) != (c.body == "{}") {
			t.Errorf("%s: %d bytes in %d answers, %v", what, read, n, err)
		}
	}
}

// A client of one service refuses the host, the scope and the addresses of the other one, before anything is sent.
func TestNothingOfAnotherService(t *testing.T) {
	first, second := start(t, usual), startAs(t, other, usual)
	second.Answers["/made-up/2/things"] = mock.Object{}
	const firstAt, secondAt = "https://" + mock.ReadHost, "https://second.example"
	for _, c := range []struct {
		l           *lab
		own, scope  string
		wrong       []string
		otherScopes []string
	}{
		{first, firstAt + "/v1.0/people", firstAt + "/.default", []string{secondAt + "/made-up/2/things", secondAt + "/v1.0/people", firstAt + "/made-up/2/things", firstAt + "/v1.0/things", signInAt, "https://" + mock.SignInHost + "/v1.0/people"}, []string{secondAt + "/.default", secondAt + "/.default " + firstAt + "/.default"}},
		{second, secondAt + "/made-up/2/things", secondAt + "/.default", []string{firstAt + "/v1.0/people", firstAt + "/made-up/2/things", secondAt + "/v1.0/people", secondAt + "/made-up/2/people", signInAt, "https://" + mock.SignInHost + "/made-up/2/things"}, []string{firstAt + "/.default", firstAt + "/.default " + secondAt + "/.default"}},
	} {
		get := func(address string) error {
			req := must(http.NewRequest("GET", address, nil))
			req.Header = http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer made-up"}}
			return c.l.cl.SendForTest(req)
		}
		signIn := func(address, scope string) error {
			form := url.Values{"grant_type": {"client_credentials"}, "client_id": {mock.App}, "scope": {scope}, "client_assertion_type": {kind}, "client_assertion": {c.l.cl.AssertionForTest()}}
			req := must(http.NewRequest("POST", address, strings.NewReader(form.Encode())))
			req.Header = http.Header{"Accept": {"application/json"}, "Content-Type": {"application/x-www-form-urlencoded"}}
			return c.l.cl.SendForTest(req)
		}
		for _, address := range c.wrong {
			if err := get(address); !errors.Is(err, microsoft.ErrNotReadOnly) {
				t.Errorf("GET %s: %v", address, err)
			}
		}
		for _, scope := range c.otherScopes {
			if err := signIn(signInAt, scope); !errors.Is(err, microsoft.ErrNotReadOnly) {
				t.Errorf("a sign-in for %s: %v", scope, err)
			}
		}
		for _, host := range []string{mock.ReadHost, "second.example"} { // the signed text goes to neither of them
			if err := signIn(strings.Replace(signInAt, mock.SignInHost, host, 1), c.scope); !errors.Is(err, microsoft.ErrNotReadOnly) {
				t.Errorf("a sign-in at %s: %v", host, err)
			}
		}
		if n := c.l.asked.Load(); n != 0 {
			t.Errorf("%d requests arrived", n)
		}
		if err := errors.Join(get(c.own), signIn(signInAt, c.scope)); err != nil || c.l.asked.Load() != 2 { // the same ones, but its own
			t.Errorf("%d requests arrived, %v", c.l.asked.Load(), err)
		}
	}
}

// The service looks into each new token. With a no, the relay doesn't use it, and looks again after 5 minutes.
func TestRightsOfEachToken(t *testing.T) {
	looked, no := 0, error(nil)
	service := graph
	service.Rights = func(_ context.Context, token string) (string, error) {
		looked++
		return token[len(token)-5:], no
	}
	l := startAs(t, service, usual)
	if l.cl.Seen() != "" {
		t.Error("rights before the first token")
	}
	for n := range 3 {
		if err := l.read(); err != nil || looked != n+1 || !strings.HasSuffix(l.Token(), l.cl.Seen()) || l.cl.Seen() == "" {
			t.Errorf("looked at %d tokens, %q, %v", looked, l.cl.Seen(), err)
		}
		l.EndToken()
	}
	no = errors.New("too many rights")
	l.fails("too many rights", l.read(), "sign-in: too many rights")
	asked := l.asked.Load()
	l.later(5*time.Minute - time.Second)
	if l.fails("too early", l.read(), "sign-in: too many rights"); l.asked.Load() != asked {
		t.Error("asked too early, or with a token that the service doesn't want")
	}
	l.later(time.Second)
	if no = nil; l.read() != nil || looked != 5 {
		t.Errorf("looked at %d tokens", looked)
	}
}

// Whoever writes a new service can forget something. Then there is no client, or the form still counts for the whole text.
func TestServiceWithMistakes(t *testing.T) {
	form := regexp.MustCompile
	for name, change := range map[string]func(*microsoft.Service[string]){
		"no host":            func(s *microsoft.Service[string]) { s.Host = "" },
		"a path in the host": func(s *microsoft.Service[string]) { s.Host = "second.example/x" },
		"no base":            func(s *microsoft.Service[string]) { s.Base = "" },
		"half a base":        func(s *microsoft.Service[string]) { s.Base = "/v1.0" },
		"no slash in front":  func(s *microsoft.Service[string]) { s.Base = "v1.0/" },
		"no Rights":          func(s *microsoft.Service[string]) { s.Rights = nil },
		"no Forbidden":       func(s *microsoft.Service[string]) { s.Forbidden = nil },
		"no path":            func(s *microsoft.Service[string]) { s.Readable = []microsoft.Address{{Query: form(`^$`)}} },
		"no query":           func(s *microsoft.Service[string]) { s.Readable = []microsoft.Address{{Path: form(`^x$`)}} },
	} {
		service := other
		change(&service)
		if cl, err := microsoft.NewClient(service, usual); err == nil || cl != nil || !strings.HasPrefix(err.Error(), "madeup: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	loose := other
	loose.Readable = []microsoft.Address{{Path: form(`things`), Query: form(`a=1|b=2`)}, {Path: form(`^one|two$`), Query: form(``)}}
	l := startAs(t, loose, usual)
	for address, right := range map[string]bool{"things?a=1": true, "things?b=2": true, "one": true, "two": true, "things": false, "my/things?a=1": false, "things/1?a=1": false, "things?a=1&x=1": false, "things?x=1&b=2": false, "one/more": false, "not/two": false, "one?x=1": false} {
		req := must(http.NewRequest("GET", "https://second.example/made-up/2/"+address, nil))
		req.Header = http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer made-up"}}
		if err := l.cl.SendForTest(req); errors.Is(err, microsoft.ErrNotReadOnly) == right {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// The token doesn't get into a text by mistake.
func TestSessionAsText(t *testing.T) {
	l := start(t, usual)
	s, err := l.cl.SignedIn(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{"%v", "%+v", "%s"} {
		if text := fmt.Sprintf(form, s); text != "a session" {
			t.Errorf("%s: %d bytes", form, len(text))
		}
	}
}

func TestUnusable(t *testing.T) {
	why := errors.New("its key is missing")
	cl := microsoft.Unusable(graph, microsoft.Config{Name: "lost", DirectoryID: strings.ToUpper(mock.Directory)}, why)
	if _, _, err := cl.Get(t.Context(), "people", nil, 1<<20, &struct{}{}); !errors.Is(err, why) || !errors.Is(cl.Why(), why) || cl.Directory() != mock.Directory || !cl.CertificateEnds().IsZero() || cl.Seen() != "" {
		t.Errorf("%v, %q", err, cl.Directory())
	}
}
