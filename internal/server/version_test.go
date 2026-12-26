package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/release"
)

// Whoever is signed in sees the version at the foot of the page, and nobody else sees it anywhere.
func TestVersionOnlyForPeopleWhoAreSignedIn(t *testing.T) {
	const commit = "1a2b3c4d5e6f"
	is, err := release.Of(commit)
	if err != nil {
		t.Fatal(err)
	}
	for _, show := range []bool{false, true} {
		u, _ := url.Parse("http://localhost:8080")
		cfg := config.Config{Stage: config.StageLocal, PublicURL: u, DevSignIn: true, ShowVersion: show}
		srv, err := New(cfg, newMem(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)), commit, &auth.Dev{})
		if err != nil {
			t.Fatal(err)
		}
		gate, err := NewGate(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), commit)
		if err != nil {
			t.Fatal(err)
		}
		want := "ok\n"
		if show {
			want = "ok " + commit + "\n"
		}
		for name, h := range map[string]http.Handler{"while it starts": gate, "ready": srv.Handler()} {
			if w := ask(h, "GET", "/healthz"); w.Body.String() != want {
				t.Errorf("healthz %s, show %v = %q, want %q", name, show, w.Body, want)
			}
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		for _, path := range []string{"/signin", "/nope", "/", "/healthz/", "/.well-known/oauth-authorization-server"} {
			r, err := client(t, true).Get(ts.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			if got := body(t, r); strings.Contains(got, commit) || strings.Contains(got, is.Text) || strings.Contains(got, "newest version") {
				t.Errorf("%s names the version to somebody who is not signed in: %s", path, got)
			}
		}
		c := client(t, true)
		r, err := c.PostForm(ts.URL+"/signin/dev", nil)
		if err != nil {
			t.Fatal(err)
		}
		form := body(t, r)
		if _, err = c.PostForm(ts.URL+"/dev/signin", url.Values{"state": {between(form, `name="state" value="`, `"`)},
			"nonce": {between(form, `name="nonce" value="`, `"`)}, "email": {"pat@example.com"}, "name": {"Pat"}}); err != nil {
			t.Fatal(err)
		}
		r, err = c.Get(ts.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		got := body(t, r)
		for _, one := range []string{`<a href="` + is.URL + `"`, ">" + is.Text + "</a>", `<a href="` + release.Newest + `"`} {
			if strings.Count(got, one) != 1 {
				t.Errorf("%d of %q for somebody who is signed in, want one", strings.Count(got, one), one)
			}
		}
	}
}
