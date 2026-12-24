package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/store"
)

// Only a page about something that the person who runs the server can correct leads to the guide.
func TestWhichPagesLeadToTheGuide(t *testing.T) {
	st := newMem()
	local, _ := url.Parse("http://localhost:8080")
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test", &auth.Dev{})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := st.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	open := func(path string, down bool) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			st.down = down
			r := httptest.NewRequest("GET", path, nil)
			if path != "/signin" { // it leads somebody who is signed in to the start page
				r.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
			}
			srv.Handler().ServeHTTP(w, r)
		}
	}
	for name, c := range map[string]struct {
		ask   func(http.ResponseWriter, *http.Request)
		code  int
		guide bool
	}{
		"without the database":     {open("/", true), http.StatusServiceUnavailable, true},
		"a sign-in that failed":    {open("/auth/callback/dev?error=denied", false), http.StatusUnauthorized, true},
		"a client that is refused": {func(w http.ResponseWriter, r *http.Request) { srv.connectProblem(w, r, &oauth.Refused{Reason: "No."}) }, http.StatusBadRequest, true},
		"a sign-in":                {open("/signin", false), http.StatusOK, false},
		"a wrong address":          {open("/nothing", false), http.StatusNotFound, false},
	} {
		w := httptest.NewRecorder()
		c.ask(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != c.code || strings.Contains(w.Body.String(), "docs/problems.md") != c.guide {
			t.Errorf("%s: %d, leads to the guide: %v\n%s", name, w.Code, !c.guide, w.Body)
		}
	}
}
