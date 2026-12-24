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

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestInactiveMenu(t *testing.T) {
	st := newMem()
	u, _ := st.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	local, _ := url.Parse("http://localhost:8080")
	home := func(token string, menu ...config.MenuEntry) string {
		srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true, InactiveMenu: menu}, st, failingTrail{}, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		if err != nil {
			t.Fatal(err)
		}
		path := "/"
		if token == "" {
			path = "/signin"
		}
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d", path, w.Code)
		}
		return w.Body.String()
	}

	// The first thing that a keyboard reaches leads past the menu.
	const skip, target = `<a href="#main" class="sr-only focus:not-sr-only`, `<main id="main" tabindex="-1"`
	if page := home(token); !strings.Contains(between(page, "<body", "<header"), skip) || !strings.Contains(between(page, "<body", "<header"), ">Skip the menu</a>") || !strings.Contains(page, target) {
		t.Errorf("nobody can skip the menu with the keyboard: %s", page)
	}
	if strings.Contains(home(""), `href="#main"`) {
		t.Error("the sign-in page has no menu to skip")
	}

	entries := []config.MenuEntry{{Name: "Example", Text: "One sentence."}, {Name: `<b>x</b><a href="/y">`, Text: `<script>alert(1)</script>`}}
	page := home(token, entries...)
	list := between(page, "</nav>", "</header>")
	for _, want := range []string{"<details class=", ">Not active</summary>", "Example", "> (inactive)<", "One sentence.", "&lt;b&gt;x&lt;/b&gt;&lt;a href=", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(list, want) {
			t.Errorf("the entries lack %q: %s", want, list)
		}
	}
	if n := strings.Count(list, "(inactive)"); n != len(entries) {
		t.Errorf("%d of %d entries say that they are inactive", n, len(entries))
	}
	for _, no := range []string{"<a", "<button", "<b>", "<script", "tabindex", "hx-"} {
		if strings.Contains(list, no) {
			t.Errorf("an entry must not lead anywhere, but has %q: %s", no, list)
		}
	}
	// Nothing else on the page changes, and without entries there is no trace of them.
	if plain := home(token); strings.Replace(page, list, "", 1) != plain || strings.Contains(plain, "nactive") {
		t.Errorf("the page without entries differs in more than the entries: %s", plain)
	}
	if home("", entries...) != home("") {
		t.Error("the entries are for signed-in people")
	}
}
