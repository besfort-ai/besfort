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
	u, _ := st.UpsertUser(context.Background(), store.Identity{Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	local, _ := url.Parse("http://localhost:8080")
	home := func(token string, menu ...config.MenuEntry) string {
		srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, InactiveMenu: menu}, st, failingTrail{}, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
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

	entries := []config.MenuEntry{{Name: "Example", Text: "One sentence."}, {Name: `<b>x</b><a href="/y">`, Text: `<script>alert(1)</script>`}}
	page := home(token, entries...)
	list := between(page, `<ul aria-label="Inactive menu entries"`, "</ul>")
	for _, want := range []string{"Example", "> (inactive)<", "One sentence.", "&lt;b&gt;x&lt;/b&gt;&lt;a href=", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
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
	if plain := home(token); strings.Replace(page, `<ul aria-label="Inactive menu entries"`+list+"</ul>", "", 1) != plain || strings.Contains(plain, "nactive") {
		t.Errorf("the page without entries differs in more than the entries: %s", plain)
	}
	if home("", entries...) != home("") {
		t.Error("the entries are for signed-in people")
	}
}
