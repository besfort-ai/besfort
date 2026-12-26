package server

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/besfort-ai/besfort/internal/config"
)

func newTestGate(t *testing.T) *Gate {
	t.Helper()
	u, _ := url.Parse("https://portal.example")
	g, err := NewGate(config.Config{Stage: config.StageDev, PublicURL: u}, slog.New(slog.NewTextHandler(io.Discard, nil)), "abcdef123456")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func ask(h http.Handler, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.AddCookie(&http.Cookie{Name: "__Host-besfort_session", Value: "some-session"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestClosedGate(t *testing.T) {
	g := newTestGate(t)
	if w := ask(g, "GET", "/healthz"); w.Code != 200 || w.Body.String() != "ok\n" {
		t.Errorf("healthz = %d %q", w.Code, w.Body)
	}
	// Everybody can ask this. The headers are those of every page, and a new one has to be looked at first.
	headers := []string{"Content-Security-Policy", "Content-Type", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
		"Permissions-Policy", "Referrer-Policy", "Strict-Transport-Security", "X-Content-Type-Options"}
	if w := ask(g, "GET", "/readyz"); w.Code != 503 || w.Body.String() != "starting\n" || strings.Contains(fmt.Sprint(w.Header()), "abcdef") ||
		!slices.Equal(slices.Sorted(maps.Keys(w.Header())), headers) {
		t.Errorf("readyz = %d %q %v", w.Code, w.Body, w.Header())
	}
	for _, req := range []string{
		"GET /", "GET /signin", "POST /signin/microsoft", "POST /signin/dev",
		"GET /auth/callback/microsoft?state=s&code=c", "GET /auth/callback/dev?state=s&code=c",
		"GET /dev/signin", "POST /dev/signin", "POST /signout", "GET /static/app.css", "GET /nope",
		"POST /healthz", "GET /healthz/", "GET //signin", "PUT /", "OPTIONS /",
	} {
		method, path, _ := strings.Cut(req, " ")
		w := ask(g, method, path)
		if req == "GET //signin" { // the mux first cleans the path
			if w.Header().Get("Location") != "/signin" {
				t.Errorf("%s = %d to %q", req, w.Code, w.Header().Get("Location"))
			}
			continue
		}
		h := w.Header()
		if w.Code != 503 || h.Get("Retry-After") != "60" || !strings.Contains(w.Body.String(), "Try again in a minute") {
			t.Errorf("%s = %d, Retry-After %q", req, w.Code, h.Get("Retry-After"))
		}
		if h.Get("Set-Cookie") != "" || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", req, h)
		}
		for _, name := range []string{"Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"} {
			if h.Get(name) == "" {
				t.Errorf("%s: no %s", req, name)
			}
		}
		if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: CSP %q", req, h.Get("Content-Security-Policy"))
		}
	}
	for _, path := range []string{"/mcp", "/oauth/token", "/oauth/revoke", "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp"} {
		if w := ask(g, "POST", path); w.Code != 503 || w.Header().Get("Retry-After") != "60" || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.HasPrefix(w.Body.String(), "Besfort is starting. Try again in a minute.") {
			t.Errorf("%s: an AI client gets %d %v %q", path, w.Code, w.Header(), w.Body)
		}
	}
	for _, bad := range []string{"<script", "<style", "style=", "<link", "<img"} {
		if strings.Contains(startingPage, bad) {
			t.Errorf("the starting page must not contain %q", bad)
		}
	}
}

// Requests that run while the gate opens get one handler or the other, never a mix.
// Meant for go test -race.
func TestGateOpensUnderLoad(t *testing.T) {
	g := newTestGate(t)
	opened := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for done := false; !done; {
				select {
				case <-opened:
					done = true // one more request, which must reach the real handler
				default:
				}
				if c := ask(g, "GET", "/signin").Code; c != http.StatusTeapot && (done || c != 503) {
					t.Errorf("status %d, gate open: %v", c, done)
				}
			}
		})
	}
	g.Open(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	close(opened)
	wg.Wait()
}
