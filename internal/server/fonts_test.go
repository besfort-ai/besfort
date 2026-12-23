package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/web"
	"github.com/besfort-ai/besfort/web/views"
)

// Without this a page would quietly look different on every computer.
func TestFonts(t *testing.T) {
	ts, _ := newTestServer(t, &auth.Dev{})
	get := func(path string) (*http.Response, string) {
		r, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return r, body(t, r)
	}
	_, css := get("/static/app.css")
	fonts := regexp.MustCompile(`/static/fonts/[^)"]+`).FindAllString(css, -1)
	if len(fonts) != 6 {
		t.Errorf("the styles name %q", fonts)
	}
	for _, f := range fonts {
		r, b := get(f)
		if r.StatusCode != 200 || r.Header.Get("Content-Type") != "font/woff2" || !strings.HasPrefix(b, "wOF2") || !strings.Contains(r.Header.Get("Cache-Control"), "immutable") {
			t.Errorf("%s: %d %v", f, r.StatusCode, r.Header)
		}
		// Browsers keep a font for a year, so another file needs another address.
		if want := fmt.Sprintf("?v=%x", sha256.Sum256([]byte(b)))[:11]; !strings.HasSuffix(f, want) {
			t.Errorf("the address %s does not end with %s", f, want)
		}
	}
	_, page := get("/signin")
	for _, f := range views.Preload { // another address would load the font twice
		if !slices.Contains(fonts, f) || !strings.Contains(page, `<link rel="preload" href="`+f+`"`) {
			t.Errorf("%s is loaded early and not used, or not loaded early", f)
		}
	}
	notices, err := os.ReadFile("../../THIRD_PARTY_NOTICES")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"inter", "sora", "jetbrains-mono"} {
		if license, err := web.Static.ReadFile("static/fonts/" + f + "-OFL.txt"); err != nil || !strings.Contains(string(notices), string(license)) {
			t.Errorf("the notices lack the license of %s: %v", f, err)
		}
	}
}
