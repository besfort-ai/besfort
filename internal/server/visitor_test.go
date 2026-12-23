package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/config"
)

func TestTheAddressOfAVisitor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var line bytes.Buffer
		cfg := config.Config{Proxies: config.Proxies{Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, Names: []string{"web"}}}
		srv, err := New(cfg, nil, nil, slog.New(slog.NewTextHandler(&line, nil)), "test")
		if err != nil {
			t.Fatal(err)
		}
		web, lookups := "172.18.0.2", 0
		srv.visitors.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			lookups++
			return []netip.Addr{netip.MustParseAddr("::ffff:" + web)}, nil
		}
		h := srv.accessLog(http.NotFoundHandler())
		logged := func(from string, headers ...string) string {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = from
			r.Header["X-Forwarded-For"] = headers
			line.Reset()
			h.ServeHTTP(httptest.NewRecorder(), r)
			_, ip, _ := strings.Cut(strings.TrimSpace(line.String()), " ip=")
			return ip
		}
		for name, c := range map[string]struct {
			from, header, want string // a line of its own for each header
		}{
			"no web server":              {"203.0.113.5:1", "", "203.0.113.5"},
			"a visitor who lies":         {"203.0.113.5:1", "198.51.100.1", "203.0.113.5"},
			"a network":                  {"10.0.0.7:1", "203.0.113.5", "203.0.113.5"},
			"a name":                     {"172.18.0.2:1", "203.0.113.5", "203.0.113.5"},
			"a lie through a web server": {"172.18.0.2:1", "198.51.100.1, 203.0.113.5", "203.0.113.5"},
			"a lie in its own header":    {"172.18.0.2:1", "198.51.100.1\n203.0.113.5", "203.0.113.5"},
			"two web servers":            {"172.18.0.2:1", "198.51.100.1, 2001:db8::1, 10.0.0.7", "2001:db8::1"},
			"no address":                 {"172.18.0.2:1", "203.0.113.5, <b>", "172.18.0.2"},
		} {
			if got := logged(c.from, strings.Split(c.header, "\n")...); got != c.want {
				t.Errorf("%s: %s, want %s", name, got, c.want)
			}
			time.Sleep(2 * time.Minute)
		}

		// The web server started again with another address. Strangers don't cause more lookups.
		web, lookups = "172.18.0.9", 0
		time.Sleep(2 * time.Minute)
		for range 100 {
			if got, stranger := logged("172.18.0.9:1", "203.0.113.5"), logged("192.0.2.1:1", "203.0.113.5"); got != "203.0.113.5" || stranger != "192.0.2.1" {
				t.Fatalf("after a new start: %s and %s", got, stranger)
			}
		}
		if lookups != 1 {
			t.Errorf("%d lookups", lookups)
		}
	})
}
