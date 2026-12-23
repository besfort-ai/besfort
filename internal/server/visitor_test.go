package server

import (
	"bytes"
	"context"
	"errors"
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
		cfg := config.Config{Proxies: config.Proxies{Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, Names: []string{"web", "second"}}}
		srv, err := New(cfg, nil, nil, slog.New(slog.NewTextHandler(&line, nil)), "test")
		if err != nil {
			t.Fatal(err)
		}
		web, second, lookups := "172.18.0.2", "172.18.0.3", 0
		var fails error
		var slow time.Duration
		srv.visitors.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
			lookups++ // for one name after the other
			time.Sleep(slow)
			if name == "second" {
				return []netip.Addr{netip.MustParseAddr(second)}, nil
			}
			if fails != nil {
				return nil, fails
			}
			return []netip.Addr{netip.MustParseAddr("::ffff:" + web)}, nil
		}
		h := srv.accessLog(http.NotFoundHandler())
		from := func(address string, headers ...string) *http.Request {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = address
			r.Header["X-Forwarded-For"] = headers
			return r
		}
		logged := func(address string, headers ...string) string {
			line.Reset()
			h.ServeHTTP(httptest.NewRecorder(), from(address, headers...))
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
		if lookups != 2 {
			t.Errorf("%d lookups", lookups)
		}

		// Strangers come while nobody answers for the name. The web server stays the one it was,
		// and its visitors don't wait.
		fails, slow, second, lookups = errors.New("no answer"), 400*time.Millisecond, "172.18.0.5", 0
		time.Sleep(2 * time.Minute)
		for range 100 {
			go srv.visitors.address(from("192.0.2.1:1", "203.0.113.5"))
		}
		synctest.Wait()
		start := time.Now()
		if got := srv.visitors.address(from("172.18.0.9:1", "203.0.113.5")); got != "203.0.113.5" || time.Since(start) > 0 {
			t.Errorf("while the lookup runs: %s after %s", got, time.Since(start))
		}
		time.Sleep(time.Second)
		if got, other := logged("172.18.0.9:1", "203.0.113.5"), logged("172.18.0.5:1", "203.0.113.5"); got != "203.0.113.5" || other != "203.0.113.5" || lookups != 2 {
			t.Errorf("after a lookup that only the second name answered: %s and %s, %d lookups", got, other, lookups)
		}
		// It started again as well: the next answer is there within seconds, not after a minute.
		web, fails = "172.18.0.4", nil
		time.Sleep(5 * time.Second)
		if got := logged("172.18.0.4:1", "203.0.113.5"); got != "203.0.113.5" {
			t.Errorf("after the next answer: %s", got)
		}
	})
}
