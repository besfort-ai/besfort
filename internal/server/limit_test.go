package server

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
)

const front = "10.0.0.7:1" // the web server in front

func crowdServer(t *testing.T, proxies config.Proxies) *Server {
	t.Helper()
	local, _ := url.Parse("http://localhost:8080")
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true, Proxies: proxies}, newMem(), nil, slog.New(slog.DiscardHandler), "test", &auth.Dev{})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// crowded asks a server as a visitor. from is who opened the connection, visitor what a web server
// says about it.
func crowded(t *testing.T, proxies config.Proxies) (ask func(path, from, visitor string, body io.Reader) int) {
	t.Helper()
	h := crowdServer(t, proxies).Handler()
	return func(path, from, visitor string, body io.Reader) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = from
		if visitor != "" {
			r.Header.Set("X-Forwarded-For", visitor)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
}

func TestSignInsFromOneAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		known := config.Proxies{Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
		behind, alone := crowded(t, known), crowded(t, config.Proxies{})
		for i := range signInsEachMinute + 1 {
			full := i == signInsEachMinute
			for _, c := range []struct {
				name          string
				ask           func(path, from, visitor string, body io.Reader) int
				from, visitor string
				limited       bool
			}{
				{"behind the web server", behind, front, "2001:db8::1", true},
				{"behind it, with a header of the visitor", behind, front, "10.0.0.9, 198.51.100.9", true},
				{"past the web server", behind, "192.0.2.1:1", "198.51.100.7", true},
				{"without a web server", alone, "192.0.2.1:1", "", true},
				{"without one, with a header of the visitor", alone, "192.0.2.2:1", "10.0.0.7", true},
				{"behind one that nobody named", alone, front, "2001:db8::1", false},
				{"behind one that nobody named and that says nothing", alone, "[fd00::7]:1", "", false},
				{"behind one with a shared address", alone, "100.100.0.1:1", "", false},
				{"behind one on this computer", alone, "127.0.0.1:1", "", false},
				{"behind two, only the inner one named", behind, front, "192.168.1.1", false},
			} {
				want := http.StatusSeeOther
				if full && c.limited {
					want = http.StatusTooManyRequests
				}
				if got := c.ask("/signin/dev", c.from, c.visitor, nil); got != want {
					t.Fatalf("%s: sign-in %d got %d, want %d", c.name, i+1, got, want)
				}
			}
		}
		for visitor, want := range map[string]int{"2001:db8::2": http.StatusTooManyRequests, "2001:db8:0:1::1": http.StatusSeeOther, "203.0.113.5": http.StatusSeeOther} {
			if got := behind("/signin/dev", front, visitor, nil); got != want {
				t.Errorf("%s got %d, want %d", visitor, got, want)
			}
		}
		time.Sleep(time.Minute)
		if got := behind("/signin/dev", front, "2001:db8::1", nil); got != http.StatusSeeOther {
			t.Errorf("a minute later: %d", got)
		}
	})
}

func TestOpenRequestsFromOneAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ask := crowded(t, config.Proxies{})
		slow, end := io.Pipe()
		for range requestsAtOnce {
			go ask("/dev/signin", "192.0.2.1:1", "", slow)
		}
		synctest.Wait()
		if got := ask("/dev/signin", "192.0.2.1:2", "", nil); got != http.StatusTooManyRequests {
			t.Errorf("one more got %d", got)
		}
		if got := ask("/dev/signin", "192.0.2.2:1", "", nil); got != http.StatusSeeOther {
			t.Errorf("somebody else got %d", got)
		}
		_ = end.Close()
		synctest.Wait()
		if got := ask("/dev/signin", "192.0.2.1:2", "", nil); got != http.StatusSeeOther {
			t.Errorf("when the others ended: %d", got)
		}
	})
}

// Whoever does not send the rest of an answered request cannot keep the connection, also when the
// answer was that there are too many.
func TestTheRestOfAnAnsweredRequest(t *testing.T) {
	srv := crowdServer(t, config.Proxies{Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	srv.crowd.open["192.0.2.1"] = requestsAtOnce
	app := httptest.NewServer(srv.Handler())
	defer app.Close()
	for visitor, want := range map[string]string{"192.0.2.1": "429", "192.0.2.2": "404"} {
		c, err := net.Dial("tcp", app.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "POST /nothing HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nContent-Length: 1000\r\n\r\n", visitor)
		if got, err := io.ReadAll(c); err != nil || !strings.HasPrefix(string(got), "HTTP/1.1 "+want) {
			t.Errorf("%s: %.40q, %v", visitor, got, err)
		}
	}
}
