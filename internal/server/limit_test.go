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
	for _, a := range []struct{ visitor, line, want string }{
		{"192.0.2.1", "POST /nothing", "429"},
		{"192.0.2.2", "POST /nothing", "404"},
		{"192.0.2.2", "GET /signin", "200"}, // so large that Go sends its start before the page is complete
		{"10.0.0.1", "GET /signin", "200"},  // nobody counts this visitor
	} {
		c, err := net.Dial("tcp", app.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nContent-Length: 1000\r\n\r\n", a.line, a.visitor)
		if got, err := io.ReadAll(c); err != nil || !strings.HasPrefix(string(got), "HTTP/1.1 "+a.want) {
			t.Errorf("%s: %.40q, %v", a.line, got, err)
		}
	}
}

// It is the same while the server starts, and when a page fails before it has written anything.
func TestTheRestOfARequestWithoutAPage(t *testing.T) {
	gate, err := NewGate(config.Config{Stage: config.StageLocal, PublicURL: &url.URL{Scheme: "http", Host: "localhost:8080"}, DevSignIn: true}, slog.New(slog.DiscardHandler), "test")
	if err != nil {
		t.Fatal(err)
	}
	srv := crowdServer(t, config.Proxies{})
	for want, h := range map[string]http.Handler{
		"503": gate,
		"500": srv.recoverer(srv.fewAtOnce(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("a page that fails") }))),
	} {
		app := httptest.NewServer(h)
		defer app.Close()
		c, err := net.Dial("tcp", app.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
		if got, err := io.ReadAll(c); err != nil || !strings.HasPrefix(string(got), "HTTP/1.1 "+want) {
			t.Errorf("%s: %.40q, %v", want, got, err)
		}
	}
}

// The time for the rest of a request ends nothing that was read: an answer may take longer.
func TestALongAnswerAfterAWholeRequest(t *testing.T) {
	srv := crowdServer(t, config.Proxies{})
	app := httptest.NewServer(srv.fewAtOnce(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, "first ")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-r.Context().Done():
			fmt.Fprint(w, "stopped")
		case <-time.After(restAfterAnswer + time.Second/2):
			fmt.Fprint(w, "last")
		}
	})))
	defer app.Close()
	r, err := http.Post(app.URL, "text/plain", strings.NewReader("a whole request"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	if got, err := io.ReadAll(r.Body); err != nil || string(got) != "first last" {
		t.Errorf("%q, %v", got, err)
	}
}
