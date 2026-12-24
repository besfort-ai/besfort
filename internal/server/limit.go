package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	requestsAtOnce    = 100 // of one address, without the calls of AI clients that were let in
	signInsEachMinute = 60  // started from one address, each is a row in the database for a while

	restAfterAnswer = time.Second // to read what an answered request still sends
)

// crowd counts what comes from each address, so that one address cannot use up the server.
type crowd struct {
	mu      sync.Mutex
	open    map[string]int // requests
	signIns map[string]int // since minute
	minute  time.Time
}

func newCrowd() *crowd { return &crowd{open: map[string]int{}, signIns: map[string]int{}} }

// enter counts a request until leave. It returns false when there are too many.
func (c *crowd) enter(address string) (leave func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[address] >= requestsAtOnce {
		return nil, false
	}
	c.open[address]++
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.open[address]--; c.open[address] == 0 {
			delete(c.open, address)
		}
	}), true
}

// signIn counts a started sign-in. It returns false when there are too many.
func (c *crowd) signIn(address string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := time.Now(); now.Sub(c.minute) >= time.Minute {
		c.minute = now
		clear(c.signIns)
	}
	if c.signIns[address] >= signInsEachMinute {
		return false
	}
	c.signIns[address]++
	return true
}

// Addresses between a provider and its customers. Like private ones, nobody on the internet has one.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// crowdAddress is the address a visitor is counted by, or "" for an address that is not from the
// internet. That is usually a web server that is missing in the settings, and everybody who comes
// through it would count as one visitor. No visitor from the internet can get there, because the
// address is the one of the connection, or was written by a web server from the settings.
func (s *Server) crowdAddress(r *http.Request) string {
	address := s.visitors.address(r)
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || shared.Contains(ip) {
		return ""
	}
	if ip.Is6() { // one computer can use every address of such a network
		if network, err := ip.WithZone("").Prefix(64); err == nil {
			return network.String()
		}
	}
	return address
}

// soonRead gives the visitor a moment to send the rest of the request.
func soonRead(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(restAfterAnswer))
}

// rest knows whether a request was read to its end.
type rest struct {
	io.ReadCloser
	read atomic.Bool
}

func (b *rest) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		b.read.Store(true)
	}
	return n, err
}

// restWriter sets the time for the rest of a request before the answer begins: Go also waits for
// the rest before it sends the first part of a large answer. After a request that was read to its
// end it sets nothing, because an answer can take long, and the end of that time would stop it.
type restWriter struct {
	http.ResponseWriter
	rest  *rest
	began bool
}

func (w *restWriter) begin() {
	if !w.began && !w.rest.read.Load() {
		soonRead(w.ResponseWriter)
	}
	w.began = true
}

func (w *restWriter) WriteHeader(code int) {
	w.begin()
	w.ResponseWriter.WriteHeader(code)
}

func (w *restWriter) Write(b []byte) (int, error) {
	w.begin()
	return w.ResponseWriter.Write(b)
}

func (w *restWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type leaveKey struct{}

// fewAtOnce refuses requests from an address that has too many open.
func (s *Server) fewAtOnce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go waits for the rest of a request before it takes the next one, and nobody counts that.
		defer soonRead(w)
		if r.Body != nil && r.Body != http.NoBody {
			rest := &rest{ReadCloser: r.Body}
			r.Body, w = rest, &restWriter{ResponseWriter: w, rest: rest}
		}
		if address := s.crowdAddress(r); address != "" {
			leave, ok := s.crowd.enter(address)
			if !ok {
				s.tooMany(w, r)
				return
			}
			defer leave()
			r = r.WithContext(context.WithValue(r.Context(), leaveKey{}, leave))
		}
		next.ServeHTTP(w, r)
	})
}

// letIn stops counting a request once its access was checked. AI clients on the web ask for many
// people from few addresses, and each person has a limit of their own.
func letIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if leave, ok := r.Context().Value(leaveKey{}).(func()); ok {
			leave()
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tooMany(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "60")
	s.problem(w, r, http.StatusTooManyRequests, "Too many requests", "Too many requests come from your network right now. Try again in a minute.")
}
