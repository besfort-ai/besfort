package server

import (
	"context"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/config"
)

// visitors finds the address a request came from, also behind a web server. Anyone can write the
// X-Forwarded-For header, so it counts only from a web server that is named in the settings.
type visitors struct {
	proxies config.Proxies
	lookup  func(ctx context.Context, network, name string) ([]netip.Addr, error)

	mu      sync.Mutex
	known   map[string][]netip.Addr // the last answer for each name
	again   time.Time               // no lookup before
	looking chan struct{}           // closed when the lookup that runs now has ended
}

func newVisitors(p config.Proxies) *visitors {
	return &visitors{proxies: p, lookup: net.DefaultResolver.LookupNetIP, known: map[string][]netip.Addr{}}
}

func (v *visitors) address(r *http.Request) string {
	from, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := from.Addr().Unmap()
	// Each web server adds the address it was asked from at the end.
	for _, before := range slices.Backward(strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")) {
		next, err := netip.ParseAddr(strings.TrimSpace(before))
		if err != nil || !v.trusted(r.Context(), ip) {
			break
		}
		ip = next.Unmap()
	}
	return ip.String()
}

func (v *visitors) trusted(ctx context.Context, ip netip.Addr) bool {
	if slices.ContainsFunc(v.proxies.Networks, func(n netip.Prefix) bool { return n.Contains(ip) }) {
		return true
	}
	if len(v.proxies.Names) == 0 {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// A container can get another address when it starts again.
	if !v.isKnown(ip) {
		if v.looking == nil && time.Now().After(v.again) {
			v.looking = make(chan struct{})
			go v.look(context.WithoutCancel(ctx), v.looking)
		}
		if done := v.looking; done != nil {
			v.mu.Unlock() // nobody whose address is known waits for the lookup
			<-done
			v.mu.Lock()
		}
	}
	return v.isKnown(ip)
}

func (v *visitors) isKnown(ip netip.Addr) bool {
	for _, addresses := range v.known {
		if slices.Contains(addresses, ip) {
			return true
		}
	}
	return false
}

// look asks for the addresses of the names. A name without an answer keeps the last one, and is
// asked for again soon.
func (v *visitors) look(ctx context.Context, done chan struct{}) {
	defer close(done)
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	found, wait := map[string][]netip.Addr{}, time.Minute
	for _, name := range v.proxies.Names {
		addresses, err := v.lookup(ctx, "ip", name)
		if err != nil || len(addresses) == 0 {
			wait = 5 * time.Second
			continue
		}
		for _, a := range addresses {
			found[name] = append(found[name], a.Unmap())
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	maps.Copy(v.known, found)
	v.again, v.looking = time.Now().Add(wait), nil
}
