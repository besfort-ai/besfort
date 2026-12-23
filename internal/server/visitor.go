package server

import (
	"context"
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

	mu    sync.Mutex
	known []netip.Addr // of the names
	asked time.Time
}

func newVisitors(p config.Proxies) *visitors {
	return &visitors{proxies: p, lookup: net.DefaultResolver.LookupNetIP}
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
	if !slices.Contains(v.known, ip) && time.Since(v.asked) > time.Minute {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		v.known, v.asked = nil, time.Now()
		for _, name := range v.proxies.Names {
			found, _ := v.lookup(ctx, "ip", name) // without an answer the web server's own address is in the log
			for _, a := range found {
				v.known = append(v.known, a.Unmap())
			}
		}
	}
	return slices.Contains(v.known, ip)
}
