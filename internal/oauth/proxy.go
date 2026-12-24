package oauth

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
)

// throughProxy reads descriptions of AI clients through the proxy that the server has in HTTPS_PROXY,
// because behind one there may be no other way out. Where no proxy is set, direct reads them.
//
// The proxy looks the name up and connects, so the address at the end can't be checked here as direct does.
// Instead only HTTPS on port 443 goes out, so nobody but the owner of the name can answer. And a name or an
// address that this server knows as an internal one is refused before the proxy hears of it.
type throughProxy struct {
	direct, proxied http.RoundTripper
	proxy           func(*http.Request) (*url.URL, error)
	lookup          func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func newThroughProxy(direct http.RoundTripper) throughProxy {
	return throughProxy{
		direct: direct,
		proxied: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConns:          16,
			MaxConnsPerHost:       4,
		},
		proxy:  http.ProxyFromEnvironment,
		lookup: net.DefaultResolver.LookupNetIP,
	}
}

// ownNetworks are the last parts of names that only an own network or computer has.
var ownNetworks = []string{"localhost", "localdomain", "local", "internal", "intranet", "lan", "home", "corp", "home.arpa"}

// publicName reports whether a name can be one of the internet.
func publicName(host string) bool {
	// The proxy would get other characters in another form than the one that is checked here.
	labels := strings.Split(host, ".")
	if !readable(host) || len(labels) < 2 || slices.Contains(labels, "") {
		return false
	}
	// A last part that begins with a digit is another way to write an address, such as 127.1.
	if last := labels[len(labels)-1]; last[0] >= '0' && last[0] <= '9' {
		return false
	}
	return !slices.ContainsFunc(ownNetworks, func(own string) bool { return strings.HasSuffix(host, "."+own) })
}

func (t throughProxy) RoundTrip(r *http.Request) (*http.Response, error) {
	if p, err := t.proxy(r); err != nil {
		return nil, err
	} else if p == nil {
		return t.direct.RoundTrip(r)
	}
	host := r.URL.Hostname()
	if port := r.URL.Port(); r.URL.Scheme != "https" || port != "" && port != "443" {
		return nil, fmt.Errorf("oauth: only https on port 443 goes through the proxy")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if oauth2.IsSpecialUseAddress(a) || a.Zone() != "" { // a zone means something only on one computer
			return nil, fmt.Errorf("oauth: %q is no public address", host)
		}
		return t.proxied.RoundTrip(r)
	}
	if !publicName(host) {
		return nil, fmt.Errorf("oauth: %q is no public name", host)
	}
	// Behind a proxy a server often can't look up names of the internet, so no answer is no reason to refuse.
	// The dot at the end asks for this name only, and not for one in the server's own search domains too.
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	found, _ := t.lookup(ctx, "ip", host+".")
	for _, a := range found {
		if oauth2.IsSpecialUseAddress(a) {
			return nil, fmt.Errorf("oauth: %s leads to an address that is not public", host)
		}
	}
	return t.proxied.RoundTrip(r)
}
