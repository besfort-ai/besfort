package oauth

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// standIn is a proxy that leads every name to site. asked says what it was asked since the last time.
func standIn(t *testing.T, site *httptest.Server) (address string, asked func() []string) {
	var mu sync.Mutex
	var all []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		all = append(all, r.Method+" "+r.Host)
		mu.Unlock()
		up, err := net.Dial("tcp", site.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer up.Close()
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(up, c); up.Close() }()
		_, _ = io.Copy(c, up)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		was := all
		all = nil
		return was
	}
}

// Behind a company's proxy it is the only way out, and it must not become a way in.
func TestDescriptionsThroughAProxy(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "description at "+r.Host)
	}))
	defer site.Close()
	proxy, asked := standIn(t, site)

	direct := errors.New("read without the proxy")
	through := newThroughProxy(roundTrip(func(*http.Request) (*http.Response, error) { return nil, direct }))
	through.proxy = func(r *http.Request) (*url.URL, error) {
		if r.URL.Hostname() == "excepted.example.com" {
			return nil, nil
		}
		return url.Parse(proxy)
	}
	through.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "inside.example.com.":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.5")}, nil
		case "known.example.com.":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		case "example.com": // without the dot at the end, a search domain of the server may answer
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		}
		return nil, errors.New("no such host")
	}
	transport := through.proxied.(*http.Transport)
	transport.Proxy = through.proxy
	transport.TLSClientConfig.RootCAs = site.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	transport.DisableKeepAlives = true
	get := func(address string) (string, error) {
		asked()
		res, err := (&http.Client{Transport: through, Timeout: 5 * time.Second}).Get(address)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return string(b), err
	}

	for _, host := range []string{"example.com", "known.example.com"} { // a name that this server can't look up, and one that it can
		body, err := get("https://" + host + "/x.json")
		if got := asked(); err != nil || body != "description at "+host || !slices.Equal(got, []string{"CONNECT " + host + ":443"}) {
			t.Errorf("%s: %q %v, the proxy was asked %q", host, body, err, got)
		}
	}
	// The certificate has to be one for the name, or somebody else could answer.
	if body, err := get("https://example.org/x.json"); err == nil || len(asked()) != 1 {
		t.Errorf("another certificate: %q %v", body, err)
	}
	if _, err := get("https://excepted.example.com/x.json"); !errors.Is(err, direct) {
		t.Errorf("an address without a proxy: %v", err)
	}
	for _, address := range []string{
		"http://example.com/x.json", "https://example.com:8443/x.json",
		"https://10.0.0.5/x.json", "https://169.254.169.254/x.json", "https://[::1]/x.json", "https://[::ffff:10.0.0.5]/x.json",
		"https://127.1/x.json", "https://2130706433/x.json", "https://0x7f.0.0.0x1/x.json", "https://127.1./x.json",
		"https://10.0.0.%EF%BC%95/x.json", "https://%EF%BD%89nside.example.com/x.json", "https://intranet.%C2%AD/x.json", // other characters for the same
		"https://.intranet/x.json", "https://a..example.com/x.json", "https://EXAMPLE.com/x.json",
		"https://a.localhost/x.json", "https://printer.local/x.json", "https://metadata.google.internal/x.json", "https://router.home.arpa/x.json", "https://localhost.localdomain/x.json",
		"https://a.intranet/x.json", "https://a.lan/x.json", "https://a.home/x.json", "https://a.corp/x.json", "https://[2606:4700:4700::1111%25eth0]/x.json",
		"https://intranet/x.json", "https://intranet./x.json", "https://inside.example.com/x.json",
	} {
		body, err := get(address)
		if got := asked(); err == nil || !strings.Contains(err.Error(), "oauth: ") || len(got) > 0 {
			t.Errorf("%s: %q %v, the proxy was asked %q", address, body, err, got)
		}
	}
}

// The settings of the server decide, and a name service that stays silent does not take all the time.
// Go reads the settings once in a program, so the reading happens in one of its own.
func TestTheServerSetsTheProxy(t *testing.T) {
	const child, id = "BESFORT_TEST_CHILD", "https://example.com/client.json"
	if os.Getenv(child) != "" {
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }}
		public, _ := url.Parse("https://besfort.example.com")
		s, err := New(t.Context(), public, nil, slog.New(slog.DiscardHandler), func(string, string) bool { return true }, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Read(t.Context(), url.Values{
			"response_type": {"code"}, "client_id": {id}, "redirect_uri": {"http://localhost/callback"}, "state": {"state-of-the-client"},
			"code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"}, "resource": {s.resource},
		}.Encode()); err != nil {
			t.Fatal(err)
		}
		return
	}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"client_id":%q,"client_name":"App","redirect_uris":["http://localhost/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}`, id)
	}))
	defer site.Close()
	proxy, asked := standIn(t, site)
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: site.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTheServerSetsTheProxy$", "-test.timeout=20s")
	cmd.Env = append(os.Environ(), child+"=1", "HTTPS_PROXY="+proxy, "NO_PROXY=", "no_proxy=", "SSL_CERT_FILE="+root)
	out, err := cmd.CombinedOutput()
	if got := asked(); err != nil || !slices.Equal(got, []string{"CONNECT example.com:443"}) {
		t.Errorf("%v, the proxy was asked %q\n%s", err, got, out)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
