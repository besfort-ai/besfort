// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package apidevices reads devices that the relay has no reader for, through their own API. The assistant looks for the way:
// it names a path, and the relay asks for it, only with GET, only at the one address in the config, and only a few times.
package apidevices

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/search"
)

const (
	maxAnswer = 1 << 20
	// tries is how many new paths that give nothing the relay asks a device for, until nobody asked for one during rest.
	tries = 20
	rest  = time.Minute
	// mostKnown is how many paths that worked the relay remembers for a device.
	mostKnown = 200
)

var (
	errGate = errors.New("only GET to the one address in the config is allowed (read-only connector)")
	// ErrRefused means that the device refused the key. The relay doesn't try it again, because some devices lock an account.
	ErrRefused = errors.New("the device refused the key, so the relay doesn't use the key again until it starts again. Tell the user to look at the key and its rights, and then to start the relay again")
	errPublic  = errors.New("the address is on the internet. The relay reads such a device only in the own network")
	errTries   = fmt.Errorf("%d new paths were tried and gave nothing. Tell the user what you tried, and ask which paths the device's own documentation names. The relay tries new ones again after a minute without a try", tries)
)

const readerNote = "The relay has a reader of its own for this kind of device, which knows what in its answers is secret and explains more. Set it up with that one instead."

// gate refuses every request that isn't a plain GET to the one address, before anything is sent.
type gate struct {
	host string
	next http.RoundTripper
}

func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.Body != nil || r.URL.Host != g.host || r.Host != "" && r.Host != g.host || r.URL.Opaque != "" || r.URL.User != nil {
		return nil, errGate
	}
	if again, err := parse(r.URL.RequestURI()); err != nil || again.Path != r.URL.Path || again.RawQuery != r.URL.RawQuery {
		return nil, errGate
	}
	return g.next.RoundTrip(r)
}

// DeviceConfig describes one device.
type DeviceConfig struct {
	Name, URL string
	// Key goes into the header with this name. Without a name it goes out as "Authorization: Bearer", or with User as the
	// password of the sign-in that every browser knows.
	Key, Header, User string
	PinSHA256, CAFile string
	Timeout           time.Duration
}

// Client talks to one device.
type Client struct {
	name, host string
	header     string
	value      string
	pinned     bool
	http       *http.Client
	unusable   error
	now        func() time.Time

	mu      sync.Mutex // one request after the other
	refused bool
	worked  bool // the key opened something
	left    int
	last    time.Time // of the newest try
	wait    time.Time // the device was too busy until then
	known   map[string][]string
}

// Unusable is a device that can't be asked, for example because its key is missing. It stays in the list.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{name: cfg.Name, host: devicetls.Host(cfg.URL), unusable: why}
}

var headerRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)

// These headers say something else than who asks.
var noKey = []string{"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "expect", "range", "accept", "cookie", "x-http-method", "x-http-method-override", "x-method-override"}

// NewClient checks the config and builds a client. It does not contact the device.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("API device: device needs a name")
	}
	fail := func(err error) (*Client, error) { return nil, fmt.Errorf("API device %s: %w", cfg.Name, err) }
	host := strings.TrimSuffix(devicetls.Host(cfg.URL), ":443")
	switch {
	case host == "":
		return fail(errors.New("url must be just https://host or https://host:port, with a port from 1 to 65535"))
	case strings.ContainsFunc(host, func(r rune) bool { return r > '~' }):
		return fail(errors.New("url has letters that aren't in an address. Write such a name in the form that begins with xn--"))
	case cfg.Key == "" || strings.ContainsFunc(cfg.Key, func(r rune) bool { return r < ' ' || r > '~' }) || strings.TrimSpace(cfg.Key) != cfg.Key:
		return fail(errors.New("the stored credential must be the key and nothing else, without a line break: enter the key again"))
	case cfg.Header != "" && cfg.User != "":
		return fail(errors.New("set header or user, not both"))
	case cfg.Header != "" && (!headerRE.MatchString(cfg.Header) || slices.Contains(noKey, strings.ToLower(cfg.Header))):
		return fail(errors.New("header must be the name of the header for the key, for example X-API-Key"))
	case strings.ContainsFunc(cfg.User, func(r rune) bool { return r < ' ' || r > '~' || r == ':' }):
		return fail(errors.New("user has a character that can't be in it"))
	}
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return fail(err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	c := &Client{name: cfg.Name, host: host, header: cfg.Header, value: cfg.Key, pinned: cfg.PinSHA256 != "", now: time.Now, left: tries, known: map[string][]string{}}
	if cfg.Header == "" {
		c.header, c.value = "Authorization", "Bearer "+cfg.Key
	}
	if cfg.User != "" {
		r := http.Request{Header: http.Header{}}
		r.SetBasicAuth(cfg.User, cfg.Key)
		c.value = r.Header.Get("Authorization")
	}
	dial := (&net.Dialer{Timeout: min(10*time.Second, cfg.Timeout/10*9), Control: ownNetwork}).DialContext
	c.http = &http.Client{
		Timeout: cfg.Timeout,
		Transport: gate{host: host, next: &http.Transport{
			Proxy: nil, DialContext: dial, TLSClientConfig: tlsCfg, TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns: 1, IdleConnTimeout: 60 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// overlay is the range that overlay networks such as Tailscale give their devices addresses from. Some internet providers
// use it inside their own network too, and the address doesn't tell which of the two it is.
var overlay = netip.MustParsePrefix("100.64.0.0/10")

// ownNetwork looks at the address after the name became one, so a name can't lead to the internet.
func ownNetwork(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return errPublic
	}
	if a := to.Addr().Unmap(); !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !overlay.Contains(a) {
		return errPublic
	}
	return nil
}

// hasReader reports whether the certificate is the one of a device that the relay reads in its own way.
func hasReader(c *x509.Certificate) bool { return search.HasReader(c) }

// Answer is what the device said.
type Answer struct {
	Device  string `json:"device"`
	Support string `json:"support"`
	Note    string `json:"note,omitempty"`
	Path    string `json:"path"`
	Answer  any    `json:"answer"`
}

// GeneralSupport is in every answer.
const GeneralSupport = "General support. A value can be missing or wrong, so compare important ones with the device. An answer can hold a password that the relay doesn't recognize."

// Get asks for one path.
func (c *Client) Get(ctx context.Context, text string) (*Answer, error) {
	if c.unusable != nil {
		return nil, c.unusable
	}
	to, err := parse(text)
	if err != nil {
		return nil, c.failed(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil { // somebody stopped the call while it waited
		return nil, c.failed(devicetls.Error(err))
	}
	if err := c.may(to.RequestURI()); err != nil {
		return nil, c.failed(err)
	}
	answer, note, err := c.ask(ctx, to)
	if err != nil {
		if _, known := c.known[to.RequestURI()]; !known && c.left > 0 && !c.refused {
			err = fmt.Errorf("%w. New paths left to try: %d", err, c.left)
		}
		return nil, c.failed(err)
	}
	c.worked = true
	if _, known := c.known[to.RequestURI()]; !known && c.left < tries {
		c.left++ // only what gives nothing counts
	}
	if len(c.known) < mostKnown {
		c.known[to.RequestURI()] = fields(answer)
	}
	return &Answer{c.name, GeneralSupport, note, to.RequestURI(), answer}, nil
}

// may says whether the relay asks now, and counts the try.
func (c *Client) may(path string) error {
	now := c.now()
	switch {
	case c.refused:
		return ErrRefused
	case now.Before(c.wait):
		return fmt.Errorf("the device said that it is too busy. The relay asks again in %d seconds", int(math.Ceil(c.wait.Sub(now).Seconds())))
	}
	if _, known := c.known[path]; known {
		return nil
	}
	if now.Sub(c.last) >= rest {
		c.left = tries
	}
	if c.left == 0 {
		return errTries
	}
	c.left--
	c.last = now
	return nil
}

func (c *Client) ask(ctx context.Context, to *url.URL) (any, string, error) {
	whole := url.URL{Scheme: "https", Host: c.host, Path: to.Path, RawQuery: to.RawQuery}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, whole.String(), nil)
	if err != nil {
		return nil, "", errGate
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set(c.header, c.value)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, "", devicetls.Error(err, errGate, errPublic)
	}
	defer func() { _ = res.Body.Close() }()
	devicetls.Saw(ctx, res.TLS)
	note := ""
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 && hasReader(res.TLS.PeerCertificates[0]) {
		note = readerNote
	}
	switch s := res.StatusCode; {
	case s == http.StatusUnauthorized, s == http.StatusForbidden && !c.worked:
		c.refused = true
		return nil, "", ErrRefused
	case s == http.StatusForbidden:
		return nil, "", errors.New("HTTP 403: the key may not read this path")
	case s == http.StatusTooManyRequests, s == http.StatusServiceUnavailable:
		c.wait = c.now().Add(pause(res.Header.Get("Retry-After")))
		return nil, "", fmt.Errorf("HTTP %d: the device is too busy. Don't ask it again now", s)
	case s >= 300 && s < 400:
		return nil, "", fmt.Errorf("HTTP %d: the device sends to another address, and the relay doesn't follow it", s)
	case s == http.StatusNotFound:
		return nil, "", errors.New("HTTP 404: the device doesn't know this path")
	case s >= 500:
		return nil, "", fmt.Errorf("HTTP %d: the device has a problem of its own; try again later, and look at the device's own page if it happens again", s)
	case s != http.StatusOK:
		return nil, "", fmt.Errorf("HTTP %d: the device doesn't take this request. Look for another path in the device's own documentation", s)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	switch {
	case err != nil:
		return nil, "", fmt.Errorf("the answer is not complete: %w", devicetls.Error(err))
	case len(body) > maxAnswer:
		return nil, "", fmt.Errorf("the answer is larger than %d MB, %s. Look for a path that gives less", maxAnswer>>20, devicejson.TheMost)
	}
	var answer exact
	if err := devicejson.Read(ctx, body, &answer); errors.Is(err, devicejson.ErrForm) {
		return nil, "", errors.New("the answer isn't JSON, and the relay reads nothing else. Many devices show a page for people at such a path")
	} else if err != nil {
		return nil, "", err
	}
	return guard.Unknown(answer.any), note, nil
}

// exact is any JSON, with each number as the device wrote it. A serial number can have more digits than a float64.
type exact struct{ any }

func (e *exact) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(&e.any)
}

// pause is how long the relay leaves a busy device alone.
func pause(after string) time.Duration {
	n, err := strconv.Atoi(after)
	if err != nil {
		n = 60
	}
	return time.Duration(min(max(n, 60), 3600)) * time.Second
}

func (c *Client) failed(err error) error { return fmt.Errorf("API device %s: %w", c.name, err) }

// Reach asks for the first page, without the key, so nobody signs in for that. Every answer means that the device is there.
func (c *Client) Reach(ctx context.Context) (string, error) {
	if c.unusable != nil {
		return "", c.unusable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+c.host+"/", nil)
	if err != nil {
		return "", c.failed(errGate)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return "", c.failed(devicetls.Error(err, errGate, errPublic))
	}
	devicetls.Saw(ctx, res.TLS)
	note := ""
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 && hasReader(res.TLS.PeerCertificates[0]) {
		note = readerNote
	}
	return note, res.Body.Close()
}

// fields are the names at the top of an answer, or of the first entry in a list.
func fields(answer any) []string {
	if list, ok := answer.([]any); ok && len(list) > 0 {
		answer = list[0]
	}
	object, _ := answer.(map[string]any)
	names := slices.Sorted(maps.Keys(object))
	names = names[:min(len(names), 20)]
	for i, name := range names {
		if len(name) > 100 {
			names[i] = strings.ToValidUTF8(name[:100], "") + "..."
		}
	}
	return names
}
