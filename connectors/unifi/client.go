// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package unifi reads the UniFi Network application of a console, through the API that Ubiquiti describes for
// it. It asks the console in the own network and never Ubiquiti's cloud.
package unifi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	base = "/proxy/network/integration/v1/"
	// maxAnswer is the most the relay reads from the console for one request, a page with 200 entries. maxRead is the
	// most for one call of a tool, with all pages of all sites.
	maxAnswer = 4 << 20
	maxRead   = 32 << 20
	// perPage is the most the console sends at once.
	perPage = "200"
)

// The addresses the relay may read. The details of a single WiFi are not here, because they have its password.
var (
	readable = regexp.MustCompile(`^(?:info|sites(?:/` + idForm + `/(?:devices|clients|networks|wifi/broadcasts))?)$`)
	pageForm = regexp.MustCompile(`^limit=` + perPage + `&offset=[0-9]{1,6}$`)
	idOnly   = regexp.MustCompile(`^` + idForm + `$`)
)

const idForm = `[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}`

// ErrNotReadOnly means that something else than reading was about to be sent to the console.
var ErrNotReadOnly = errors.New("UniFi: only reading a fixed list of addresses is allowed (read-only connector)")

// ErrIncomplete means that the console sent less than a whole answer.
var ErrIncomplete = errors.New("the answer is not complete")

// gate refuses every request that is not on the list, before anything is sent.
type gate struct {
	host string
	next http.RoundTripper
}

func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	path, ok := strings.CutPrefix(r.URL.Path, base)
	query := path == "info" && r.URL.RawQuery == "" || path != "info" && pageForm.MatchString(r.URL.RawQuery)
	if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.Body != nil || r.URL.Host != g.host || r.URL.RawPath != "" ||
		r.URL.Opaque != "" || r.URL.ForceQuery || r.Host != "" && r.Host != g.host || // these change what goes out, too
		!ok || !readable.MatchString(path) || !query {
		return nil, ErrNotReadOnly
	}
	return g.next.RoundTrip(r)
}

// DeviceConfig describes one console.
type DeviceConfig struct {
	Name, URL, Key string
	// PinSHA256 or CAFile says which certificate is the right one.
	PinSHA256, CAFile string
	Timeout           time.Duration
	// Hide keeps the names of connected clients, e-mail addresses and public IP addresses in the relay.
	Hide bool
}

func (cfg DeviceConfig) hide() *sdk.Hide {
	if !cfg.Hide {
		return nil
	}
	return &sdk.Hide{} // a client's name has the same field as that of a switch, so person takes care of it
}

// Client talks to one console.
type Client struct {
	name, host, key string
	http            *http.Client
	pinned          bool      // the relay knows the device by its fingerprint
	unusable        error     // why nothing can be asked
	hide            *sdk.Hide // nil when everything may leave the relay
}

// Unusable is a console that can't be asked, for example because its key is missing. It stays in the list
// of devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{name: cfg.Name, host: devicetls.Host(cfg.URL), unusable: why, hide: cfg.hide()}
}

// NewClient checks the config and builds a client. It does not contact the console.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("UniFi: device needs a name")
	}
	host := devicetls.Host(cfg.URL)
	if host == "" {
		return nil, fmt.Errorf("UniFi %s: url must be just https://host or https://host:port, with a port from 1 to 65535", cfg.Name)
	}
	if strings.ContainsFunc(host, func(r rune) bool { return r > '~' }) { // some of these letters mean a plain one, and the name another computer
		return nil, fmt.Errorf("UniFi %s: url has letters that aren't in an address. Write such a name in the form that begins with xn--", cfg.Name)
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = strings.TrimSuffix(host, ":443")
		if inCloud(name) {
			return nil, errCloud(cfg.Name)
		}
	} else if inCloud(host) {
		return nil, errCloud(cfg.Name)
	}
	if cfg.Key == "" || strings.ContainsFunc(cfg.Key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, fmt.Errorf("UniFi %s: the stored credential must be the API key and nothing else, without a space or a line break: enter the key again", cfg.Name)
	}
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("UniFi %s: %w", cfg.Name, err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	return &Client{
		name: cfg.Name, host: host, key: cfg.Key,
		pinned: tlsCfg.InsecureSkipVerify, hide: cfg.hide(),
		http: &http.Client{
			Timeout: cfg.Timeout,
			Transport: gate{host: host, next: &http.Transport{
				Proxy:               nil, // the key goes to the console and to nobody else
				DialContext:         devicetls.Dial(cfg.Timeout),
				TLSClientConfig:     tlsCfg,
				TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConns:        4,
				IdleConnTimeout:     60 * time.Second,
				ForceAttemptHTTP2:   true,
			}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// inCloud reports whether this is an address of Ubiquiti and not one in the own network.
func inCloud(host string) bool {
	host = strings.ToLower(strings.TrimRight(host, "."))
	return host == "ui.com" || strings.HasSuffix(host, ".ui.com")
}

func errCloud(name string) error {
	return fmt.Errorf("UniFi %s: url must be the address of the console in your own network. The relay doesn't go through Ubiquiti's cloud", name)
}

// session is one call of a tool. It counts what the console sent for it, so that many pages or many sites don't become
// more than the relay has room for.
type session struct {
	*Client
	read, entries int
	whole         bool // the question is about all sites, and nobody can ask it for one
}

// less says what somebody can do when a console has too much for one answer.
func (c *session) less() string {
	if c.whole {
		return ""
	}
	return ". With several sites, ask for one"
}

// get reads one address. Errors never quote the console.
func (c *session) get(ctx context.Context, path, query string, into any) error {
	u := url.URL{Scheme: "https", Host: c.host, Path: base + path, RawQuery: query}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-KEY", c.key)
	res, err := c.http.Do(req)
	if err != nil {
		return c.failed(path, devicetls.Error(err, ErrNotReadOnly))
	}
	defer res.Body.Close()
	devicetls.Saw(req.Context(), res.TLS)
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	switch {
	case err != nil:
		return c.failed(path, fmt.Errorf("%w: %w", ErrIncomplete, devicetls.Error(err)))
	case len(body) > maxAnswer:
		return c.failed(path, fmt.Errorf("%w: it is larger than %d MB, %s", ErrIncomplete, maxAnswer>>20, devicejson.TheMost))
	case res.StatusCode != http.StatusOK:
		return c.failed(path, fmt.Errorf("HTTP %d%s", res.StatusCode, hint(res.StatusCode)))
	}
	if c.read += len(body); c.read > maxRead {
		return c.failed(path, fmt.Errorf("%w: all of it is larger than %d MB, %s%s", ErrIncomplete, maxRead>>20, devicejson.TheMost, c.less()))
	}
	if c.read > devicejson.Large { // many small parts are a large answer, too
		if err := sdk.Room(ctx); err != nil {
			return c.failed(path, fmt.Errorf("%w: %w", devicejson.ErrBusy, err))
		}
	}
	switch err := devicejson.Read(ctx, body, into); {
	case err == nil:
		return nil
	case errors.Is(err, devicejson.ErrForm):
		return c.failed(path, fmt.Errorf("%w or not in the form UniFi uses", ErrIncomplete))
	case errors.Is(err, devicejson.ErrBusy):
		return c.failed(path, err)
	default:
		return c.failed(path, fmt.Errorf("%w: %w", ErrIncomplete, err))
	}
}

// failed names the address without the ids in it, which say nothing to a person.
func (c *Client) failed(path string, err error) error {
	if parts := strings.SplitN(path, "/", 3); len(parts) == 3 {
		path = parts[2]
	}
	return fmt.Errorf("UniFi %s: GET %s: %w", c.name, path, err)
}

func hint(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return ": the key was refused; check whether it is still there and has not expired, or make a new key in UniFi Network"
	case http.StatusForbidden:
		return ": the admin who made the key may not see this; make a new key as an admin who may"
	case http.StatusNotFound:
		return ": the console doesn't know the address; the relay needs UniFi Network " + oldest + " or newer, so update it on the console's own page"
	case http.StatusTooManyRequests:
		return ": the console was asked too often; try again in a few minutes"
	}
	switch {
	case status >= 500:
		return ": the console has a problem of its own; try again in a minute, and check the console if it happens again"
	case status >= 300 && status < 400:
		return ": the answer leads to another page; check that url is the address and the port of the console"
	}
	return ": the console does not answer this request as expected; check that url is the address of the console, and that UniFi Network is up to date"
}

// entry is one thing in a list. ID is empty when something is missing that every one of them has.
type entry interface{ id() string }

// errMoved means that a list became another one while the relay read it.
var errMoved = fmt.Errorf("%w: the list changed while the relay read it. Ask again", ErrIncomplete)

// list reads a whole list. When it changes in the meantime, the relay reads it once more from the start.
func list[T entry](ctx context.Context, c *session, path string) ([]T, error) {
	before := c.entries
	all, err := pages[T](ctx, c, path)
	if errors.Is(err, errMoved) {
		c.entries = before
		all, err = pages[T](ctx, c, path)
	}
	return all, err
}

// pages reads a list page by page. Each further page begins with the last entry of the one before: when it isn't
// there, something has moved, also when the number of entries is still the same.
func pages[T entry](ctx context.Context, c *session, path string) ([]T, error) {
	all, seen, total := []T(nil), map[string]bool{}, -1
	for offset := 0; ; {
		var page struct {
			Offset *int `json:"offset"`
			Total  *int `json:"totalCount"`
			Data   *[]T `json:"data"`
		}
		from := max(offset-1, 0)
		if err := c.get(ctx, path, "limit="+perPage+"&offset="+fmt.Sprint(from), &page); err != nil {
			return nil, err
		}
		if page.Data == nil || page.Total == nil || page.Offset == nil || *page.Offset != from {
			return nil, c.failed(path, fmt.Errorf("%w: it has no list", ErrIncomplete))
		}
		rows := *page.Data
		if slices.ContainsFunc(rows, func(e T) bool { return e.id() == "" }) {
			return nil, c.failed(path, fmt.Errorf("%w: an entry lacks something", ErrIncomplete))
		}
		if offset > 0 {
			if *page.Total != total || len(rows) == 0 || rows[0].id() != all[offset-1].id() {
				return nil, c.failed(path, errMoved)
			}
			rows = rows[1:]
		}
		total = *page.Total
		c.entries += len(rows)
		for _, e := range rows {
			if seen[e.id()] { // it moved to a later place
				return nil, c.failed(path, errMoved)
			}
			seen[e.id()] = true
		}
		all = append(all, rows...)
		offset = len(all)
		switch {
		case total-offset > devicejson.MostEntries-c.entries:
			return nil, c.failed(path, fmt.Errorf("%w: there are more than %d entries, %s%s", ErrIncomplete, devicejson.MostEntries, devicejson.TheMost, c.less()))
		case offset == total:
			return all, nil
		case len(rows) == 0 || offset > total:
			return nil, c.failed(path, fmt.Errorf("%w: %d of %d entries", ErrIncomplete, offset, total))
		}
	}
}
