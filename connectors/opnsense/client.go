// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package opnsense reads OPNsense firewalls through their API.
package opnsense

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
)

const (
	base = "/api/"
	// maxAnswer is the most the relay reads from the firewall for one request.
	maxAnswer = 32 << 20
	// maxVersion is the same for the version. That answer is short, and with a Besfort server the relay asks
	// for it once a minute.
	maxVersion = 1 << 20
)

// The addresses the relay may read. The rights for them allow more than reading, so nothing else than these
// is ever sent.
const (
	systemPath    = "diagnostics/system/system_information"
	gatewaysPath  = "routes/gateway/status"
	networksPath  = "interfaces/overview/interfaces_info"
	rulesPath     = "firewall/filter/search_rule"
	forwardsPath  = "firewall/d_nat/search_rule"
	aliasesPath   = "firewall/alias/search_item"
	ipsecPath     = "ipsec/sessions/search_phase1"
	openvpnPath   = "openvpn/service/search_sessions"
	wireguardPath = "wireguard/service/show"
)

// readPaths says what may follow the ? in each of them, and which right in OPNsense it needs.
var readPaths = map[string]struct{ query, right string }{
	systemPath:    {"", `"Lobby: Dashboard"`},
	gatewaysPath:  {"", `"System: Gateways"`},
	networksPath:  {"", `"Status: Interfaces"`},
	rulesPath:     {"show_all=1", `"Firewall: Rules", called "Firewall: Rules [new]" before 26.7.11`}, // the counters come only with show_all
	forwardsPath:  {"", `"Firewall: NAT: Destination NAT"`},
	aliasesPath:   {"", `"Firewall: Aliases"`},
	ipsecPath:     {"", `"Status: IPsec"`},
	openvpnPath:   {"", `"Status: OpenVPN"`},
	wireguardPath: {"", `"VPN: WireGuard: Status"`},
}

// ErrNotReadOnly means that something else than reading was about to be sent to the firewall.
var ErrNotReadOnly = errors.New("OPNsense: only reading a fixed list of addresses is allowed (read-only connector)")

// ErrIncomplete means that the firewall sent less than a whole answer.
var ErrIncomplete = errors.New("the answer is not complete")

// onlyReads is the form of an address that reads. In OPNsense the last part says what is done.
var onlyReads = regexp.MustCompile(`^[a-z0-9_]+(/[a-z0-9_]+)?/(get|show|status|search|searchroute|search_[a-z0-9_]+|system_information|interfaces_info)$`)

// gate refuses every request that is not on the list or has another form, before anything is sent.
type gate struct {
	host string
	next http.RoundTripper
}

func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	path, ok := strings.CutPrefix(r.URL.Path, base)
	allowed, known := readPaths[path]
	if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.Body != nil || r.URL.Host != g.host || r.URL.RawPath != "" ||
		r.URL.Opaque != "" || r.URL.ForceQuery || r.Host != "" && r.Host != g.host || // these change what goes out, too
		!ok || !known || !onlyReads.MatchString(path) || r.URL.RawQuery != allowed.query {
		return nil, ErrNotReadOnly
	}
	return g.next.RoundTrip(r)
}

// DeviceConfig describes one firewall.
type DeviceConfig struct {
	Name, URL string
	// Key and Secret are the two parts of an API key.
	Key, Secret string
	// PinSHA256 or CAFile says which certificate is the right one.
	PinSHA256, CAFile string
	Timeout           time.Duration
}

// Client talks to one firewall.
type Client struct {
	name, host, key, secret string
	http                    *http.Client
	pinned                  bool            // the relay knows the device by its fingerprint
	unusable                error           // why nothing can be asked
	possible                checks.Possible // see Connector.Proposes
}

// Unusable is a firewall that can't be asked, for example because its secret is missing. It stays in
// the list of devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{name: cfg.Name, host: devicetls.Host(cfg.URL), unusable: why}
}

// NewClient checks the config and builds a client. It does not contact the firewall.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("OPNsense: device needs a name")
	}
	host := devicetls.Host(cfg.URL)
	if host == "" {
		return nil, fmt.Errorf("OPNsense %s: url must be just https://host or https://host:port, with a port from 1 to 65535", cfg.Name)
	}
	for what, part := range map[string]string{"user must be the key of the API key": cfg.Key, "the stored credential must be the secret of the API key": cfg.Secret} {
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r <= ' ' || r > '~' || r == ':' || r == '=' }) {
			return nil, fmt.Errorf("OPNsense %s: %s and nothing else, without \"key=\" or \"secret=\"", cfg.Name, what)
		}
	}
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("OPNsense %s: %w", cfg.Name, err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	guard.Own(cfg.Key) // half of what somebody needs to sign in. The secret is known to the guard from where it is stored
	return &Client{
		name: cfg.Name, host: host, key: cfg.Key, secret: cfg.Secret,
		pinned: tlsCfg.InsecureSkipVerify,
		http: &http.Client{
			Timeout: cfg.Timeout,
			Transport: gate{host: host, next: &http.Transport{
				Proxy:               nil, // the key goes to the firewall and to nobody else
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

// get reads one address. Errors never quote the firewall.
func (c *Client) get(ctx context.Context, path string, into any) error {
	u := url.URL{Scheme: "https", Host: c.host, Path: base + path, RawQuery: readPaths[path].query}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(c.key, c.secret)
	res, err := c.http.Do(req)
	if err != nil {
		return c.failed(path, devicetls.Error(err, ErrNotReadOnly))
	}
	defer res.Body.Close()
	devicetls.Saw(req.Context(), res.TLS)
	most := maxAnswer
	if path == systemPath {
		most = maxVersion
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(most)+1))
	switch {
	case err != nil:
		return c.failed(path, fmt.Errorf("%w: %w", ErrIncomplete, devicetls.Error(err)))
	case len(body) > most:
		return c.failed(path, fmt.Errorf("%w: it is larger than %d MB, the most the relay reads", ErrIncomplete, most>>20))
	case res.StatusCode != http.StatusOK:
		return c.failed(path, fmt.Errorf("HTTP %d%s", res.StatusCode, hint(res.StatusCode, readPaths[path].right)))
	}
	switch err := devicejson.Read(ctx, body, into); {
	case err == nil:
		return nil
	case errors.Is(err, devicejson.ErrForm):
		return c.failed(path, fmt.Errorf("%w or not in the form OPNsense uses", ErrIncomplete))
	case errors.Is(err, devicejson.ErrBusy):
		return c.failed(path, err)
	default:
		return c.failed(path, fmt.Errorf("%w: %w", ErrIncomplete, err))
	}
}

func (c *Client) failed(path string, err error) error {
	return fmt.Errorf("OPNsense %s: GET %s: %w", c.name, base+path, err)
}

func hint(status int, right string) string {
	switch status {
	case http.StatusUnauthorized:
		return ": the key was refused; check the key and the secret, and whether the user is switched off or has expired, or make a new API key on the firewall's own page"
	case http.StatusForbidden: // OPNsense also says this for an address that the group does not allow
		return ": the user of the key needs the right " + right + "; if the user has that right, look whether Source Networks of its group leaves out the address of the relay"
	case http.StatusNotFound:
		return ": this version of OPNsense does not know the address; update it under System: Firmware on its own page, and check that url is the address of this firewall"
	case http.StatusTooManyRequests:
		return ": the firewall was asked too often; try again in a few minutes"
	}
	switch {
	case status >= 500:
		return ": the firewall has a problem of its own; try again in a minute, and check the firewall if it happens again"
	case status >= 300 && status < 400:
		return ": the answer leads to another page; check that url is the address and the port of the firewall's web page"
	}
	return ": the firewall does not answer this request as expected; check that url is the address of this OPNsense, and that it is up to date"
}

// insteadKey is for lists that take the place of the firewall's own, by their path, to see what would be.
type insteadKey struct{}

// partialKey marks a read_settings list request that may return a partial list with anysetting.Partial.
type partialKey struct{}

// list reads a whole list. OPNsense cuts one after 9,999 entries and only its total says so.
func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var answer struct {
		Total *int        `json:"total"`
		Rows  *[]entry[T] `json:"rows"`
	}
	if with, _ := ctx.Value(insteadKey{}).(map[string][]byte); with[path] != nil {
		if err := json.Unmarshal(with[path], &answer); err != nil {
			return nil, c.failed(path, ErrIncomplete)
		}
	} else if err := c.get(ctx, path, &answer); err != nil {
		return nil, err
	}
	partial := false
	switch {
	case answer.Total == nil || answer.Rows == nil:
		return nil, c.failed(path, fmt.Errorf("%w: it has no list", ErrIncomplete))
	case *answer.Total != len(*answer.Rows):
		if ctx.Value(partialKey{}) != nil && *answer.Total > len(*answer.Rows) {
			partial = true
		} else {
			return nil, c.failed(path, fmt.Errorf("%w: %d of %d entries", ErrIncomplete, len(*answer.Rows), *answer.Total))
		}
	}
	rows := make([]T, len(*answer.Rows))
	for i, r := range *answer.Rows {
		if r.missing != "" {
			return nil, c.failed(path, fmt.Errorf("%w: entry %d comes without %q, so this OPNsense writes the list in another way than the relay knows", ErrIncomplete, i+1, r.missing))
		}
		rows[i] = r.row
	}
	if partial {
		return rows, anysetting.Partial{Of: *answer.Total}
	}
	return rows, nil
}

// entry is one of a list, and the first field that OPNsense always sends and that isn't there.
type entry[T any] struct {
	row     T
	missing string
}

// sent are the fields that an entry came with.
type sent map[string]json.RawMessage

// lacking is an entry that knows which fields OPNsense always sends. Without this, a field with a new name after an
// update would read like an empty one: a rule for one port would be a rule for all of them.
type lacking interface{ lacks(sent) string }

func (e *entry[T]) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &e.row); err != nil {
		return err
	}
	row, ok := any(&e.row).(lacking)
	if !ok {
		return nil
	}
	var has sent
	if err := json.Unmarshal(b, &has); err != nil {
		return err
	}
	e.missing = row.lacks(has)
	return nil
}

// without is the first of these fields that isn't there.
func (s sent) without(names ...string) string {
	for _, name := range names {
		if _, there := s[name]; !there {
			return name
		}
	}
	return ""
}

// empty is the first of these fields that isn't there or is null.
func (s sent) empty(names ...string) string {
	for _, name := range names {
		if v, there := s[name]; !there || string(v) == "null" {
			return name
		}
	}
	return ""
}

// flag is yes or no. OPNsense writes it as "1" and "0", and in some lists as true, false or nothing.
type flag bool

func (f *flag) UnmarshalJSON(b []byte) error {
	switch strings.Trim(string(b), `"`) {
	case "1", "true":
		*f = true
	case "0", "false", "", "null":
		*f = false
	default:
		return errors.New("neither yes nor no")
	}
	return nil
}

// text is a string that OPNsense sometimes writes as a number, or as null.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, (*string)(t))
	}
	switch s := string(b); {
	case s == "null", s == "false", s == "[]":
		*t = ""
	case strings.ContainsAny(s[:1], "-0123456789"):
		*t = text(s)
	default:
		return errors.New("neither a text nor a number")
	}
	return nil
}
