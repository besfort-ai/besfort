// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package fortigate is the read-only FortiGate connector. It talks to the
// FortiOS REST API with a read-only API admin token and only ever sends GET
// requests: a guard in the HTTP transport refuses every other method.
package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"regexp"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/versions"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// ErrIncomplete says that a part of a device's answer is missing. What is left
// can look like a short list, so none of it is used.
var ErrIncomplete = errors.New("the answer is not complete")

// maxResponseBytes caps what the relay reads from a FortiGate in one call.
const maxResponseBytes = 32 << 20

// DeviceConfig says how to reach one FortiGate.
type DeviceConfig struct {
	// Name is the device's name in the relay, used by the AI client.
	Name string
	// URL is the base URL, such as https://192.168.1.99 or https://fw.example.lan:8443.
	URL string
	// VDOM is the virtual domain to read. Empty means the token's default.
	VDOM string
	// Token is the REST API admin token. It never leaves the relay.
	Token string
	// CAFile is a PEM file with the CA that signed the FortiGate's certificate.
	CAFile string
	// PinSHA256 is the SHA-256 of the FortiGate's certificate (DER), hex.
	// When set, the certificate must match it exactly; no CA is consulted.
	PinSHA256 string
	// Timeout per request. Zero means 20 seconds.
	Timeout time.Duration
	// Hide keeps users, e-mail addresses and public IP addresses in the relay, and comments too.
	Hide bool
}

// Client is a read-only FortiOS REST API client.
type Client struct {
	name  string
	base  *url.URL
	vdom  string
	hide  *sdk.Hide // nil when everything may leave the relay
	token string
	http  *http.Client
	now   func() time.Time

	pinned bool // the relay knows the device by its fingerprint

	backup map[string][]byte // the answers of a backup file, in place of a device
	unread map[string]error  // what the backup file doesn't tell
	admins *Admins           // of a backup file

	unusable error // why nothing can be asked

	mu       sync.Mutex
	version  string // of FortiOS, from the last answer
	key      keyState
	checking *statusCheck // the one under way
	goesOn   bool         // a question that somebody stopped waits for its answer
}

// ErrNotReadOnly is returned when anything tries a request that is not GET.
var ErrNotReadOnly = errors.New("FortiGate: only GET requests are allowed (read-only connector)")

// pathRE is the form of every address that the relay reads.
var pathRE = regexp.MustCompile(`^/api/v2/(cmdb|monitor)(/[A-Za-z0-9+_-]+(\.[A-Za-z0-9+_-]+)*)+$`)

// readOnlyTransport refuses every request that could change the device.
type readOnlyTransport struct{ next http.RoundTripper }

func (t readOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || !pathRE.MatchString(r.URL.Path) || r.URL.RawPath != "" {
		return nil, ErrNotReadOnly
	}
	return t.next.RoundTrip(r)
}

// NewClient checks the config and builds a client.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("FortiGate: device needs a name")
	}
	u, err := cfg.address()
	if err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("FortiGate %s: no API token", cfg.Name)
	}
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("FortiGate %s: %w", cfg.Name, err)
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	tr := &http.Transport{
		// The FortiGate is on the local network: never send its traffic through a proxy.
		Proxy:                 nil,
		DialContext:           devicetls.Dial(timeout),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &Client{
		pinned: tlsCfg.InsecureSkipVerify,
		name:   cfg.Name,
		base:   u,
		vdom:   cfg.VDOM,
		hide:   cfg.hide(),
		token:  cfg.Token,
		now:    time.Now,
		http: &http.Client{
			Transport: readOnlyTransport{next: tr},
			Timeout:   timeout,
			// Never follow redirects: a redirect could carry the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Name is the device's name in the relay.
func (c *Client) Name() string { return c.name }

// Unusable is a FortiGate that can't be asked, for example because its token is missing. It stays
// in the list of devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	base, err := cfg.address()
	if err != nil {
		base = &url.URL{} // the list shows no address that is not a right one
	}
	return &Client{name: cfg.Name, base: base, vdom: cfg.VDOM, hide: cfg.hide(), unusable: why}
}

// hide names the fields for people in the answers of this connector.
func (cfg DeviceConfig) hide() *sdk.Hide {
	if !cfg.Hide {
		return nil
	}
	return &sdk.Hide{Users: []string{"users"}, Comments: []string{"comment", "description"}}
}

// address reads the URL. It takes nothing else than https://host[:port].
func (cfg DeviceConfig) address() (*url.URL, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil { // the error of Go says it in words that only developers know
		return nil, fmt.Errorf("FortiGate %s: the url can't be read; it must be just https://host[:port], for example https://192.0.2.1:8443", cfg.Name)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("FortiGate %s: url must start with https://", cfg.Name)
	}
	if !devicetls.Usable(u) || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("FortiGate %s: url must be just https://host[:port], without anything behind it such as /login, and with a port from 1 to 65535 when there is one", cfg.Name)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// envelope is the common wrapper of FortiOS REST API answers.
type envelope struct {
	Status     string          `json:"status"`
	HTTPStatus int             `json:"http_status"`
	Results    json.RawMessage `json:"results"`
	Serial     string          `json:"serial"`
	Version    versions.Text   `json:"version"`
	Build      int             `json:"build"`
	VDOM       string          `json:"vdom"`
	// Size is how many entries the FortiGate has. Not every answer has it.
	Size maybeInt `json:"size"`
	// LimitReached is true when the FortiGate has as many entries as its model or
	// license allows. That alone says nothing about this list, see complete.
	LimitReached any `json:"limit_reached"`
}

// APIError is a FortiOS answer that is not a success.
type APIError struct {
	Device string
	Path   string
	Status int
}

func (e *APIError) Error() string {
	hint := ""
	switch e.Status {
	case http.StatusUnauthorized:
		hint = ": token refused; check on the FortiGate that the API admin is enabled, that the relay has the newest token of this admin, and that its trusted hosts hold the address of the relay's computer, then restart the relay; if the FortiGate was just starting, the key can be right: then only restart the relay once it is up; by itself the relay tries a refused key at most once more, after 5 minutes, because the FortiGate would block its address"
	case http.StatusForbidden:
		hint = ": permission denied; the API admin's profile needs read access to this area, see the table in docs/fortigate-setup.md, and for read_settings the one in docs/any-setting.md"
	case http.StatusNotFound, http.StatusBadRequest:
		hint = ": not found on this FortiOS version or VDOM; check vdom in the settings, and on the FortiGate's own page whether it has this function or needs an update"
	case http.StatusFailedDependency:
		hint = ": the FortiGate does not know this VDOM; check vdom in the settings"
	case http.StatusTooManyRequests:
		hint = ": the FortiGate blocks the relay's address for a while; it does that after a key was refused a few times, longer each time, and also after too many requests; wait a few minutes, then run \"besfort check\" to see whether the key is right"
	default:
		switch {
		case e.Status >= 500:
			hint = ": the FortiGate has a problem of its own; try again in a minute, and check the FortiGate if it happens again"
		case e.Status >= 300 && e.Status < 400:
			hint = ": the answer leads to another page; check that the address and the port are those of the FortiGate's admin page"
		default:
			hint = ": the FortiGate does not answer this request as expected; check that the address and the port are those of its admin page, and that its FortiOS is up to date"
		}
	}
	return fmt.Sprintf("FortiGate %s: GET %s returned HTTP %d%s", e.Device, e.Path, e.Status, hint)
}

// jsonError says what is wrong with an answer without quoting it: Go's own
// errors hold numbers and characters from the device.
func jsonError(err error) error {
	var wrong *json.UnmarshalTypeError
	switch {
	case errors.As(err, &wrong):
		want := "text"
		switch wrong.Type.Kind() {
		case reflect.Int, reflect.Int64:
			want = "a whole number in the usual range"
		case reflect.Slice:
			want = "a list"
		case reflect.Struct:
			want = "an object"
		}
		if wrong.Field == "" {
			return fmt.Errorf("expected %s", want)
		}
		return fmt.Errorf("field %q: expected %s", wrong.Field, want)
	case errors.Is(err, errNotNumber):
		return errNotNumber
	}
	return errors.New("not valid JSON")
}

// get calls one API path and decodes the envelope. results receives the
// "results" member when non-nil.
func (c *Client) get(ctx context.Context, path string, results any) (*envelope, error) {
	return c.getAbout(ctx, path, "", results)
}

// insteadKey is for lists that take the place of the device's own, by their path, to see what would be.
type insteadKey struct{}

// getAbout is get with a question about one destination, for the paths that take one. No error names it.
func (c *Client) getAbout(ctx context.Context, path, destination string, results any) (_ *envelope, err error) {
	if c.backup != nil {
		if err := c.unread[path]; err != nil {
			return nil, err
		}
		body, status := c.fromBackup(path)
		return c.decode(ctx, &try{}, path, status, body, results)
	}
	if err := ctx.Err(); err != nil { // so that a stopped question doesn't count as a try
		return nil, fmt.Errorf("FortiGate %s: GET %s: %w", c.name, path, devicetls.Error(err, ErrNotReadOnly))
	}
	if with, _ := ctx.Value(insteadKey{}).(map[string][]byte); with[path] != nil {
		return &envelope{VDOM: c.vdom}, json.Unmarshal(with[path], results)
	}
	t, err := c.holdBack()
	if err != nil {
		return nil, err
	}
	var a reply
	defer func() { c.ended(t, err, a.whole) }()
	if a = c.ask(ctx, t, path, destination); a.crash != nil {
		panic(a.crash) // as if it had happened here
	}
	if a.err != nil {
		return nil, a.err
	}
	if len(a.body) > devicejson.Large {
		if err := sdk.Room(ctx); err != nil {
			t.settled = true // the FortiGate is not the reason
			return nil, fmt.Errorf("FortiGate %s: GET %s: the relay was busy with other large answers: %w", c.name, path, err)
		}
	}
	return c.decode(ctx, t, path, a.status, a.body, results)
}

// reply is what came back for one question.
type reply struct {
	status int
	body   []byte
	whole  bool // the FortiGate said all that matters, also when err is set
	err    error
	crash  *crash.Error
}

// ask sends one question and waits for its answer, or for the end of ctx. Whoever stops is free at once.
// The question itself goes on when the key is on its way already, because a late answer still
// shows that the key is right. Only one does that at a time, the others end.
func (c *Client) ask(ctx context.Context, t *try, path, destination string) reply {
	free, giveUp := context.WithCancel(context.WithoutCancel(ctx))
	came := make(chan reply, 1)
	go func() {
		var a reply
		defer func() {
			if v := recover(); v != nil { // nobody else would catch it here
				a = reply{crash: &crash.Error{Place: crash.Where(v)}}
			}
			giveUp()
			came <- a
		}()
		a = c.send(free, t, path, destination)
	}()
	select {
	case a := <-came:
		return a
	case <-ctx.Done():
		select {
		case a := <-came: // in the same moment
			return a
		default:
		}
	}
	stopped := reply{err: fmt.Errorf("FortiGate %s: GET %s: %w", c.name, path, devicetls.Error(ctx.Err(), ErrNotReadOnly))}
	c.mu.Lock()
	if t.sent.Load() && !c.goesOn {
		c.goesOn, t.late = true, came
	}
	c.mu.Unlock()
	if t.late != nil {
		return stopped
	}
	giveUp()
	if a := <-came; a.whole || a.crash != nil { // it was faster
		return a
	}
	return stopped // and now it is clear whether the key went out
}

// send is one request and the reading of its answer.
func (c *Client) send(ctx context.Context, t *try, path, destination string) (a reply) {
	u := *c.base
	u.Path = path
	query := url.Values{}
	if destination != "" {
		query.Set("destination", destination)
	}
	if c.vdom != "" {
		query.Set("vdom", c.vdom)
	}
	if fields := onlyFields[path]; fields != "" {
		query.Set("format", fields)
	}
	if ctx.Value(describeKey{}) != nil {
		query.Set("action", "schema")
	}
	u.RawQuery = query.Encode()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { t.sent.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return reply{err: err}
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	began := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		if broken := (*net.OpError)(nil); errors.As(err, &broken) && broken.Op == "remote error" {
			t.sent.Store(false) // it refused the connection, so nobody there read the key
		}
		return reply{err: fmt.Errorf("FortiGate %s: GET %s: %w", c.name, path, devicetls.Error(err, ErrNotReadOnly))}
	}
	defer resp.Body.Close()
	devicetls.Saw(req.Context(), resp.TLS)
	a.status = resp.StatusCode
	if a.status != http.StatusOK { // it says enough, also when the rest never comes
		a.whole = true
		return a
	}
	a.body, err = io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	// A device that notices how the relay hangs up can still end half an answer in good order.
	if err == nil && c.http.Timeout > 0 && time.Since(began) >= c.http.Timeout && !json.Valid(a.body) {
		err = context.DeadlineExceeded
	}
	if err != nil {
		a.err = fmt.Errorf("FortiGate %s: GET %s: %w: %w", c.name, path, ErrIncomplete, devicetls.Error(err, ErrNotReadOnly))
		return a
	}
	if a.whole = true; len(a.body) > maxResponseBytes {
		a.err = fmt.Errorf("FortiGate %s: GET %s: %w: it is larger than %d MB, the most the relay reads", c.name, path, ErrIncomplete, maxResponseBytes>>20)
	}
	return a
}

// open reads the outside of an answer. An APIError means that the FortiGate refused the question.
func (c *Client) open(path string, status int, body []byte) (*envelope, error) {
	if status != http.StatusOK {
		return nil, &APIError{Device: c.name, Path: path, Status: status}
	}
	if c.backup == nil { // a backup file has its own limits
		if err := devicejson.TooMany(body); err != nil {
			return nil, fmt.Errorf("FortiGate %s: GET %s: %w: %w", c.name, path, ErrIncomplete, err)
		}
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		if err.Error() == "unexpected end of JSON input" { // Go has no type for this one
			return nil, fmt.Errorf("FortiGate %s: GET %s: %w: it ends in the middle; try again", c.name, path, ErrIncomplete)
		}
		return nil, fmt.Errorf("FortiGate %s: GET %s: answer is not FortiOS JSON: %w; check that the address and the port are those of the FortiGate's admin page", c.name, path, jsonError(err))
	}
	if env.Status != "" && env.Status != "success" {
		st := env.HTTPStatus
		if st == 0 {
			st = status
		}
		return nil, &APIError{Device: c.name, Path: path, Status: st}
	}
	return &env, nil
}

// decode reads the answer to one question.
func (c *Client) decode(ctx context.Context, t *try, path string, status int, body []byte, results any) (*envelope, error) {
	env, err := c.open(path, status, body)
	if refused := (*APIError)(nil); errors.As(err, &refused) {
		return nil, c.failed(t, refused)
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.key.accepted()
	t.settled = true
	c.version = string(env.Version)
	c.mu.Unlock()
	if Limited(body) {
		return nil, &RightError{Device: c.name, Path: path}
	}
	if results != nil {
		if len(env.Results) == 0 || string(env.Results) == "null" {
			return nil, fmt.Errorf("FortiGate %s: GET %s: %w: it holds no results", c.name, path, ErrIncomplete)
		}
		wrong := json.Unmarshal(env.Results, results)
		n := 1 // one object
		list := reflect.ValueOf(results).Elem()
		if list.Kind() == reflect.Slice {
			n = list.Len()
		}
		allowPartial := ctx.Value(partialKey{}) != nil && wrong == nil && list.Kind() == reflect.Slice && env.Size.n != nil && *env.Size.n > int64(n)
		if !allowPartial && (wrong == nil || list.Kind() != reflect.Slice) {
			if err := env.complete(path, n); err != nil {
				return nil, fmt.Errorf("FortiGate %s: GET %s: %w: %w", c.name, path, ErrIncomplete, err)
			}
		}
		if wrong != nil {
			return nil, fmt.Errorf("FortiGate %s: GET %s: unexpected results: %w; please open an issue and name the FortiOS version", c.name, path, jsonError(wrong))
		}
	}
	// FortiOS ignores a parameter it doesn't know and answers as if all was well. The interfaces,
	// the status and the password policy belong to the whole device, so their answers don't have to name this VDOM.
	if c.vdom != "" && env.VDOM != c.vdom && path != PathInterfaces && path != PathSystemStatus && path != PathAdminRules {
		return nil, fmt.Errorf("FortiGate %s: GET %s: the FortiGate did not answer for the VDOM in the settings; check vdom there, also capital and small letters", c.name, path)
	}
	return env, nil
}

// complete checks that the n entries that came are all the FortiGate has.
func (e *envelope) complete(path string, n int) error {
	full := e.LimitReached != nil && e.LimitReached != false // anything but a clear no is a yes
	switch size := e.Size.n; {
	case size == nil && full:
		return errors.New("the FortiGate says that it reached its limit, but not how many entries it has")
	case size == nil || *size <= int64(n):
		return nil
	case path == PathInterfaces && !full:
		return nil // interfaces belong to the whole device, so the number can hold those of other VDOMs
	default:
		return fmt.Errorf("the FortiGate has %d entries and sent %d", *size, n)
	}
}
