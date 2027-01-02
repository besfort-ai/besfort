// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package fortigate changes the rules of a FortiGate. It has a client of its own, so that the part of the relay that reads
// can't write. The key for changes only sends the change, and everything is read with the key for reading.
package fortigate

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	reader "github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/devicetls"
)

const (
	maxAnswer = 32 << 20 // of all objects of a kind
	perAsk    = 15 * time.Second
)

// Config says how to reach the FortiGate.
type Config struct {
	Name, URL, VDOM, CAFile, PinSHA256 string
	// Read is the first key, the one that reads, and Change is another one that only sends the changes.
	Read, Change string
	// Known are the names of the interfaces, addresses, services or schedules that are there, read with the first key. The
	// kind is one of these words, without the s. Without it, a rule only takes a name that a rule has already.
	Known func(ctx context.Context, kind string) ([]string, error)
	// Inside is a hash for each of these names of what is behind it, read with the first key. A name that it can't look into
	// isn't in the answer.
	Inside func(ctx context.Context, kind string, names []string) (map[string]string, error)
	// Ways are how the relay reaches its server, one for each address. Without any, the person is told to look after it.
	Ways func(ctx context.Context) []Way
	// Reader makes a client that reads any table with the first key. Without it, no other setting can be looked at.
	Reader func() (*reader.Client, error)
	// AnySetting lets a change of such a table go out.
	AnySetting bool
	// Objects offers addresses, services and groups of them, too. Without it, only rules can be changed.
	Objects bool
}

// Client is a FortiGate whose rules may be changed.
type Client struct {
	name, vdom    string
	read, change  string // the keys
	base          *url.URL
	http          *http.Client
	known         func(ctx context.Context, kind string) ([]string, error)
	inside        func(ctx context.Context, kind string, names []string) (map[string]string, error)
	ways          func(ctx context.Context) []Way
	offersObjects bool
	reader        func() (*reader.Client, error)
	anySetting    bool

	mu   sync.Mutex
	open *reader.Client // nil until something is read, and after the line broke
	// refused says that the FortiGate didn't take the key for reading the last time.
	refused bool
}

var _ change.Device = (*Client)(nil)

// SameKey says whether two keys are one for the FortiGate. Blanks around a key don't reach it.
func SameKey(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(a)), []byte(strings.TrimSpace(b))) == 1
}

// New checks the config.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || !devicetls.Usable(u) || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("FortiGate %s: the url must be just https://host[:port]", cfg.Name)
	}
	if cfg.Name == "" || cfg.Read == "" || cfg.Change == "" || SameKey(cfg.Read, cfg.Change) {
		return nil, errors.New("FortiGate: a change needs the name, the key for reading and another key for changes")
	}
	if cfg.VDOM == "" { // nobody knows which rule 5 is meant
		return nil, fmt.Errorf("FortiGate %s: a change needs its VDOM. Without virtual domains it is root: put \"vdom\": \"root\" next to the name of this FortiGate in the config", cfg.Name)
	}
	tls, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("FortiGate %s: %w", cfg.Name, err)
	}
	return &Client{name: cfg.Name, vdom: cfg.VDOM, read: cfg.Read, change: cfg.Change, known: cfg.Known, inside: cfg.Inside, ways: cfg.Ways, offersObjects: cfg.Objects, reader: cfg.Reader, anySetting: cfg.AnySetting, base: &url.URL{Scheme: "https", Host: u.Host}, http: &http.Client{
		Timeout: perAsk,
		// No connection is used twice: on an old one, Go could send a request again by itself.
		Transport:     only{&http.Transport{DialContext: devicetls.Dial(perAsk), TLSClientConfig: tls, DisableKeepAlives: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name is the name of the device in the relay.
func (c *Client) Name() string { return c.name }

const noTraffic = "only the comment. No traffic changes"

// Table says what the relay can change here.
func (c *Client) Table() change.Table {
	if c.offersObjects {
		return table
	}
	return change.Table{change.RuleObject: table[change.RuleObject]}
}

// ask sends one request, about one object or without an ID about all of its kind. refused is true when the FortiGate answered and said no.
func (c *Client) ask(ctx context.Context, method, object, id string, more url.Values, body []byte, e *change.Exchange) (answer []byte, refused bool, err error) {
	u := *c.base
	q := url.Values{"vdom": {c.vdom}}
	maps.Copy(q, more)
	path, ok := paths[object]
	if change.IsSetting(object) {
		if path, ok = cmdb+object, true; id == object { // a page has no name of its own
			id = ""
		}
	}
	if more.Has(usesOf) {
		path = usagePath
	}
	if !ok {
		return nil, false, errOther
	}
	if u.Path, u.RawQuery = path, q.Encode(); id != "" {
		u.Path, u.RawPath = path+"/"+id, path+"/"+url.PathEscape(id)
	}
	e.Method, e.Path, e.Sent = method, u.RequestURI(), string(body)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	key := c.change
	if method == http.MethodGet {
		key = c.read
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	write := method != http.MethodGet
	res, err := c.http.Do(req)
	if errors.Is(err, errOther) { // nothing was sent
		return nil, false, errOther
	}
	if err != nil {
		return nil, false, fmt.Errorf("FortiGate %s: %w", c.name, change.Broken(err, write))
	}
	defer func() { _ = res.Body.Close() }()
	answer, err = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	e.Status, e.Answer = res.StatusCode, string(answer)
	said := &change.Told{Status: res.StatusCode, Advice: advice(res.StatusCode, write)}
	switch {
	case res.StatusCode >= 400 && res.StatusCode < 500, res.StatusCode == http.StatusInternalServerError && saysNo(answer):
		if write {
			return nil, true, fmt.Errorf("FortiGate %s: the FortiGate refused the change: %w", c.name, said)
		}
		return nil, true, fmt.Errorf("FortiGate %s: %w", c.name, said)
	case res.StatusCode != http.StatusOK && write:
		return nil, false, fmt.Errorf("FortiGate %s: HTTP %d: %s", c.name, res.StatusCode, change.Unknown)
	case res.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("FortiGate %s: %w", c.name, said)
	case err != nil:
		return nil, false, fmt.Errorf("FortiGate %s: %w", c.name, change.Broken(err, write))
	case len(answer) > maxAnswer && write:
		return nil, false, fmt.Errorf("FortiGate %s: the answer is too large, so %s", c.name, change.Unknown)
	case len(answer) > maxAnswer:
		return nil, false, fmt.Errorf("FortiGate %s: the answer is too large", c.name)
	case method == http.MethodGet && reader.Limited(answer): // half a list says nothing for sure about a change
		return nil, false, &reader.RightError{Device: c.name, Path: path}
	}
	return answer, false, nil
}

// advice says what a person can do after an answer without success.
func advice(status int, write bool) string {
	key, access, guide := "the key for reading", "read access", "docs/fortigate-setup.md"
	if write {
		key, access, guide = "the key for changes", "read and write access", "docs/change-rules.md"
	}
	switch {
	case status == http.StatusUnauthorized:
		return key + " was refused; on the FortiGate's own page, check that its API admin is enabled and trusts the address of the relay's computer, or make a new key there and store it in the relay"
	case status == http.StatusForbidden:
		return key + " may not do this; on the FortiGate's own page, give the profile of its API admin " + access + " to this area, see " + guide
	case status == http.StatusNotFound:
		return "the FortiGate doesn't know this; check on its own page that it is still there, and check vdom in the settings"
	case status == http.StatusFailedDependency:
		return "the FortiGate does not know this VDOM; check vdom in the settings"
	case status == http.StatusTooManyRequests:
		return "the FortiGate blocks the relay's address for a while; wait a few minutes before anybody tries again"
	case status < 300 && !write:
		return "the FortiGate does not answer this request as expected; check that the address and the port are those of its admin page, and that its FortiOS is up to date"
	case status >= 300 && status < 400:
		return "the answer leads to another page; check that the address and the port are those of the FortiGate's admin page"
	case status >= 400 && status < 500, write:
		return "the FortiGate did not take the request; check the values on its own page, and that its FortiOS is up to date"
	}
	return "the FortiGate has a problem of its own; try again in a minute, and check the FortiGate if it happens again"
}

// saysNo is true for an answer with HTTP 500 in which FortiOS itself says that it did not take the values. An error page of
// the web server is something else: then nobody knows.
func saysNo(answer []byte) bool {
	var a struct {
		Status string `json:"status"`
		Error  *int   `json:"error"`
		HTTP   int    `json:"http_status"`
	}
	return json.Unmarshal(answer, &a) == nil && a.Status == "error" && a.Error != nil && *a.Error != 0 && a.HTTP == http.StatusInternalServerError
}

// objects asks for one object, or without an ID for all of its kind, and says which version the FortiGate has.
func (c *Client) objects(ctx context.Context, object, id string) (all []map[string]any, version string, err error) {
	var more url.Values
	if id == "" && object != change.RuleObject {
		more = url.Values{withCount: {"1"}}
	}
	b, _, err := c.ask(ctx, http.MethodGet, object, id, more, nil, new(change.Exchange))
	if err != nil {
		return nil, "", err
	}
	var answer struct {
		VDOM    string           `json:"vdom"`
		Version string           `json:"version"`
		Results []map[string]any `json:"results"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&answer); err != nil {
		return nil, "", fmt.Errorf("FortiGate %s: the answer can't be read", c.name)
	}
	if id == "" && answer.VDOM == c.vdom && answer.Results != nil {
		for _, one := range answer.Results {
			if object != change.RuleObject {
				maps.DeleteFunc(one, func(name string, _ any) bool { return slices.Contains(aboutEntry, name) })
			}
		}
		return answer.Results, answer.Version, nil
	}
	if id == "" {
		return nil, "", fmt.Errorf("FortiGate %s: the answer is not the list of each %s in the VDOM %s", c.name, object, c.vdom)
	}
	if answer.VDOM != c.vdom || len(answer.Results) != 1 || idOf(object, answer.Results[0]) != id {
		return nil, "", fmt.Errorf("FortiGate %s: the answer is not about %s %s in the VDOM %s", c.name, object, id, c.vdom)
	}
	return answer.Results, answer.Version, nil
}

// Place has nothing to add: a rule of a FortiGate can stand anywhere.
func (c *Client) Place(s change.Step, _ []change.Thing) (string, error) { return s.Next, nil }

// Read reads one object.
func (c *Client) Read(ctx context.Context, object, id string) (change.Thing, error) {
	if change.IsSetting(object) {
		_, t, err := c.entry(ctx, object, id)
		return t, err
	}
	if _, ok := table[object]; !ok {
		return change.Thing{}, errOther
	}
	all, _, err := c.objects(ctx, object, id)
	if err != nil {
		return change.Thing{}, err
	}
	return c.thing(object, all[0])
}

// Check refuses a version that nobody can read, and an object without a field that the relay needs. On a version that the relay isn't
// made for, and for a field that it doesn't know, the person who approves gets a note.
func (c *Client) Check(ctx context.Context, steps []change.Step, _ []string) (know []string, err error) {
	if isOne(steps) {
		return c.checkSetting(ctx, steps[0])
	}
	before, version, made := lists{}, "", false
	for _, object := range needs(steps) {
		of, v, err := c.objects(ctx, object, "")
		if err != nil {
			return nil, err
		}
		if version != "" && v != version {
			return nil, errors.New("the device got another version while the relay read it, so the relay changes nothing")
		}
		before[object], version = of, v
		if made, know, err = noteVersion(v); err != nil {
			return nil, err
		}
	}
	if !made {
		if err := inLists(ctx, before); err != nil {
			return nil, err
		}
	}
	now := before
	for _, s := range steps {
		is := now.one(s.Object, s.ID)
		if s.Action != change.Add && is == nil {
			return nil, fmt.Errorf("FortiGate %s: %s %s is not there", c.name, s.Object, s.ID)
		}
		more, err := unknownIn(ctx, s, is, now, made)
		if err != nil {
			return nil, err
		}
		know = append(know, more...)
		if err := c.fits(ctx, s, now); err != nil {
			return nil, err
		}
		if err := before.alone(s); err != nil {
			return nil, err
		}
		if s.Object == change.RuleObject {
			know = append(know, notes(s, is)...)
		} else {
			know = append(know, noteObject(s, now)...)
		}
		if now, err = now.after(s); err != nil {
			return nil, err
		}
	}
	way, err := c.keepsWay(ctx, steps, before, now, version)
	return append(know, way...), err
}

// Backup is each whole object as the FortiGate sends it. When one is new, goes or moves, it is all of its kind, so that the
// order of the rules is in it, too.
func (c *Client) Backup(ctx context.Context, steps []change.Step) ([]byte, error) {
	if isOne(steps) {
		return c.backupSetting(ctx, steps[0])
	}
	type what struct{ object, id string }
	var asks []what
	for _, s := range steps {
		if one := (what{s.Object, ""}); s.Action != change.Edit && !slices.Contains(asks, one) {
			asks = append(asks, one)
		}
	}
	for _, s := range steps {
		if s.Action == change.Edit && !slices.Contains(asks, what{s.Object, ""}) {
			asks = append(asks, what{s.Object, s.ID})
		}
	}
	all := make([]json.RawMessage, len(asks))
	for i, one := range asks {
		b, _, err := c.ask(ctx, http.MethodGet, one.object, one.id, nil, nil, new(change.Exchange))
		if err != nil {
			return nil, err
		}
		all[i] = b
	}
	return json.Marshal(all)
}

// Reverts is false: a FortiGate does the change or it doesn't, and there is no second step.
func (c *Client) Reverts() bool { return false }

// Slow is nothing: what is saved is in use.
func (c *Client) Slow() time.Duration { return 0 }

// Load sends nothing: what is saved is in use.
func (c *Client) Load(context.Context, []change.Step) ([]change.Exchange, error) { return nil, nil }
