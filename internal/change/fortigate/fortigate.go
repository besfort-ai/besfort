// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package fortigate changes the rules of a FortiGate. It has a client of its own, with a key of its own, so
// that the part of the relay that reads can't write.
package fortigate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/devicetls"
)

const (
	policies  = "/api/v2/cmdb/firewall/policy/"
	maxAnswer = 1 << 20
	perAsk    = 15 * time.Second
)

// Config says how to reach the FortiGate with the key for changes.
type Config struct {
	Name, URL, VDOM, Token, CAFile, PinSHA256 string
}

// Client is a FortiGate whose rules may be changed.
type Client struct {
	name, vdom, token string
	base              *url.URL
	http              *http.Client
}

var _ change.Device = (*Client)(nil)

// New checks the config.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || !devicetls.Usable(u) || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("FortiGate %s: the url must be just https://host[:port]", cfg.Name)
	}
	if cfg.Name == "" || cfg.Token == "" {
		return nil, errors.New("FortiGate: a change needs the name and the key for changes")
	}
	if cfg.VDOM == "" { // nobody knows which rule 5 is meant
		return nil, fmt.Errorf("FortiGate %s: a change needs its VDOM. Without virtual domains it is root: put \"vdom\": \"root\" next to the name of this FortiGate in the config", cfg.Name)
	}
	tls, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("FortiGate %s: %w", cfg.Name, err)
	}
	return &Client{name: cfg.Name, vdom: cfg.VDOM, token: cfg.Token, base: &url.URL{Scheme: "https", Host: u.Host}, http: &http.Client{
		Timeout: perAsk,
		// No connection is used twice: on an old one, Go could send a request again by itself.
		Transport:     only{&http.Transport{DialContext: devicetls.Dial(perAsk), TLSClientConfig: tls, DisableKeepAlives: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name is the name of the device in the relay.
func (c *Client) Name() string { return c.name }

const noTraffic = "only the comment. No traffic changes"

// table is what the relay can change on a FortiGate. The transport lets nothing else through.
var table = change.Table{
	change.RuleObject: {Actions: []string{change.Edit}, Ordered: true, Right: "Firewall: Policy", Given: []string{"policyid", "uuid", "q_origin_key"}, Fields: map[string]change.Field{
		change.Comment: {Name: "comments", Is: change.Words, Effect: func(_, _ []string) string { return noTraffic }},
		change.Logging: {Name: "logtraffic", Is: change.Choice, Of: []string{"all", "utm", "disable"}, Effect: change.LoggingEffect},
		change.Status:  {Name: "status", Is: change.Choice, Of: []string{"enable", "disable"}, Whole: true, Effect: change.StatusEffect},
	}},
}

// Table says what the relay can change here.
func (c *Client) Table() change.Table { return table }

// allowed says whether a body has only fields of the table, each with a value that it takes. what is the object.
func allowed(ctx context.Context, what string, body []byte) bool {
	var sent map[string]*string
	if json.Unmarshal(body, &sent) != nil || len(sent) == 0 {
		return false
	}
	o := table[what]
	for name, v := range sent {
		ok := false
		for _, f := range o.Fields {
			ok = ok || f.Name == name && v != nil && f.Takes(ctx, []string{*v}) == nil
		}
		if !ok {
			return false
		}
	}
	return true
}

// only lets through what this package is for: one rule, read or with one new value.
type only struct{ next http.RoundTripper }

var errOther = errors.New("FortiGate: this request is not one of the changes that the relay knows")

func (o only) RoundTrip(r *http.Request) (*http.Response, error) {
	number, ok := strings.CutPrefix(r.URL.Path, policies)
	if n, err := strconv.Atoi(number); !ok || err != nil || n < 1 || strconv.Itoa(n) != number {
		return nil, errOther
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, maxAnswer))
		_ = r.Body.Close()
		if err != nil || !allowed(r.Context(), change.RuleObject, body) {
			return nil, errOther
		}
		r = r.Clone(r.Context())
		r.Body, r.GetBody = io.NopCloser(bytes.NewReader(body)), nil
	default:
		return nil, errOther
	}
	return o.next.RoundTrip(r)
}

// ask sends one request. refused is true when the FortiGate answered and said no.
func (c *Client) ask(ctx context.Context, method, id string, body []byte, e *change.Exchange) (answer []byte, refused bool, err error) {
	u := *c.base
	u.Path, u.RawQuery = policies+id, url.Values{"vdom": {c.vdom}}.Encode()
	e.Method, e.Path, e.Sent = method, u.RequestURI(), string(body)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("FortiGate %s: %w", c.name, err)
	}
	defer func() { _ = res.Body.Close() }()
	answer, err = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	e.Status, e.Answer = res.StatusCode, string(answer)
	switch {
	case res.StatusCode >= 400 && res.StatusCode < 500:
		return nil, true, fmt.Errorf("FortiGate %s: it answered with HTTP %d", c.name, res.StatusCode)
	case res.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("FortiGate %s: it answered with HTTP %d", c.name, res.StatusCode)
	case err != nil:
		return nil, false, fmt.Errorf("FortiGate %s: %w", c.name, err)
	case len(answer) > maxAnswer:
		return nil, false, fmt.Errorf("FortiGate %s: the answer is too large", c.name)
	}
	return answer, false, nil
}

// read asks for one rule and says which version the FortiGate has.
func (c *Client) read(ctx context.Context, id string) (all map[string]any, version string, err error) {
	b, _, err := c.ask(ctx, http.MethodGet, id, nil, new(change.Exchange))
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
	if answer.VDOM != c.vdom || len(answer.Results) != 1 || fmt.Sprint(answer.Results[0]["policyid"]) != id {
		return nil, "", fmt.Errorf("FortiGate %s: the answer is not about rule %s in the VDOM %s", c.name, id, c.vdom)
	}
	return answer.Results[0], answer.Version, nil
}

var errNoList = errors.New("FortiGate: the relay reads no list here")

// List is for changes that add, move or delete.
func (c *Client) List(context.Context, string) ([]change.Thing, error) { return nil, errNoList }

// Place has nothing to add: a rule of a FortiGate can stand anywhere.
func (c *Client) Place(s change.Step, _ []change.Thing) (string, error) { return s.Next, nil }

// Read reads one object.
func (c *Client) Read(ctx context.Context, object, id string) (change.Thing, error) {
	if _, ok := table[object]; !ok {
		return change.Thing{}, errOther
	}
	all, _, err := c.read(ctx, id)
	if err != nil {
		return change.Thing{}, err
	}
	name, ok := all["name"].(string)
	if !ok {
		return change.Thing{}, fmt.Errorf("FortiGate %s: rule %s came without its name", c.name, id)
	}
	t := change.Thing{ID: id, Name: name, Values: map[string][]string{}, Fields: all}
	for word, f := range table[object].Fields {
		if v, ok := all[f.Name].(string); ok {
			t.Values[word] = []string{v}
		}
	}
	return t, nil
}

// Check refuses every version that the relay doesn't change, and a rule with other fields than it knows.
func (c *Client) Check(ctx context.Context, steps []change.Step, _ []string) ([]string, error) {
	for _, s := range steps {
		all, version, err := c.read(ctx, s.ID)
		if err != nil {
			return nil, err
		}
		if !changes(version) {
			return nil, change.ErrVersion
		}
		if err := ruleFields.Check(all); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// Backup is each whole rule as the FortiGate sends it.
func (c *Client) Backup(ctx context.Context, steps []change.Step) ([]byte, error) {
	all := make([]json.RawMessage, len(steps))
	for i, s := range steps {
		b, _, err := c.ask(ctx, http.MethodGet, s.ID, nil, new(change.Exchange))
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

// Do sends the new values of one rule, and nothing else of it.
func (c *Client) Do(ctx context.Context, s change.Step) (string, []change.Exchange, error) {
	sent := map[string]string{}
	for _, v := range s.Values {
		f, ok := table[s.Object].Fields[v.Field]
		if !ok || s.Action != change.Edit || len(v.After) != 1 {
			return "", nil, fmt.Errorf("%w: %w", change.ErrRefused, errOther)
		}
		sent[f.Name] = v.After[0]
	}
	body, err := json.Marshal(sent)
	if err != nil {
		return "", nil, err
	}
	e := make([]change.Exchange, 1)
	if _, refused, err := c.ask(ctx, http.MethodPut, s.ID, body, &e[0]); refused {
		return "", e, fmt.Errorf("%w: %w", change.ErrRefused, err)
	} else if err != nil {
		return "", e, err
	}
	return s.ID, e, nil
}

// Load sends nothing: what is saved is in use.
func (c *Client) Load(context.Context) ([]change.Exchange, error) { return nil, nil }
