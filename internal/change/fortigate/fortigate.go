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
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/devicetls"
)

const (
	policies  = "/api/v2/cmdb/firewall/policy"
	maxAnswer = 32 << 20 // of all rules
	perAsk    = 15 * time.Second
)

// Config says how to reach the FortiGate with the key for changes.
type Config struct {
	Name, URL, VDOM, Token, CAFile, PinSHA256 string
	// Known are the names of the interfaces, addresses, services or schedules that are there, read with the other key. The
	// kind is one of these words, without the s. Without it, a rule only takes a name that a rule has already.
	Known func(ctx context.Context, kind string) ([]string, error)
	// Ways are how the relay reaches its server, one for each address. Without any, the person is told to look after it.
	Ways func(ctx context.Context) []Way
}

// Client is a FortiGate whose rules may be changed.
type Client struct {
	name, vdom, token string
	base              *url.URL
	http              *http.Client
	known             func(ctx context.Context, kind string) ([]string, error)
	ways              func(ctx context.Context) []Way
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
	return &Client{name: cfg.Name, vdom: cfg.VDOM, token: cfg.Token, known: cfg.Known, ways: cfg.Ways, base: &url.URL{Scheme: "https", Host: u.Host}, http: &http.Client{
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
func (c *Client) Table() change.Table { return table }

// ask sends one request, about one rule or without an ID about all. refused is true when the FortiGate answered and said no.
func (c *Client) ask(ctx context.Context, method, id string, more url.Values, body []byte, e *change.Exchange) (answer []byte, refused bool, err error) {
	u := *c.base
	q := url.Values{"vdom": {c.vdom}}
	maps.Copy(q, more)
	if u.Path, u.RawQuery = policies, q.Encode(); id != "" {
		u.Path += "/" + id
	}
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
	case res.StatusCode >= 400 && res.StatusCode < 500, res.StatusCode == http.StatusInternalServerError && saysNo(answer):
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

// rules asks for one rule, or without an ID for all of them, and says which version the FortiGate has.
func (c *Client) rules(ctx context.Context, id string) (all []map[string]any, version string, err error) {
	b, _, err := c.ask(ctx, http.MethodGet, id, nil, nil, new(change.Exchange))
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
		return answer.Results, answer.Version, nil
	}
	if id == "" {
		return nil, "", fmt.Errorf("FortiGate %s: the answer is not the list of rules in the VDOM %s", c.name, c.vdom)
	}
	if answer.VDOM != c.vdom || len(answer.Results) != 1 || fmt.Sprint(answer.Results[0]["policyid"]) != id {
		return nil, "", fmt.Errorf("FortiGate %s: the answer is not about rule %s in the VDOM %s", c.name, id, c.vdom)
	}
	return answer.Results, answer.Version, nil
}

// Place has nothing to add: a rule of a FortiGate can stand anywhere.
func (c *Client) Place(s change.Step, _ []change.Thing) (string, error) { return s.Next, nil }

// Read reads one object.
func (c *Client) Read(ctx context.Context, object, id string) (change.Thing, error) {
	if _, ok := table[object]; !ok {
		return change.Thing{}, errOther
	}
	all, _, err := c.rules(ctx, id)
	if err != nil {
		return change.Thing{}, err
	}
	return c.thing(all[0])
}

// Check refuses every version that the relay doesn't change, and a rule with other fields than it knows.
func (c *Client) Check(ctx context.Context, steps []change.Step, _ []string) (know []string, err error) {
	rules, version, err := c.rules(ctx, "")
	if err != nil {
		return nil, err
	}
	if !changes(version) {
		return nil, change.ErrVersion
	}
	for _, s := range steps {
		var rule map[string]any
		if s.Action != change.Add {
			i := slices.IndexFunc(rules, func(r map[string]any) bool { return fmt.Sprint(r["policyid"]) == s.ID })
			if i < 0 {
				return nil, fmt.Errorf("FortiGate %s: rule %s is not there", c.name, s.ID)
			}
			rule = rules[i]
			if err := ruleFields.Check(rule); err != nil {
				return nil, err
			}
		} else if s.All != nil {
			if err := ruleFields.Check(s.All); err != nil {
				return nil, err
			}
		}
		if err := c.fits(ctx, s, rule, rules); err != nil {
			return nil, err
		}
		know = append(know, notes(s, rule)...)
	}
	way, err := c.keepsWay(ctx, steps, rules, version)
	return append(know, way...), err
}

// Backup is each whole rule as the FortiGate sends it. When one is new, goes or moves, it is all rules, so that the order is
// in it, too.
func (c *Client) Backup(ctx context.Context, steps []change.Step) ([]byte, error) {
	var ids []string
	for _, s := range steps {
		if s.Action != change.Edit {
			ids = []string{""}
			break
		}
		ids = append(ids, s.ID)
	}
	all := make([]json.RawMessage, len(ids))
	for i, id := range ids {
		b, _, err := c.ask(ctx, http.MethodGet, id, nil, nil, new(change.Exchange))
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
func (c *Client) Load(context.Context) ([]change.Exchange, error) { return nil, nil }
