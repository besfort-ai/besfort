// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package opnsense changes the firewall rules of an OPNsense. It has a client of its own. The key for changes only sends
// the change, and everything is read with the key for reading.
//
// OPNsense saves a change first and then loads all saved rules. Since 26.7 it no longer takes a change back by itself.
// https://github.com/opnsense/core/tree/26.7.11/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api
package opnsense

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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/devicetls"
)

const (
	rulesPath   = "/api/firewall/filter/search_rule"
	aliasesPath = "/api/firewall/alias/search_item"
	togglePath  = "/api/firewall/filter/toggle_rule/"
	logPath     = "/api/firewall/filter/toggle_rule_log/"
	setPath     = "/api/firewall/filter/set_rule/"
	delPath     = "/api/firewall/filter/del_rule/"
	movePath    = "/api/firewall/filter/move_rule_before/"
	applyPath   = "/api/firewall/filter/apply"
	allFields   = "show_all=1" // only then OPNsense says which rules are loaded
	maxAnswer   = 32 << 20
	perAsk      = 15 * time.Second
)

// Key is an API key of OPNsense.
type Key struct{ Key, Secret string }

// Config says how to reach the firewall.
type Config struct {
	Name, URL, CAFile, PinSHA256 string
	Read, Change                 Key
	// Ports says for sure which ports the port of a rule stands for, also for an alias.
	Ports func(ctx context.Context, device, port string) ([][2]int, error)
	// Version is the one that the firewall has now.
	Version func(ctx context.Context, device string) (string, error)
}

// Client is an OPNsense whose rules may be changed.
type Client struct {
	name    string
	base    *url.URL
	keys    map[string]Key // by the method
	ports   func(ctx context.Context, device, port string) ([][2]int, error)
	version func(ctx context.Context, device string) (string, error)
	http    *http.Client
}

var _ change.Device = (*Client)(nil)

// New checks the config.
func New(cfg Config) (*Client, error) {
	host := devicetls.Host(cfg.URL)
	if host == "" {
		return nil, fmt.Errorf("OPNsense %s: the url must be just https://host[:port]", cfg.Name)
	}
	if cfg.Name == "" || cfg.Read.Key == "" || cfg.Read.Secret == "" || cfg.Change.Key == "" || cfg.Change.Secret == "" || cfg.Read.Key == cfg.Change.Key || cfg.Ports == nil || cfg.Version == nil {
		return nil, errors.New("OPNsense: a change needs the name, the key for reading and another key for changes")
	}
	tls, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("OPNsense %s: %w", cfg.Name, err)
	}
	return &Client{name: cfg.Name, ports: cfg.Ports, version: cfg.Version, base: &url.URL{Scheme: "https", Host: host}, keys: map[string]Key{http.MethodGet: cfg.Read, http.MethodPost: cfg.Change}, http: &http.Client{
		Timeout: perAsk,
		// No connection is used twice: on an old one, Go could send a request again by itself.
		Transport:     only{&http.Transport{DialContext: devicetls.Dial(perAsk), TLSClientConfig: tls, DisableKeepAlives: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name is the name of the device in the relay.
func (c *Client) Name() string { return c.name }

const uuid = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var (
	isRule = regexp.MustCompile(`^` + uuid + `$`)
	isSet  = regexp.MustCompile(`^` + setPath + uuid + `$`)
	isElse = regexp.MustCompile(`^(` + applyPath + `|` + delPath + uuid + `|` + movePath + uuid + `/` + uuid + `|(` + togglePath + `|` + logPath + `)` + uuid + `/[01])$`)
)

// only lets through what this package is for.
type only struct{ next http.RoundTripper }

var errOther = errors.New("OPNsense: this request is not one of the changes that the relay knows")

func (o only) RoundTrip(r *http.Request) (*http.Response, error) {
	at := r.URL.Path + "?" + r.URL.RawQuery
	reads := r.Method == http.MethodGet && r.Body == nil && (at == rulesPath+"?"+allFields || at == aliasesPath+"?")
	if !reads && (r.Method != http.MethodPost || r.Body == nil || r.URL.RawQuery != "") || r.URL.RawPath != "" || r.URL.Opaque != "" {
		return nil, errOther
	}
	if !reads {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRule+1))
		_ = r.Body.Close()
		known := isElse.MatchString(r.URL.Path) && string(body) == nothing || isSet.MatchString(r.URL.Path) && isWhole(body)
		if err != nil || !known {
			return nil, errOther
		}
		r = r.Clone(r.Context())
		r.Body, r.GetBody, r.ContentLength = io.NopCloser(bytes.NewReader(body)), nil, int64(len(body))
	}
	return o.next.RoundTrip(r)
}

const nothing = "{}" // the body of a change whose address says it all

func (c *Client) ask(ctx context.Context, method, path, query string) (change.Exchange, error) {
	return c.send(ctx, method, path, query, nothing)
}

func (c *Client) send(ctx context.Context, method, path, query, sent string) (change.Exchange, error) {
	u := *c.base
	u.Path, u.RawQuery = path, query
	e := change.Exchange{Method: method, Path: u.RequestURI()}
	var body io.Reader
	if method == http.MethodPost {
		e.Sent = sent
		body = strings.NewReader(sent)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return e, err
	}
	if body != nil {
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
	}
	key := c.keys[method]
	req.SetBasicAuth(key.Key, key.Secret)
	res, err := c.http.Do(req)
	if err != nil {
		return e, fmt.Errorf("OPNsense %s: %w", c.name, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	e.Status, e.Answer = res.StatusCode, string(b)
	switch {
	case res.StatusCode != http.StatusOK:
		return e, fmt.Errorf("OPNsense %s: it answered with HTTP %d", c.name, res.StatusCode)
	case err != nil:
		return e, fmt.Errorf("OPNsense %s: %w", c.name, err)
	case len(b) > maxAnswer:
		return e, fmt.Errorf("OPNsense %s: the answer is too large", c.name)
	}
	return e, nil
}

type row = map[string]any

// list reads a whole list.
func (c *Client) list(ctx context.Context, path, query string) (rows []row, err error) {
	e, err := c.ask(ctx, http.MethodGet, path, query)
	if err != nil {
		return nil, err
	}
	var a struct {
		Total *int  `json:"total"`
		Rows  []row `json:"rows"`
	}
	d := json.NewDecoder(bytes.NewReader([]byte(e.Answer)))
	d.UseNumber()
	if d.Decode(&a) != nil || a.Total == nil || a.Rows == nil || *a.Total != len(a.Rows) {
		return nil, fmt.Errorf("OPNsense %s: the list is not complete", c.name)
	}
	return a.Rows, nil
}

// counters are in a row only when the rule is loaded, and they change all the time.
var counters = []string{"evaluations", "packets", "bytes", "states", "pf_rules"}

func loaded(r row) bool { return r["pf_rules"] != nil }

func is(r row, field, value string) bool { return fmt.Sprint(r[field]) == value }

// ours says whether a row is a rule that a person can switch: not one of OPNsense's own, and not in the old form.
func ours(r row) bool {
	id, _ := r["uuid"].(string)
	return isRule.MatchString(id) && r["legacy"] != true && r["is_automatic"] != true
}

const gone = "600000" // the group of rules whose interface doesn't exist. They are never loaded

func (c *Client) find(ctx context.Context, id string) (one row, all []row, err error) {
	if !isRule.MatchString(id) {
		return nil, nil, c.errID()
	}
	all, err = c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, nil, err
	}
	one, err = c.one(all, id)
	return one, all, err
}

func (c *Client) errID() error {
	return fmt.Errorf("OPNsense %s: this is not the ID of a rule that the relay can change. Rules in the old form can only be changed on the device", c.name)
}

func (c *Client) one(all []row, id string) (one row, err error) {
	if !isRule.MatchString(id) {
		return nil, c.errID()
	}
	for _, r := range all {
		if !is(r, "uuid", id) {
			continue
		}
		if one != nil {
			return nil, fmt.Errorf("OPNsense %s: two rules have this ID", c.name)
		}
		one = r
	}
	if one == nil || !ours(one) || !is(one, "enabled", "0") && !is(one, "enabled", "1") {
		return nil, fmt.Errorf("OPNsense %s: there is no rule with this ID that the relay can change", c.name)
	}
	return one, nil
}

// Read reads one object.
func (c *Client) Read(ctx context.Context, object, id string) (change.Thing, error) {
	if _, ok := table[object]; !ok {
		return change.Thing{}, errOther
	}
	r, _, err := c.find(ctx, id)
	if err != nil {
		return change.Thing{}, err
	}
	return c.thing(r)
}

// wayIn are ports over which the relay, or the tunnel that it comes through, often reaches a firewall. 53 and 853 are for
// names: when the relay can't ask for the address of the firewall, it can't take a change back either.
var wayIn = []int{53, 443, 500, 853, 1194, 4500, 51820}

// Check refuses a rule whose port can be the relay's own or one of wayIn, also when that isn't sure. It also refuses
// every version that the relay doesn't change, and a rule with other fields than it knows.
func (c *Client) Check(ctx context.Context, steps []change.Step, mine []string) ([]string, error) {
	version, err := c.version(ctx, c.name)
	if err != nil {
		return nil, err
	}
	if !changes(version) {
		return nil, change.ErrVersion
	}
	all, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	aliases, err := c.list(ctx, aliasesPath, "")
	if err != nil {
		return nil, err
	}
	names := namesOf(all, aliases)
	for _, s := range steps {
		var before, after row
		if s.Action != change.Add {
			if before, err = c.one(all, s.ID); err != nil {
				return nil, err
			}
			if err := ruleFields.Check(before); err != nil {
				return nil, err
			}
			after = before
		}
		if s.Action != change.Delete && s.Action != change.Move {
			if after, err = written(s, before); err != nil {
				return nil, err
			}
			if err := names.check(s, after); err != nil {
				return nil, err
			}
		}
		for _, r := range []row{before, after} {
			if r != nil && !c.elsewhere(ctx, r) {
				return nil, errWay
			}
		}
	}
	waiting, seen := 0, false
	for _, o := range all {
		seen = seen || loaded(o) // also one of OPNsense's own: this can be the only rule of a person
		if !ours(o) || is(o, "prio_group", gone) {
			continue
		}
		if slices.Contains(mine, fmt.Sprint(o["uuid"])) {
			continue
		}
		touched := slices.ContainsFunc(steps, func(s change.Step) bool { return is(o, "uuid", s.ID) })
		switch on := is(o, "enabled", "1"); {
		case !on && loaded(o):
			return nil, errors.New("somebody switched off a rule on the device and did not apply it, or did it in the last 5 minutes. This change would apply it too. So apply it there first, or wait")
		case on && !loaded(o) && touched:
			return nil, errors.New("this rule is saved as on, and the firewall does not use it now. So nobody knows what the change would do")
		case on && !loaded(o):
			waiting++
		}
	}
	if !seen {
		return nil, errors.New("the device does not say which rules it uses now")
	}
	notes := []string{"OPNsense loads all saved rules with this change, also what somebody else saved and did not apply yet"}
	if waiting > 0 {
		notes = append(notes, fmt.Sprintf("%d other rules are on and not in use now. When they only wait for that, they begin to work", waiting))
	}
	return append(notes, "when the relay can't see the end, it takes the change back once. If that fails too, only a person at the firewall can"), nil
}

// elsewhere says whether a rule is for sure about other ports than those of wayIn and the relay's own.
func (c *Client) elsewhere(ctx context.Context, r row) bool {
	port, err := strconv.Atoi(c.base.Port())
	if err != nil {
		port = 443
	}
	switch strings.ToLower(fmt.Sprint(r["protocol"])) {
	case "icmp":
		return true
	case "tcp", "udp", "tcp/udp":
	default:
		return false
	}
	name, _ := r["destination_port"].(string)
	if name == "" {
		return false
	}
	ranges, err := c.ports(ctx, c.name, name)
	return err == nil && len(ranges) != 0 && !slices.ContainsFunc(append([]int{port}, wayIn...), func(p int) bool {
		return slices.ContainsFunc(ranges, func(r [2]int) bool { return r[0] <= p && p <= r[1] })
	})
}

var errWay = errors.New("this rule could let the relay itself in, or the relay can't tell. So it can only be changed on the device")

// Backup is all rules as the firewall sends them. What is in an alias stays out: that can be the sign-in of a web page.
func (c *Client) Backup(ctx context.Context, _ []change.Step) ([]byte, error) {
	rules, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		maps.DeleteFunc(r, func(name string, _ any) bool { return strings.HasPrefix(name, "alias_meta_") })
	}
	return json.Marshal(map[string]any{"device": c.name, rulesPath: rules})
}

// Reverts is true: the change can close a way in that the relay didn't know of.
func (c *Client) Reverts() bool { return true }

// Slow is a bit more than the 300 seconds for which OPNsense keeps the counters that show which rules are in use.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/service/conf/actions.d/actions_filter.conf
func (c *Client) Slow() time.Duration { return 330 * time.Second }

// Load puts all saved rules into use.
func (c *Client) Load(ctx context.Context, _ []change.Step) ([]change.Exchange, error) {
	applied, err := c.ask(ctx, http.MethodPost, applyPath, "")
	went := []change.Exchange{applied}
	if err != nil {
		return went, err
	}
	var s struct {
		Status string `json:"status"`
	}
	if json.Unmarshal([]byte(applied.Answer), &s) != nil || !strings.EqualFold(strings.TrimSpace(s.Status), "ok") {
		return went, fmt.Errorf("OPNsense %s: it did not say that the rules are loaded", c.name)
	}
	return went, nil
}
