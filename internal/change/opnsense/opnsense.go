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

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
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
	// aliases take the place of those of the firewall.
	Ports func(ctx context.Context, device, port string, aliases []map[string]any) ([][2]int, error)
	// Version is the one that the firewall has now.
	Version func(ctx context.Context, device string) (string, error)
	// Interfaces is a hash of the settings of each interface, by its short name such as lan.
	Interfaces func(ctx context.Context, device string) (map[string]string, error)
	// Ways are all connections that the relay needs: to this firewall and to its server. None when nobody knows them.
	Ways func(ctx context.Context) []Way
}

// Client is an OPNsense whose rules may be changed.
type Client struct {
	name       string
	base       *url.URL
	keys       map[string]Key // by the method
	ports      func(ctx context.Context, device, port string, aliases []map[string]any) ([][2]int, error)
	version    func(ctx context.Context, device string) (string, error)
	interfaces func(ctx context.Context, device string) (map[string]string, error)
	ways       func(ctx context.Context) []Way
	http       *http.Client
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
	for _, part := range []string{cfg.Read.Key, cfg.Read.Secret, cfg.Change.Key, cfg.Change.Secret} {
		guard.Own(part) // so that it never gets into an answer, an error or the audit file
	}
	return &Client{name: cfg.Name, ports: cfg.Ports, version: cfg.Version, interfaces: cfg.Interfaces, ways: cfg.Ways, base: &url.URL{Scheme: "https", Host: host}, keys: map[string]Key{http.MethodGet: cfg.Read, http.MethodPost: cfg.Change}, http: &http.Client{
		Timeout: perAsk,
		// No connection is used twice: on an old one, Go could send a request again by itself.
		Transport:     only{host, &http.Transport{DialContext: devicetls.Dial(perAsk), TLSClientConfig: tls, DisableKeepAlives: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name is the name of the device in the relay.
func (c *Client) Name() string { return c.name }

const uuid = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var (
	isRule     = regexp.MustCompile(`^` + uuid + `$`)
	isSet      = regexp.MustCompile(`^` + setPath + uuid + `$`)
	isSetAlias = regexp.MustCompile(`^` + setAlias + uuid + `$`)
	isElse     = regexp.MustCompile(`^(` + applyPath + `|` + loadsAlias + `|` + delAlias + uuid + `|` + delPath + uuid + `|` + movePath + uuid + `/` + uuid + `|(` + togglePath + `|` + logPath + `)` + uuid + `/[01])$`)
)

// only lets through what this package is for, and only to this firewall.
type only struct {
	host string
	next http.RoundTripper
}

var errOther = errors.New("OPNsense: this request is not one of the changes that the relay knows")

func (o only) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != o.host || r.Host != "" && r.Host != o.host || r.URL.ForceQuery {
		return nil, errOther
	}
	at := r.URL.Path + "?" + r.URL.RawQuery
	reads := r.Method == http.MethodGet && r.Body == nil && (at == rulesPath+"?"+allFields || at == aliasesPath+"?" || at == sourcePath+"?" || at == exportPath+"?")
	if !reads && (r.Method != http.MethodPost || r.Body == nil || r.URL.RawQuery != "") || r.URL.RawPath != "" || r.URL.Opaque != "" {
		return nil, errOther
	}
	if !reads {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRule+1))
		_ = r.Body.Close()
		known := isElse.MatchString(r.URL.Path) && string(body) == nothing || isSet.MatchString(r.URL.Path) && isWhole(r.Context(), body) || isSetAlias.MatchString(r.URL.Path) && isAlias(r.Context(), body)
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
	write := method == http.MethodPost
	res, err := c.http.Do(req)
	if errors.Is(err, errOther) { // nothing was sent
		return e, errOther
	}
	if err != nil {
		return e, fmt.Errorf("OPNsense %s: %w", c.name, change.Broken(err, write))
	}
	defer func() { _ = res.Body.Close() }()
	devicetls.Saw(req.Context(), res.TLS)
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	e.Status, e.Answer = res.StatusCode, string(b)
	said := &change.Told{Status: res.StatusCode, Advice: advice(res.StatusCode, write, path)}
	refused := res.StatusCode >= 400 && res.StatusCode < 500 || saysNo(e)
	switch {
	case write && refused:
		return e, fmt.Errorf("OPNsense %s: OPNsense refused the change: %w", c.name, said)
	case write && res.StatusCode != http.StatusOK:
		return e, fmt.Errorf("OPNsense %s: HTTP %d: %s", c.name, res.StatusCode, change.Unknown)
	case res.StatusCode != http.StatusOK:
		return e, fmt.Errorf("OPNsense %s: %w", c.name, said)
	case err != nil:
		return e, fmt.Errorf("OPNsense %s: %w", c.name, change.Broken(err, write))
	case len(b) > maxAnswer && write:
		return e, fmt.Errorf("OPNsense %s: the answer is too large, so %s", c.name, change.Unknown)
	case len(b) > maxAnswer:
		return e, fmt.Errorf("OPNsense %s: the answer is too large", c.name)
	}
	return e, nil
}

// readRights are the rights in OPNsense that the key for reading needs, by the address.
var readRights = map[string]string{
	rulesPath:   `"Firewall: Rules", called "Firewall: Rules [new]" before 26.7.11`,
	aliasesPath: `"Firewall: Aliases"`,
	sourcePath:  `"Firewall: NAT: Source NAT"`,
	exportPath:  `"Firewall: NAT: Source NAT"`,
}

// advice says what a person can do after an answer without success. The relay reads with one key and
// sends a change with another. Each has its own rights and its own guide: the key for reading must not get a right to edit.
func advice(status int, write bool, path string) string {
	key, right := "the key for reading", "the right "+readRights[path]+", see docs/opnsense-setup.md"
	if write {
		key, right = "the key for changes", "the right for this, see docs/change-rules.md"
	}
	switch {
	case status == http.StatusUnauthorized:
		return key + " was refused; check the key and the secret, and whether its user is switched off or has expired, or make a new API key on the firewall's own page"
	case status == http.StatusForbidden:
		return "the user of " + key + " needs " + right + "; also look whether Source Networks of its group leaves out the address of the relay"
	case status == http.StatusNotFound:
		return "this OPNsense does not know the address; update it under System: Firmware on its own page"
	case status == http.StatusTooManyRequests:
		return "the firewall was asked too often; wait a few minutes before anybody tries again"
	case status < 300 && !write:
		return "the firewall does not answer this request as expected; check that url is the address of this OPNsense, and that it is up to date"
	case status >= 300 && status < 400:
		return "the answer leads to another page; check that url is the address and the port of the firewall's web page"
	case status >= 400 && status < 500, write:
		return "the firewall did not take the request; look at the values on its own page, and check that OPNsense is up to date"
	}
	return "the firewall has a problem of its own; try again in a minute, and check the firewall if it happens again"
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
	if object == aliasObject {
		all, err := c.aliasList(ctx)
		if err != nil {
			return change.Thing{}, err
		}
		i := aliasAt(all, id)
		if i < 0 {
			return change.Thing{}, fmt.Errorf("OPNsense %s: there is no alias with this name", c.name)
		}
		return aliasThing(all[i]), nil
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

// Check refuses a change that takes the relay one of its own ways. When nobody can tell that from the rules, it refuses each rule
// whose port can be the relay's own or one of wayIn, also when that isn't sure. When it is told, only a change that can block
// something is refused for the ports of tunnels and of names. On a version that the relay isn't made for, and for a field that it
// doesn't know, the person who approves gets a note.
func (c *Client) Check(ctx context.Context, steps []change.Step, mine []string) ([]string, error) {
	version, err := c.version(ctx, c.name)
	if err != nil {
		return nil, err
	}
	has, err := releaseOf(version)
	if err != nil {
		return nil, err
	}
	all, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	if err := ofRules(ctx, all, has); err != nil {
		return nil, err
	}
	aliases, err := c.aliasList(ctx)
	if err != nil {
		return nil, err
	}
	if err := ofAliases(ctx, aliases, has); err != nil {
		return nil, err
	}
	var ways []Way
	if c.ways != nil {
		if ways = c.ways(ctx); ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	interfaces, err := c.unusedInterfaces(ctx, all, steps)
	if err != nil {
		return nil, err
	}
	now := lists{all, aliases, interfaces} // before each step
	told, err := keepsWay(ctx, ways, now, steps)
	if err != nil {
		return nil, err
	}
	not, notes := c.closed(told), has.notes()
	for _, s := range steps {
		old := now
		if s.Object == aliasObject {
			if err := now.fitsAlias(ctx, s, has); err != nil {
				return nil, err
			}
			if s.Action == change.Delete {
				if err := c.notTranslated(ctx, now, s.ID); err != nil {
					return nil, err
				}
			}
			more, err := now.unknownInAlias(ctx, s, has)
			if err != nil {
				return nil, err
			}
			notes = append(append(notes, more...), now.noteAlias(s)...)
			if now, err = now.after(s); err != nil {
				return nil, err
			}
			if s.Action == change.Edit {
				if err := c.aliasKeepsWay(ctx, old, old.aliases[aliasAt(old.aliases, s.ID)], now.aliases[aliasAt(now.aliases, s.ID)], ways, told); err != nil {
					return nil, err
				}
			}
			continue
		}
		if next, err := now.after(s); err == nil {
			now = next
		}
		var before, after row
		if s.Action != change.Add {
			if before, err = c.one(all, s.ID); err != nil {
				return nil, err
			}
			after = before
		}
		more, err := unknownInRule(ctx, s, before, all, has)
		if err != nil {
			return nil, err
		}
		notes = append(notes, more...)
		if s.Action != change.Delete && s.Action != change.Move {
			if after, err = written(s, before, fieldsOf(all)); err != nil {
				return nil, err
			}
			if err := namesOf(all, now.aliases, interfaces).check(s, after); err != nil {
				return nil, err
			}
			for _, note := range now.noteInterface(s) {
				if !slices.Contains(notes, note) {
					notes = append(notes, note)
				}
			}
		}
		is := after
		if s.Action == change.Delete {
			is = nil
		}
		if told && !canBlock(s, before, is) {
			continue
		}
		for _, r := range []row{before, after} {
			if r != nil && !c.elsewhere(ctx, r, now.aliases, not) {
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
	notes = append(notes, "OPNsense loads all saved rules with this change, also what somebody else saved and did not apply yet")
	if waiting > 0 {
		notes = append(notes, fmt.Sprintf("%d other rules are on and not in use now. When they only wait for that, they begin to work", waiting))
	}
	return append(notes, "when the relay can't see the end, it takes the change back once. If that fails too, only a person at the firewall can"), nil
}

// closed are the ports of wayIn and the relay's own. Those of the relay don't count when its own ways are told.
func (c *Client) closed(told bool) []int {
	port, err := strconv.Atoi(c.base.Port())
	if err != nil {
		port = 443
	}
	mine := append([]int{port}, wayIn...)
	if told {
		mine = slices.DeleteFunc(slices.Clone(wayIn), func(p int) bool { return p == 443 })
	}
	return mine
}

// elsewhere says whether a rule is for sure about other ports than these.
func (c *Client) elsewhere(ctx context.Context, r row, aliases []row, not []int) bool {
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
	ranges, err := c.ports(ctx, c.name, name, aliases)
	return err == nil && len(ranges) != 0 && !slices.ContainsFunc(not, func(p int) bool {
		return slices.ContainsFunc(ranges, func(r [2]int) bool { return r[0] <= p && p <= r[1] })
	})
}

var errWay = errors.New("this rule could let the relay itself in, or the relay can't tell. So it can only be changed on the device")

// Backup is all rules as the firewall sends them, and for a step about an alias all aliases. What is in an alias that the relay
// doesn't change stays out: that can be the sign-in of a web page.
func (c *Client) Backup(ctx context.Context, steps []change.Step) ([]byte, error) {
	rules, err := c.list(ctx, rulesPath, allFields)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		maps.DeleteFunc(r, func(name string, _ any) bool { return strings.HasPrefix(name, "alias_meta_") })
	}
	all := map[string]any{"device": c.name, rulesPath: rules}
	if hasAlias(steps) {
		aliases, err := c.aliasList(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range aliases {
			if from, ok := r[fetchedFrom]; ok { // under the name that OPNsense has for it
				r["content"] = from
				delete(r, fetchedFrom)
			}
		}
		all[aliasesPath] = aliases
	}
	return json.Marshal(all)
}

// Reverts is true: the change can close a way in that the relay didn't know of.
func (c *Client) Reverts() bool { return true }

// Slow is a bit more than the 300 seconds for which OPNsense keeps the counters that show which rules are in use.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/service/conf/actions.d/actions_filter.conf
func (c *Client) Slow() time.Duration { return 330 * time.Second }

func hasAlias(steps []change.Step) bool {
	return slices.ContainsFunc(steps, func(s change.Step) bool { return s.Object == aliasObject })
}

// Load puts all saved rules into use, and after a step about an alias the aliases too.
func (c *Client) Load(ctx context.Context, steps []change.Step) ([]change.Exchange, error) {
	path := applyPath
	if hasAlias(steps) {
		path = loadsAlias // it loads both. The other one leaves the aliases as they are
	}
	applied, err := c.ask(ctx, http.MethodPost, path, "")
	went := []change.Exchange{applied}
	if told := (*change.Told)(nil); errors.As(err, &told) { // it answered and said no
		return went, fmt.Errorf("%w: %w", change.ErrNotLoaded, err)
	}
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
