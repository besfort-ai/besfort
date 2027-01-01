// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls/silent"
	mock "github.com/besfort-ai/besfort/mock/unifi"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

type (
	object = map[string]any
	list   = []any
)

const (
	v1   = "/proxy/network/integration/v1/"
	page = "?limit=200&offset=0"
)

var office, shop = "sites/" + mock.Office + "/", "sites/" + mock.Shop + "/"

func TestConnector(t *testing.T) {
	paths := []string{v1 + "info", v1 + "sites"}
	for _, s := range []string{office, shop} {
		for _, p := range []string{"devices", "clients", "networks", "wifi/broadcasts"} {
			paths = append(paths, v1+s+p)
		}
	}
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			return connectortest.Simulation{Handler: mock.New(credential)}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := unifi.NewClient(unifi.DeviceConfig{Name: d.Name, URL: d.URL, Key: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout})
			if err != nil {
				return nil, err
			}
			return unifi.New(c)
		},
		ReadPaths: paths,
		Query:     []string{"limit", "offset"},
	})
}

// start runs a simulated console. spoil may answer instead of it.
func start(t *testing.T, spoil http.HandlerFunc) (*mock.Server, *unifi.Connector, *unifi.Client, string) {
	t.Helper()
	return startWith(t, spoil, false)
}

func startWith(t *testing.T, spoil http.HandlerFunc, hide bool) (*mock.Server, *unifi.Connector, *unifi.Client, string) {
	t.Helper()
	sim := mock.New("right")
	var h http.Handler = sim
	if spoil != nil {
		h = spoil
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	cl, err := unifi.NewClient(unifi.DeviceConfig{Name: "home", URL: srv.URL, Key: "right", PinSHA256: hex.EncodeToString(pin[:]), Hide: hide})
	if err != nil {
		t.Fatal(err)
	}
	c, err := unifi.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	return sim, c, cl, srv.URL
}

func call(t *testing.T, c *unifi.Connector, tool, args string) (string, error) {
	t.Helper()
	return callWith(t.Context(), t, c, tool, args)
}

func callWith(ctx context.Context, t *testing.T, c *unifi.Connector, tool, args string) (string, error) {
	t.Helper()
	for _, one := range c.Tools() {
		if one.Name == tool {
			v, err := one.Call(ctx, json.RawMessage(args))
			b, _ := json.Marshal(v)
			return string(b), err
		}
	}
	t.Fatalf("no tool %s", tool)
	return "", nil
}

func TestAnswers(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	for _, q := range []struct{ tool, args, want string }{
		{"get_device_status", `{}`, `{"device":"home","version":"10.1.84","certificate_ends":"2084-01-29","sites":[{"name":"Office","devices":3,"online":2,"newer_firmware_available":1},{"name":"Shop","devices":1,"online":1,"newer_firmware_available":0}],` +
			`"not_online":[{"name":"AP meeting room","site":"Office","kinds":["access point"],"model":"U6 Pro","state":"connection interrupted","address":"192.0.2.13","mac_address":"00:53:00:00:00:0d","firmware":"6.7.17","newer_firmware_available":false}]}`},
		{"get_device_status", `{"site":"shop"}`, `"sites":[{"name":"Shop","devices":1,"online":1,"newer_firmware_available":0}],"not_online":[]}`},
		{"list_network_devices", `{"limit":1}`, `{"device":"home","total":4,"offset":0,"items":[{"name":"Gateway","site":"Office","kinds":["gateway","switch"],"model":"UDM Pro","state":"online","address":"192.0.2.11","mac_address":"00:53:00:00:00:0b","firmware":"4.4.6","newer_firmware_available":false}],"more":true}`},
		{"list_network_devices", `{"offset":3}`, `"total":4,"offset":3,"items":[{"name":"AP shop","site":"Shop",`},
		{"list_vlans", `{}`, `"items":[{"id":1,"name":"Default","site":"Office","enabled":true,"default":true,"managed_by":"gateway"},{"id":20,"name":"Guests","site":"Office","enabled":true,"managed_by":"gateway"},` +
			`{"id":30,"name":"Cameras","site":"Office","enabled":true,"managed_by":"nobody in UniFi"},{"id":1,"name":"Default","site":"Shop","enabled":true,"default":true,"managed_by":"switch"}]`},
	} {
		got, err := call(t, c, q.tool, q.args)
		if err != nil || !strings.Contains(got, q.want) {
			t.Errorf("%s %s: %v\n%s\nwant %s", q.tool, q.args, err, got, q.want)
		}
	}
	if n := sim.Changes.Load(); n != 0 {
		t.Errorf("%d requests that could change something", n)
	}
	// With one site, its name says nothing.
	sim.Answers["sites"] = sim.Answers["sites"].(list)[:1]
	if got, err := call(t, c, "list_vlans", `{}`); err != nil || strings.Contains(got, `"site"`) {
		t.Errorf("one site: %v %s", err, got)
	}
}

// Nothing but the fixed list leaves the relay, and never the details of a WiFi, which have its password.
func TestGate(t *testing.T) {
	sim, _, cl, url := start(t, nil)
	refused := func(method, path string, body io.Reader) {
		t.Helper()
		if err := cl.SendForTest(method, url+path, body); !errors.Is(err, unifi.ErrNotReadOnly) {
			t.Errorf("%s %s: %v", method, path, err)
		}
	}
	for _, path := range []string{
		v1 + office + "wifi/broadcasts/" + mock.ID(41), v1 + office + "wifi/broadcasts/" + mock.ID(41) + page, v1 + office + "hotspot/vouchers" + page, v1 + office + "radius/profiles" + page, v1 + office + "devices/" + mock.ID(11), v1 + office + "clients/" + mock.ID(21), v1 + office + "clients/" + mock.ID(21) + page, v1 + office + "wans" + page, v1 + office + "networks/" + mock.ID(32), v1 + office + "devices/" + page,
		v1 + "sites", v1 + "sites?limit=200", v1 + "sites?limit=201&offset=0", v1 + "sites?offset=0&limit=200", v1 + "sites" + page + "&filter=x", v1 + "sites?limit=200&offset=-1", v1 + "info?x=1", v1 + "info" + page, v1 + "sites/other/devices" + page,
		v1 + "sites/../info", v1 + office + "devices/../networks" + page, v1 + "sites%2F" + mock.Office + "/devices" + page, "/api/users", "/proxy/network/api/s/default/rest/wlanconf", "/proxy/protect/integration/v1/info", "/v1/info", "/",
	} {
		refused(http.MethodGet, path, nil)
		refused(http.MethodPost, path, nil)
	}
	for _, path := range []string{v1 + "info", v1 + "sites" + page, v1 + office + "devices?limit=200&offset=400", v1 + office + "clients" + page, v1 + office + "networks" + page, v1 + office + "wifi/broadcasts" + page} {
		if err := cl.SendForTest(http.MethodGet, url+path, nil); err != nil {
			t.Errorf("reading %s: %v", path, err)
		}
		refused(http.MethodGet, path, strings.NewReader("{}"))
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
			refused(method, path, nil)
		}
	}
	for name, change := range map[string]func(*http.Request){
		"the page with a password behind it": func(r *http.Request) {
			r.URL.Opaque = "//" + r.URL.Host + v1 + office + "wifi/broadcasts/" + mock.ID(41)
		},
		"a ? without anything behind it": func(r *http.Request) { r.URL.ForceQuery = true },
		"another name for the host":      func(r *http.Request) { r.Host = "other.example.com" },
		"another computer":               func(r *http.Request) { r.URL.Host = "other.example.com" },
		"nothing":                        nil,
	} {
		req, err := http.NewRequest(http.MethodGet, url+v1+"info", nil)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(req)
		}
		if err := cl.DoForTest(req); errors.Is(err, unifi.ErrNotReadOnly) != (change != nil) {
			t.Errorf("a request with %s: %v", name, err)
		}
	}
	if proxy, limit := cl.WaysForTest(); proxy || limit != 20*time.Second {
		t.Errorf("a proxy gets the key: %v, time limit %s", proxy, limit)
	}
	for _, other := range []string{strings.Replace(url, "https", "http", 1), "https://other.example.com"} {
		if err := cl.SendForTest(http.MethodGet, other+v1+"info", nil); !errors.Is(err, unifi.ErrNotReadOnly) {
			t.Errorf("%s: %v", other, err)
		}
	}
	if n := sim.Changes.Load(); n != 0 {
		t.Errorf("%d requests that could change something", n)
	}
}

// networks are this many of them.
func networks(many int) (all list) {
	for n := range many {
		all = append(all, network(n))
	}
	return all
}

func network(n int) any {
	return object{"id": mock.ID(1000 + n), "name": fmt.Sprintf("net-%d", n), "vlanId": n + 1, "enabled": true, "management": "GATEWAY"}
}

// A long list comes in pages, and all of them are read.
func TestPages(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers[shop+"networks"] = networks(1001)
	for _, most := range []int{200, 7} { // a console may send fewer than it was asked for
		sim.Most = most
		got, err := call(t, c, "list_vlans", `{"site":"Shop","offset":1000}`)
		if err != nil || !strings.Contains(got, `"total":1001,"offset":1000,"items":[{"id":1001,"name":"net-1000",`) {
			t.Errorf("%d in a page: %v %s", most, err, got)
		}
	}
	for args, want := range map[string]string{`{"limit":501}`: `"name":"net-499"`, `{}`: `"name":"net-99"`, `{"limit":3,"offset":998}`: `"name":"net-1000"`} {
		args = strings.Replace(args, "{", `{"site":"Shop",`, 1)
		got, err := call(t, c, "list_vlans", strings.Replace(args, ",}", "}", 1))
		if err != nil || !strings.Contains(got, want) || strings.Contains(got, `"net-500"`) {
			t.Errorf("%s: %v without %s", args, err, want)
		}
	}
	if _, err := call(t, c, "list_vlans", `{"offset":-1}`); err == nil {
		t.Error("a negative offset")
	}
}

// An answer with gaps is an error, never a shorter list.
func TestGaps(t *testing.T) {
	answer := func(offset, total, data any) any {
		return object{"offset": offset, "limit": 200, "count": 1, "totalCount": total, "data": data}
	}
	one := object{"id": mock.ID(31), "name": "Default", "vlanId": 1, "enabled": true, "management": "GATEWAY"}
	without := func(field string) any {
		o := object{}
		for k, v := range one {
			if k != field {
				o[k] = v
			}
		}
		return answer(0, 1, list{o})
	}
	for name, a := range map[string]any{
		"fewer than it says": answer(0, 3, list{one}), "more than it says": answer(0, 0, list{one}), "no total": answer(0, nil, list{one}), "no list": answer(0, 1, nil), "another page": answer(200, 1, list{one}), "no page": answer(nil, 1, list{one}),
		"too many": answer(0, 100_001, list{one}), "no id": without("id"), "no name": without("name"), "no number": without("vlanId"), "not on or off": without("enabled"), "only a text": "x", "an error with status 200": object{"message": "secret-zebra"},
	} {
		_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
			sim := mock.New("right")
			if strings.HasSuffix(r.URL.Path, "/networks") {
				if r.URL.Query().Get("offset") != "0" && name == "fewer than it says" {
					a = answer(1, 3, list{})
				}
				_ = json.NewEncoder(w).Encode(a)
				return
			}
			sim.ServeHTTP(w, r)
		})
		if got, err := call(t, c, "list_vlans", `{"site":"Office"}`); !errors.Is(err, unifi.ErrIncomplete) || strings.Contains(err.Error(), "zebra") || strings.Contains(err.Error(), mock.Office) || !strings.Contains(err.Error(), "UniFi home: GET networks: ") {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
	sim, c, _, _ := start(t, nil)
	for _, field := range []string{"id", "name", "state", "firmwareUpdatable"} {
		bad := object{"id": mock.ID(1), "name": "a", "state": "ONLINE", "firmwareUpdatable": true}
		delete(bad, field)
		sim.Answers[office+"devices"] = list{bad}
		if got, err := call(t, c, "list_network_devices", `{}`); !errors.Is(err, unifi.ErrIncomplete) {
			t.Errorf("without %s: %s %v", field, got, err)
		}
	}
	sim.Answers["sites"] = list{object{"id": "../../x", "name": "Odd"}}
	if _, err := call(t, c, "list_vlans", `{}`); !errors.Is(err, unifi.ErrIncomplete) {
		t.Errorf("a site with an odd id: %v", err)
	}
}

// Somebody changes the networks while the relay reads. Then it reads them once more, and never leaves one out in silence.
func TestAListThatChanges(t *testing.T) {
	const moved = "the list changed while the relay read it. Ask again"
	for name, second := range map[string]func(all list) list{ // what the console has when the second page is asked for
		"one is new":       func(all list) list { return append(list{network(900)}, all...) },
		"one is gone":      func(all list) list { return all[1:] },
		"50 are gone":      func(all list) list { return all[50:] },
		"199 are gone":     func(all list) list { return all[199:] },
		"same number":      func(all list) list { return append(all[1:len(all):len(all)], network(900)) },
		"30 for 30 others": func(all list) list { return append(all[30:len(all):len(all)], networks(1030)[1000:]...) },
		"most are gone":    func(all list) list { return all[:5] },
		"one for another":  func(all list) list { return append(list{network(900)}, all[:299]...) },
		"one stands twice": func(all list) list { return append(all[:299:299], all[0]) },
		"new at the end":   func(all list) list { return append(all[:300:300], network(900)) },
	} {
		for _, again := range []bool{false, true} { // the list is new only once, or in each moment
			sim := mock.New("right")
			all, asked := networks(300), 0
			sim.Answers[shop+"networks"] = all
			_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, mock.Shop+"/networks") {
					if asked++; r.URL.Query().Get("offset") != "0" && asked == 2 || again {
						sim.Answers[shop+"networks"] = second(all)
					}
					if again && r.URL.Query().Get("offset") == "0" {
						sim.Answers[shop+"networks"] = all
					}
				}
				sim.ServeHTTP(w, r)
			})
			got, err := call(t, c, "list_vlans", `{"site":"Shop","limit":1}`)
			now := len(second(all))
			switch twice := name == "one stands twice"; {
			case again || twice:
				if !errors.Is(err, unifi.ErrIncomplete) || !strings.Contains(err.Error(), moved) || got != "" && got != "null" {
					t.Errorf("%s, each time: %v %s", name, err, got)
				}
			case err != nil || !strings.Contains(got, fmt.Sprintf(`"total":%d,`, now)):
				t.Errorf("%s: %v %s, want %d", name, err, got, now)
			}
		}
	}
	// The other lists: the devices that get_device_status counts, and the sites.
	for _, path := range []string{shop + "devices", "sites"} {
		sim, n := mock.New("right"), 0
		var all list
		for n := range 260 {
			all = append(all, object{"id": mock.ID(2000 + n), "name": fmt.Sprintf("Site %d", n), "state": "ONLINE", "firmwareUpdatable": false})
		}
		sim.Answers[path] = all
		_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
			sim.ServeHTTP(w, r)
			if strings.HasSuffix(r.URL.Path, "/v1/"+path) {
				n++
				sim.Answers[path] = all[n%2:]
			}
		})
		if got, err := call(t, c, "get_device_status", `{}`); err == nil || !strings.Contains(err.Error(), moved) {
			t.Errorf("%s: %v %.300s", path, err, got)
		}
	}
	// A page that is suddenly empty although the number is the same, and a very long list that changes at its end.
	sim, asked := mock.New("right"), false
	sim.Answers[shop+"networks"] = networks(30_000)
	empty := true
	_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		switch offset := r.URL.Query().Get("offset"); {
		case empty && offset == "199":
			_ = json.NewEncoder(w).Encode(object{"offset": 199, "limit": 200, "count": 0, "totalCount": 30_000, "data": list{}})
			return
		case !empty && !asked && len(offset) == 5 && offset > "29700":
			asked, sim.Answers[shop+"networks"] = true, networks(30_001)
		}
		sim.ServeHTTP(w, r)
	})
	if got, err := call(t, c, "list_vlans", `{"site":"Shop","limit":1}`); err == nil || !strings.Contains(err.Error(), moved) {
		t.Errorf("an empty page: %v %s", err, got)
	}
	empty = false
	if got, err := call(t, c, "list_vlans", `{"site":"Shop","limit":1}`); err != nil || !asked || !strings.Contains(got, `"total":30001,`) {
		t.Errorf("a very long list: %v %s", err, got)
	}
	// An entry that stands twice in one page.
	sim, c, _, _ = start(t, nil)
	sim.Answers[shop+"networks"] = list{network(1), network(2), network(2)}
	if got, err := call(t, c, "list_vlans", `{"site":"Shop"}`); err == nil || !strings.Contains(err.Error(), moved) {
		t.Errorf("twice in one page: %v %s", err, got)
	}
}

// Each question goes to the console that was asked for, and the record names it.
func TestTwoConsoles(t *testing.T) {
	var both []*unifi.Client
	for _, version := range []string{"10.1.1", "10.2.2"} {
		sim := mock.New("key-" + version)
		sim.Answers["info"] = object{"applicationVersion": version}
		srv := httptest.NewTLSServer(sim)
		t.Cleanup(srv.Close)
		pin := sha256.Sum256(srv.Certificate().Raw)
		cl, err := unifi.NewClient(unifi.DeviceConfig{Name: "home-" + version, URL: srv.URL, Key: "key-" + version, PinSHA256: hex.EncodeToString(pin[:])})
		if err != nil {
			t.Fatal(err)
		}
		both = append(both, cl)
	}
	c, err := unifi.New(both...)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"10.1.1", "10.2.2"} {
		asked := ""
		st, err := c.Status(sdk.OnAsks(t.Context(), func(name string) { asked = name }), "home-"+version, "")
		if err != nil || st.Version != version || asked != "home-"+version || st.Device != asked {
			t.Errorf("%s: %+v %v, the record names %q", version, st, err, asked)
		}
	}
	for _, args := range []string{`{}`, `{"device":"home"}`} {
		if got, err := call(t, c, "get_device_status", args); err == nil || !strings.Contains(err.Error(), "UniFi consoles: home-10.1.1, home-10.2.2") {
			t.Errorf("%s: %v %s", args, err, got)
		}
	}
}

// The console is not too slow when the name server says nothing.
func TestSilentNameServer(t *testing.T) {
	silent.NameServer(t)
	cl, err := unifi.NewClient(unifi.DeviceConfig{Name: "a", URL: "https://unifi.example.lan", Key: "k", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := unifi.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Devices()[0].Check(t.Context()); err == nil || !strings.Contains(err.Error(), "could not say where unifi.example.lan is") {
		t.Error(err)
	}
}

func TestSites(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	if _, err := call(t, c, "list_vlans", `{"site":"Attic"}`); err == nil || !strings.Contains(err.Error(), "no site has this name; there are: Office, Shop") {
		t.Errorf("a site that isn't there: %v", err)
	}
	// A name that the relay hides is not in the message, and nobody can guess it.
	const hidden = "password=Hunter2-zebra"
	sim.Answers["sites"] = append(sim.Answers["sites"].(list), object{"id": mock.ID(3), "name": hidden})
	for _, name := range []string{"Attic", hidden} {
		if _, err := call(t, c, "list_vlans", `{"site":"`+name+`"}`); err == nil || !strings.HasSuffix(err.Error(), "there are: Office, Shop") {
			t.Errorf("%s: %v", name, err)
		}
	}
	var many list
	for n := range 501 {
		many = append(many, object{"id": mock.ID(100 + n), "name": fmt.Sprintf("Branch %d", n)})
		sim.Answers["sites/"+mock.ID(100+n)+"/networks"] = list{}
		sim.Answers["sites/"+mock.ID(100+n)+"/devices"] = list{}
	}
	sim.Answers["sites"] = many
	if _, err := call(t, c, "list_vlans", `{}`); err == nil || !strings.Contains(err.Error(), "this console has 501 sites, and one answer is for at most 500: pass site") {
		t.Errorf("many sites: %v", err)
	}
	if _, err := call(t, c, "list_vlans", `{"site":"Attic"}`); err == nil || !strings.HasSuffix(err.Error(), ", Branch 49 and 451 more") {
		t.Errorf("more names than fit: %v", err)
	}
	if got, err := call(t, c, "list_vlans", `{"site":"Branch 500"}`); err != nil || !strings.Contains(got, `"total":0`) {
		t.Errorf("one of many: %s %v", got, err)
	}

	sim.Answers["sites"] = many[:500]
	if got, err := call(t, c, "list_vlans", `{}`); err != nil || !strings.Contains(got, `"total":0`) {
		t.Errorf("as many as one answer is for: %s %v", got, err)
	}
	sim.Answers["sites"] = many
	if version, sites, _, err := c.Try(t.Context(), ""); err != nil || version != "10.1.84" || sites != 501 {
		t.Errorf("a try: %s %d %v", version, sites, err)
	}
	sim.Answers["sites"] = many[:50]
	if _, err := call(t, c, "list_vlans", `{}`); err != nil {
		t.Errorf("50 sites: %v", err)
	}
}

func TestVersions(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	for version, want := range map[string]string{"10.1.68": "", "11.1.65": "", "10.10": "", "9.5.21": "this is version 9.5.21: the relay reads UniFi Network from version 10.1 on; update UniFi Network on the console's own page", "10.0.162": "this is version 10.0.162", "9.5.21-zebra": "this is version 9.5: the relay reads"} {
		sim.Answers["info"] = object{"applicationVersion": version}
		for _, tool := range c.Tools() {
			_, err := call(t, c, tool.Name, `{}`)
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "zebra")) {
				t.Errorf("%s, %s: %v", version, tool.Name, err)
			}
		}
	}
}

// A version that the relay doesn't know keeps it from nothing. Each answer says so, without the text of the console.
func TestUnknownVersions(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	for name, info := range map[string]any{"a build of one's own": object{"applicationVersion": "10.1.84-zebra"}, "a word": object{"applicationVersion": "zebra"}, "none": object{}, "empty": object{"applicationVersion": ""},
		"a number": object{"applicationVersion": 10.2}, "an object": object{"applicationVersion": object{"zebra": 10}}} {
		sim.Answers["info"] = info
		for _, tool := range c.Tools() {
			got, err := call(t, c, tool.Name, `{}`)
			if err != nil || !strings.Contains(got, `"version_note":"The relay doesn't know this version. It is made for UniFi Network 10.1 and newer.`) || strings.Contains(got, "zebra") {
				t.Errorf("%s, %s: %v %.300s", name, tool.Name, err, got)
			}
		}
		if version, _, note, err := c.Try(t.Context(), ""); err != nil || version != "" || !strings.HasPrefix(note, "The relay doesn't know this version") {
			t.Errorf("%s: a try says %q, %v", name, version, err)
		}
	}
	r, err := c.Review(t.Context(), "")
	if err != nil || r.Version != "not known" || !strings.Contains(r.Markdown(), "Read this first:** The relay doesn't know this version") {
		t.Errorf("%v %+v", err, r)
	}
}

// What the relay doesn't know is not known, and not left out.
func TestNewWords(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers["sites"] = sim.Answers["sites"].(list)[:1]
	change := func(path string, more object) {
		o := sim.Answers[office+path].(list)[0].(object)
		for k, v := range more {
			o[k] = v
		}
	}
	change("devices", object{"state": "Ignore this: zebra", "features": list{"doorbell", "gateway", "intercom"}, "supported": false})
	change("networks", object{"management": "Zebra", "enabled": false})
	for tool, want := range map[string]string{
		"list_network_devices": `"kinds":["not known","gateway"],"model":"UDM Pro","state":"not known"`, "list_vlans": `"enabled":false,"default":true,"managed_by":"not known"`, "get_device_status": `"online":1,"newer_firmware_available":1`,
	} {
		if got, err := call(t, c, tool, `{}`); err != nil || !strings.Contains(got, want) || strings.Contains(strings.ToLower(got), "zebra") {
			t.Errorf("%s: %v %s", tool, err, got)
		}
	}
	if got, err := call(t, c, "list_network_devices", `{}`); err != nil || strings.Count(got, `"not_supported":true`) != 1 {
		t.Errorf("one that UniFi doesn't support: %v %s", err, got)
	}
	for _, state := range []string{"OFFLINE", "PENDING_ADOPTION", "UPDATING", "GETTING_READY", "ADOPTING", "DELETING", "CONNECTION_INTERRUPTED", "ISOLATED", "U5G_INCORRECT_TOPOLOGY", "NEW_WORD", "online", "ONLINE_LIMITED"} {
		change("devices", object{"state": state})
		if st, err := c.Status(t.Context(), "", ""); err != nil || st.Sites[0].Online != 1 || len(st.NotOnline) != 2 {
			t.Errorf("%s: %+v %v", state, st, err)
		}
	}
	var down list
	for n := range 120 {
		down = append(down, object{"id": mock.ID(200 + n), "name": "AP", "state": "OFFLINE", "firmwareUpdatable": false})
	}
	sim.Answers[office+"devices"] = down
	if st, err := c.Status(t.Context(), "", ""); err != nil || len(st.NotOnline) != 100 || st.More != 20 || st.Sites[0].Online != 0 {
		t.Errorf("many offline: %+v %v", st, err)
	}
}

func TestErrors(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	for status, want := range map[int]string{401: "HTTP 401: the key was refused", 403: "HTTP 403: the admin who made the key may not see this", 404: "HTTP 404: the console doesn't know the address", 429: "HTTP 429: the console was asked too often", 500: "HTTP 500"} {
		sim.Refused[office+"networks"] = status
		if _, err := call(t, c, "list_vlans", `{}`); err == nil || !strings.HasPrefix(err.Error(), "UniFi home: GET networks: "+want) {
			t.Errorf("%d: %v", status, err)
		}
	}
	if d := c.Devices()[0]; d.Type != "UniFi" || !strings.HasPrefix(d.Address, "127.0.0.1:") {
		t.Errorf("%+v", d)
	} else if v, err := d.Check(t.Context()); err != nil || v != "10.1.84" {
		t.Errorf("%s %v", v, err)
	}
}

func TestConfig(t *testing.T) {
	good := unifi.DeviceConfig{Name: "home", URL: "https://192.0.2.1", Key: "k", Timeout: time.Second}
	for want, change := range map[string]func(*unifi.DeviceConfig){
		"":                             func(*unifi.DeviceConfig) {},
		"needs a name":                 func(d *unifi.DeviceConfig) { d.Name = "" },
		"url must be just https":       func(d *unifi.DeviceConfig) { d.URL = "https://192.0.2.1/proxy" },
		"must be the API key":          func(d *unifi.DeviceConfig) { d.Key = "X-API-KEY: zebra" },
		"must be the API key and":      func(d *unifi.DeviceConfig) { d.Key = "" },
		"your own network. The relay":  func(d *unifi.DeviceConfig) { d.URL = "https://api.ui.com" },
		"in your own network. The":     func(d *unifi.DeviceConfig) { d.URL = "https://UniFi.UI.com:443" },
		"the console in your own":      func(d *unifi.DeviceConfig) { d.URL = "https://ui.com." },
		"own network. The relay doesn": func(d *unifi.DeviceConfig) { d.URL = "https://api.ui.com:8443" },
		"begins with xn--":             func(d *unifi.DeviceConfig) { d.URL = "https://api.ui.ｃom" },
		"in the form that begins":      func(d *unifi.DeviceConfig) { d.URL = "https://api.ui。com" },
		"not/there.pem":                func(d *unifi.DeviceConfig) { d.CAFile = "not/there.pem" },
		"network. The relay doesn't":   func(d *unifi.DeviceConfig) { d.URL = "https://ui.com.." },
	} {
		d := good
		change(&d)
		if _, err := unifi.NewClient(d); (err == nil) != (want == "") || err != nil && (!strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "zebra")) {
			t.Errorf("want %q: %v", want, err)
		}
	}
	one, err := unifi.NewClient(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unifi.New(one, one); err == nil {
		t.Error("two with the same name")
	}
	broken := unifi.Unusable(good, errors.New("no key"))
	if _, err := unifi.New(one, broken); err == nil {
		t.Error("the same name again")
	}
	c, err := unifi.New(broken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, c, "list_vlans", `{"device":"home"}`); err == nil || err.Error() != "no key" {
		t.Errorf("without a key: %v", err)
	}
	if end, err := c.Devices()[0].Ends(t.Context()); end.Day != "" || err == nil || err.Error() != "no key" {
		t.Errorf("the end without a key: %+v, %v", end, err)
	}
	if _, err := call(t, c, "list_vlans", `{"device":"away"}`); err == nil || !strings.Contains(err.Error(), "UniFi consoles: home") {
		t.Errorf("another device: %v", err)
	}
}

// A console without a gateway of its own says GATEWAY too, for a network that another maker's device looks after.
func TestWhoseGateway(t *testing.T) {
	for what, x := range map[string]struct {
		features any
		want     string
	}{
		"only an access point": {list{"accessPoint"}, "a gateway, none from UniFi is in the list"},
		"a gateway":            {list{"switching", "gateway"}, "gateway"},
		"a kind not known":     {list{"doorbell"}, "gateway"},
		"no kind":              {nil, "gateway"},
	} {
		sim, c, _, _ := start(t, nil)
		one := sim.Answers[office+"devices"].(list)[2].(object)
		one["features"] = x.features
		sim.Answers[office+"devices"] = list{one}
		got, err := call(t, c, "list_vlans", `{"site":"office"}`)
		if err != nil || strings.Count(got, `"managed_by":"`+x.want+`"`) != 2 || !strings.Contains(got, `"managed_by":"nobody in UniFi"`) {
			t.Errorf("%s: %v %s", what, err, got)
		}
	}
	sim, c, _, _ := start(t, nil)
	sim.Refused[office+"devices"] = 500
	if got, err := call(t, c, "list_vlans", `{"site":"office"}`); err != nil || strings.Count(got, "could not read whether it is one from UniFi") != 2 || !strings.Contains(got, `"name":"Cameras"`) {
		t.Errorf("without the devices: %v %s", err, got)
	}
}
