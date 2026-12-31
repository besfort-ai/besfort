// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

func TestConnector(t *testing.T) {
	var paths []string
	for p := range mock.New("", 0).Answers {
		paths = append(paths, "/api/"+p)
	}
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			return connectortest.Simulation{Handler: mock.New(credential, 0)}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := opnsense.NewClient(opnsense.DeviceConfig{Name: d.Name, URL: d.URL, Key: mock.Key, Secret: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout})
			if err != nil {
				return nil, err
			}
			return opnsense.New(c)
		},
		ReadPaths: paths,
		Query:     []string{"show_all"},
		Args: map[string][]string{
			"find_deciding_rule": {`{"source_ip":"192.0.2.20","destination_ip":"203.0.113.99","port":443}`},
			"find_object_uses":   {`{"name":"Web_servers"}`},
			"explain_vpn_tunnel": {`{"tunnel":"Branch"}`},
			"read_settings":      {`{"kind":"firewall/alias"}`},
		},
	})
}

// start runs a simulated firewall. spoil may answer instead of it.
func start(t *testing.T, more int, spoil http.HandlerFunc) (*mock.Server, *opnsense.Connector, *opnsense.Client, string) {
	t.Helper()
	sim := mock.New("right", more)
	var h http.Handler = sim
	if spoil != nil {
		h = spoil
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	cl, err := opnsense.NewClient(opnsense.DeviceConfig{Name: "edge", URL: srv.URL, Key: mock.Key, Secret: "right", PinSHA256: hex.EncodeToString(pin[:])})
	if err != nil {
		t.Fatal(err)
	}
	c, err := opnsense.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	return sim, c, cl, srv.URL
}

// The key is no secret by itself, but half of what somebody needs to sign in.
func TestKeyStaysInTheRelay(t *testing.T) {
	start(t, 0, nil)
	if text, reason := guard.Text(t.Context(), "made for "+mock.Key); reason != "secret" || strings.Contains(text, mock.Key) {
		t.Errorf("%q, %q", text, reason)
	}
}

func call(t *testing.T, c *opnsense.Connector, tool, args string) (string, error) {
	t.Helper()
	for _, one := range c.Tools() {
		if one.Name == tool {
			v, err := one.Call(t.Context(), json.RawMessage(args))
			b, _ := json.Marshal(v)
			return string(b), err
		}
	}
	t.Fatalf("no tool %s", tool)
	return "", nil
}

// question is a call of a tool, with parts of the answer.
type question struct {
	tool, args string
	want       []string
}

func expect(t *testing.T, sim *mock.Server, c *opnsense.Connector, all []question) {
	t.Helper()
	for _, q := range all {
		got, err := call(t, c, q.tool, q.args)
		if err != nil {
			t.Fatalf("%s %s: %v", q.tool, q.args, err)
		}
		for _, w := range q.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s %s: %s\nwant %s", q.tool, q.args, got, w)
			}
		}
		if strings.Contains(got, "not-asked-for") {
			t.Errorf("%s %s has a password or a key: %s", q.tool, q.args, got)
		}
	}
	if n := sim.Changes.Load(); n != 0 {
		t.Errorf("%d requests that could change something", n)
	}
}

func TestAnswers(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	expect(t, sim, c, []question{
		{"get_device_status", `{}`, []string{
			`{"device":"edge","name":"fw.example.lan","version":"26.7.11p3","certificate_ends":"2084-01-29","gateways":[{"name":"WAN_GW","address":"203.0.113.1","status":"online","loss":"0.0 %","delay":"8.1 ms"},`,
			`{"name":"LAN_GW","address":"192.0.2.254","status":"not watched"}`, `{"name":"LTE_GW","status":"down","loss":"100.0 %"}`,
		}},
		{"list_interfaces", `{}`, []string{
			`"total":4,`, `{"name":"WAN","id":"wan","device":"vtnet0","enabled":true,"status":"up","address":"203.0.113.2/24","gateways":["203.0.113.1"],"default_route":true}`,
			`"name":"LAN","id":"lan","device":"vtnet1","enabled":true,"status":"up","address":"192.0.2.1/24","more_addresses":["192.0.2.3/24","fe80::1/64"],"gateways":["192.0.2.254"],"default_route":false`, // a gateway alone is no way to the internet
			`"status":"no carrier","address":"198.51.100.1/24","address6":"2001:db8:20::1/64","vlan":"20"`, `"device":"vtnet3","status":"down","more_addresses":["10.9.0.1/24"],"default_route":false,"not_assigned":true`,
		}},
	})
}

// The key of the relay can load rules, routes and interfaces again, and "Deny config write" doesn't stop it.
// So nothing but the fixed list leaves the relay.
func TestGate(t *testing.T) {
	sim, _, cl, url := start(t, 0, nil)
	refused := func(method, path string, body io.Reader) {
		t.Helper()
		if err := cl.SendForTest(method, url+path, body); !errors.Is(err, opnsense.ErrNotReadOnly) {
			t.Errorf("%s %s: %v", method, path, err)
		}
	}
	for _, path := range []string{
		"/api/routing/settings/reconfigure", "/api/interfaces/overview/reload_interface/wan", "/api/firewall/filter/apply", "/api/firewall/filter/set_rule/1", "/api/firewall/filter/toggle_rule/1", "/api/firewall/filter/del_rule/1", "/api/firewall/filter/get_rule/1", "/api/firewall/filter/search_rule", "/api/firewall/d_nat/apply", "/api/firewall/d_nat/set_rule/1", "/api/firewall/d_nat/toggle_rule/1", "/api/firewall/d_nat/search_rule?x=1",
		"/api/firewall/filter/search_rule?show_all=1&x=1", "/api/firewall/filter/../filter/apply", "/api/firewall/filter/search_rule/../apply?show_all=1", "/api/core/system/reboot", "/api/core/backup/download/this",
		"/api/ipsec/sessions/disconnect/1", "/api/wireguard/service/reconfigure", "/api/firewall/alias/get", "/api/firewall/alias/search_item?x=1", "/api/firewall%2Falias/search_item", "/api/interfaces%2Foverview/interfaces_info", "/api/interfaces/overview/interfaces_info?x=1", "/diagnostics/system/system_information", "/", "",
	} {
		refused(http.MethodGet, path, nil)
		refused(http.MethodPost, path, nil)
	}
	for path := range maps.Keys(sim.Answers) {
		if path == "firewall/filter/search_rule" {
			path += "?show_all=1"
		}
		if err := cl.SendForTest(http.MethodGet, url+"/api/"+path, nil); err != nil {
			t.Errorf("reading %s: %v", path, err)
		}
		refused(http.MethodGet, "/api/"+path, strings.NewReader("{}"))
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
			refused(method, "/api/"+path, nil)
		}
	}
	for name, change := range map[string]func(*http.Request){
		"another address behind the host": func(r *http.Request) { r.URL.Opaque = "//" + r.URL.Host + "/api/core/system/reboot" },
		"a ? without anything behind it":  func(r *http.Request) { r.URL.ForceQuery = true },
		"another name for the host":       func(r *http.Request) { r.Host = "other.example.com" },
		"nothing":                         nil,
	} {
		req, err := http.NewRequest(http.MethodGet, url+"/api/interfaces/overview/interfaces_info", nil)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(req)
		}
		if err := cl.DoForTest(req); errors.Is(err, opnsense.ErrNotReadOnly) != (change != nil) {
			t.Errorf("a request with %s: %v", name, err)
		}
	}
	if cl.UsesProxyForTest() {
		t.Error("the key can go to a proxy")
	}
	if err := cl.SendForTest(http.MethodGet, strings.Replace(url, "https", "http", 1)+"/api/interfaces/overview/interfaces_info", nil); !errors.Is(err, opnsense.ErrNotReadOnly) {
		t.Errorf("without encryption: %v", err)
	}
	if err := cl.SendForTest(http.MethodGet, "https://other.example.com/api/interfaces/overview/interfaces_info", nil); !errors.Is(err, opnsense.ErrNotReadOnly) {
		t.Errorf("another host: %v", err)
	}
	if n := sim.Changes.Load(); n != 0 {
		t.Errorf("%d requests that could change something", n)
	}
}

// An answer with gaps is an error, never a shorter list.
func TestGaps(t *testing.T) {
	version := func(v ...any) func(*mock.Server) {
		return func(s *mock.Server) {
			s.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": v}
		}
	}
	set := func(path string, answer any) func(*mock.Server) {
		return func(s *mock.Server) { s.Answers[path] = answer }
	}
	for name, q := range map[string]struct {
		tool, want string
		change     func(*mock.Server)
	}{
		"an old version":            {"list_interfaces", "this is version 26.1.11: the relay reads OPNsense from version 26.7 on", version("OPNsense 26.1.11-amd64")},
		"a much older version":      {"get_device_status", "this is version 25.10: the relay reads OPNsense from version 26.7 on", version("OPNsense 25.10-amd64")},
		"an old one of one's own":   {"list_interfaces", "this is version 26.1: the relay reads OPNsense from version 26.7 on", version("OPNsense 26.1.x-zebra")},
		"no list":                   {"list_interfaces", "it has no list", set("interfaces/overview/interfaces_info", map[string]any{"total": 0})},
		"no number":                 {"list_interfaces", "it has no list", set("interfaces/overview/interfaces_info", map[string]any{"rows": []any{}})},
		"another form":              {"list_interfaces", "not in the form OPNsense uses", set("interfaces/overview/interfaces_info", "text")},
		"more than one answer has":  {"list_interfaces", "9999 of 10000 entries", set("interfaces/overview/interfaces_info", make([]any, 10000))},
		"an interface without name": {"list_interfaces", "an entry has no device", set("interfaces/overview/interfaces_info", []any{map[string]any{"status": "up"}})},
	} {
		sim, c, _, _ := start(t, 0, nil)
		q.change(sim)
		if got, err := call(t, c, q.tool, `{}`); err == nil || !strings.Contains(err.Error(), q.want) {
			t.Errorf("%s: %v %.200s", name, err, got)
		}
	}
	sim, c, _, _ := start(t, 0, nil)
	for v, want := range map[string]string{
		"26.7": `"version":"26.7","certificate_ends":"2084-01-29","gateways"`, "26.7.11p3": `"version":"26.7.11p3","certificate_ends":"2084-01-29","gateways"`, "26.7.3_1": `"version":"26.7.3_1","certificate_ends":"2084-01-29","gateways"`,
		"26.10.1": `"version_note":"This relay is made for OPNsense 26.7. This one has 26.10.1. A value can be missing or wrong, so compare important ones with the firewall."`, "27.1": `"version_note":"This relay is made for OPNsense 26.7. This one has 27.1. A value can be missing or wrong, so compare important ones with the firewall."`,
	} {
		version("OPNsense " + v + "-amd64")(sim)
		if got, err := call(t, c, "get_device_status", `{}`); err != nil || !strings.Contains(got, want) {
			t.Errorf("version %s: %s %v", v, got, err)
		}
	}
}

// Without a gateway nobody knows whether there is none.
func TestNoGateway(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["routes/gateway/status"] = map[string]any{"status": "failed", "items": []any{}}
	if got, err := call(t, c, "get_device_status", `{}`); err != nil || !strings.Contains(got, `"note":"OPNsense sent no gateway.`) {
		t.Errorf("%v %s", err, got)
	}
}

// Without the right for the gateways, or when their list is broken, the version is still there.
func TestStatusWithoutGateways(t *testing.T) {
	for want, change := range map[string]func(*mock.Server){
		`HTTP 403: the user of the key needs the right \"System: Gateways\"`: func(sim *mock.Server) { sim.Refused["routes/gateway/status"] = http.StatusForbidden },
		"it has no list": func(sim *mock.Server) { sim.Answers["routes/gateway/status"] = map[string]any{"status": "ok"} },
	} {
		sim, c, _, _ := start(t, 0, nil)
		change(sim)
		sim.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": []any{"OPNsense 27.1-amd64"}}
		if got, err := call(t, c, "get_device_status", `{}`); err != nil || !strings.Contains(got, `"version":"27.1"`) || !strings.Contains(got, `This one has 27.1. A value can be missing or wrong, so compare important ones with the firewall."`) || !strings.Contains(got, `"note":"The gateways could not be read: `) || !strings.Contains(got, want) || !strings.Contains(got, `"gateways":null`) {
			t.Errorf("%s: %v %s", want, err, got)
		}
	}
}

// The notes about the version and about the gateways stand side by side.
func TestBothNotes(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": []any{"OPNsense 27.1-amd64"}}
	sim.Answers["routes/gateway/status"] = map[string]any{"status": "failed", "items": []any{}}
	if got, err := call(t, c, "get_device_status", `{}`); err != nil || !strings.Contains(got, `This one has 27.1. A value can be missing or wrong, so compare important ones with the firewall."`) || !strings.Contains(got, `"note":"OPNsense sent no gateway.`) {
		t.Errorf("%v %s", err, got)
	}
}

func TestPages(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	var many []any
	for i := range 620 {
		many = append(many, map[string]any{"device": fmt.Sprintf("vlan%03d", i), "status": "up"})
	}
	sim.Answers["interfaces/overview/interfaces_info"] = many
	for args, want := range map[string]struct {
		first string
		items int
		more  bool
	}{
		`{}`: {"vlan000", 100, true}, `{"offset":3,"limit":2}`: {"vlan003", 2, true}, `{"limit":1000}`: {"vlan000", 500, true},
		`{"offset":500,"limit":120}`: {"vlan500", 120, false}, `{"offset":500,"limit":119}`: {"vlan500", 119, true}, `{"offset":700}`: {"", 0, false},
	} {
		got, err := call(t, c, "list_interfaces", args)
		var p opnsense.Page[opnsense.Network]
		var asked struct{ Offset int }
		_ = json.Unmarshal([]byte(args), &asked)
		if err != nil || json.Unmarshal([]byte(got), &p) != nil || p.Total != 620 || p.Offset != asked.Offset || len(p.Items) != want.items || p.More != want.more || want.items > 0 && p.Items[0].Device != want.first {
			t.Errorf("%s: %d of %d items, more is %t, %v", args, len(p.Items), p.Total, p.More, err)
		}
	}
}

// The relay asks this by itself, outside of a tool call.
func TestCheck(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	d := c.Devices()[0]
	if v, err := d.Check(t.Context()); d.Name != "edge" || d.Type != "OPNsense" || v != "26.7.11p3" || err != nil {
		t.Errorf("%+v, %q, %v", d, v, err)
	}
	sim.Refused["diagnostics/system/system_information"] = http.StatusUnauthorized
	if v, err := d.Check(t.Context()); v != "" || err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Errorf("with a wrong key: %q, %v", v, err)
	}
	if end, err := d.Ends(t.Context()); end.Day != "" || err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Errorf("the end with a wrong key: %+v, %v", end, err)
	}
	reason := errors.New("no secret")
	c, err := opnsense.New(opnsense.Unusable(opnsense.DeviceConfig{Name: "a", URL: "https://192.0.2.1"}, reason))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := c.Devices()[0].Check(t.Context()); v != "" || !errors.Is(err, reason) {
		t.Errorf("one that is not set up: %q, %v", v, err)
	}
	if end, err := c.Devices()[0].Ends(t.Context()); end.Day != "" || !errors.Is(err, reason) {
		t.Errorf("the end of one that is not set up: %+v, %v", end, err)
	}
}

// A question ends after the time for it.
func TestTimeLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		panic(http.ErrAbortHandler) // or an empty answer can still arrive while the relay hangs up
	}))
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	d := opnsense.DeviceConfig{Name: "edge", URL: srv.URL, Key: mock.Key, Secret: "right", PinSHA256: hex.EncodeToString(pin[:]), Timeout: 100 * time.Millisecond}
	slow, err := opnsense.NewClient(d)
	if err != nil {
		t.Fatal(err)
	}
	c, err := opnsense.New(slow)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	if _, err := c.Status(ctx, ""); err == nil || ctx.Err() != nil {
		t.Errorf("a firewall that never answers: %v", err)
	}
}

// The key goes only to the firewall with the right certificate.
func TestWrongCertificate(t *testing.T) {
	asked := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
	defer srv.Close()
	cl, err := opnsense.NewClient(opnsense.DeviceConfig{Name: "edge", URL: srv.URL, Key: mock.Key, Secret: "right", PinSHA256: strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := opnsense.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "pinned") || asked != 0 {
		t.Errorf("%v, asked %d times", err, asked)
	}
}

// A version that the relay doesn't know keeps no tool from its answer. Each one says so, without the text of the firewall.
func TestUnknownVersionInEveryTool(t *testing.T) {
	const at, note = "diagnostics/system/system_information", `"version_note":"The relay doesn't know this version. It is made for OPNsense 26.7. A value can be missing or wrong, so compare important ones with the device."`
	for name, versions := range map[string]any{"a build of one's own": []any{"OPNsense 27.1.zebra7-amd64"}, "another product": []any{"zebra 26.7-amd64"}, "a text": "zebra", "none": []any{}, "null": nil, "a number": []any{27.1}, "an object": map[string]any{"zebra": 1}} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers[at] = map[string]any{"name": "fw", "versions": versions}
		for _, tool := range c.Tools() {
			args := map[string]string{"find_deciding_rule": `{"source_ip":"192.0.2.20","destination_ip":"203.0.113.99","port":443}`, "find_object_uses": `{"name":"Web_servers"}`, "explain_vpn_tunnel": `{"tunnel":"Branch"}`, "read_settings": `{"kind":"firewall/alias"}`}[tool.Name]
			if args == "" {
				args = `{}`
			}
			got, err := call(t, c, tool.Name, args)
			if err != nil || strings.Contains(got, "zebra") || !strings.Contains(got, note) && !strings.Contains(got, "The relay doesn't know this version") {
				t.Errorf("%s, %s: %v %.300s", name, tool.Name, err, got)
			}
		}
		if version, err := c.Version(t.Context(), ""); err != nil || version != "" {
			t.Errorf("%s: %q %v", name, version, err)
		}
	}
}

// Every tool looks at the version, not only the one that shows it.
func TestVersionInEveryTool(t *testing.T) {
	for v, want := range map[string]string{
		"26.1.11": "this is version 26.1.11: the relay reads OPNsense from version 26.7 on",
		"27.1":    `"version_note":"This relay is made for OPNsense 26.7. This one has 27.1. A value can be missing or wrong, so compare important ones with the firewall."`,
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": []any{"OPNsense " + v + "-amd64"}}
		for _, tool := range c.Tools() {
			args := map[string]string{"find_deciding_rule": `{"source_ip":"192.0.2.20","destination_ip":"203.0.113.99","port":443}`, "find_object_uses": `{"name":"Web_servers"}`, "explain_vpn_tunnel": `{"tunnel":"Branch"}`, "read_settings": `{"kind":"firewall/alias"}`}[tool.Name]
			if args == "" {
				args = `{}`
			}
			got, err := call(t, c, tool.Name, args)
			if err != nil {
				got = err.Error()
			}
			if (err != nil) != (v == "26.1.11") || !strings.Contains(got, want) {
				t.Errorf("%s with %s: %.300s", tool.Name, v, got)
			}
		}
	}
}

// A missing right is named.
func TestMissingRight(t *testing.T) {
	for path, q := range map[string]struct{ tool, right string }{
		"diagnostics/system/system_information": {"get_device_status", "Lobby: Dashboard"},
		"interfaces/overview/interfaces_info":   {"list_interfaces", "Status: Interfaces"},
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Refused[path] = http.StatusForbidden
		if _, err := call(t, c, q.tool, `{}`); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP 403: the user of the key needs the right %q; if the user has that right, look whether Source Networks of its group leaves out the address of the relay", q.right)) {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// The relay follows no redirect, and it doesn't read an answer without an end.
func TestStrangeAnswers(t *testing.T) {
	asked := 0
	_, c, _, _ := start(t, 0, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.Header().Set("Location", "/api/interfaces/overview/interfaces_info")
		w.WriteHeader(http.StatusFound)
	})
	if _, err := call(t, c, "list_interfaces", `{}`); err == nil || !strings.Contains(err.Error(), "HTTP 302") || asked != 1 {
		t.Errorf("a redirect: %v, asked %d times", err, asked)
	}
	_, c, _, _ = start(t, 0, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/system_information") { // it has a limit of its own
			_, _ = io.WriteString(w, `{"name":"edge","versions":["OPNsense 26.7.11-amd64"]}`)
			return
		}
		part := []byte(strings.Repeat(" ", 1<<20))
		for range 33 {
			_, _ = w.Write(part)
		}
		_, _ = w.Write([]byte(`{"total":0,"rows":[]}`))
	})
	if _, err := call(t, c, "list_interfaces", `{}`); !errors.Is(err, opnsense.ErrIncomplete) || !strings.Contains(err.Error(), "larger than 32 MB") {
		t.Errorf("a very long answer: %v", err)
	}
}

// What is in an answer is counted before anything is made of it.
func TestAnswersFullOfEntries(t *testing.T) {
	version := `{"name":"edge","versions":["OPNsense 26.7.11-amd64"]}`
	for name, x := range map[string]struct{ tool, version, body, want string }{
		"entries":             {"list_firewall_rules", version, `{"total":1,"rows":[0` + strings.Repeat(",0", 50_000) + `]}`, "more than 50000 entries"},
		"entries, forwards":   {"list_nat_rules", version, `{"total":1,"rows":[0` + strings.Repeat(",0", 50_000) + `]}`, "more than 50000 entries"},
		"objects":             {"list_address_objects", version, `{"total":1,"rows":[{"a":[{}` + strings.Repeat(",{}", 300_000) + `]}]}`, "more than 300000 objects"},
		"values":              {"list_interfaces", version, `{"total":1,"rows":[{"a":[0` + strings.Repeat(",0", 1_500_000) + `]}]}`, "more than 1500000 values"},
		"entries, version":    {"get_device_status", `{"versions":[0` + strings.Repeat(",0", 50_000) + `]}`, "", "more than 50000 entries"},
		"a very long version": {"get_device_status", `{"versions":["` + strings.Repeat("a", 1<<20) + `"]}`, "", "larger than 1 MB"},
	} {
		_, c, _, _ := start(t, 0, func(w http.ResponseWriter, r *http.Request) {
			answer := x.body
			if strings.HasSuffix(r.URL.Path, "/system_information") {
				answer = x.version
			}
			_, _ = io.WriteString(w, answer)
		})
		if _, err := call(t, c, x.tool, `{}`); !errors.Is(err, opnsense.ErrIncomplete) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}

// A large answer waits for its turn before the relay reads it, a small one doesn't.
func TestRoomBeforeALargeAnswer(t *testing.T) {
	for more, want := range map[int]int{0: 0, 2000: 1} {
		_, c, _, _ := start(t, more, nil)
		var tool *sdk.Tool
		for _, x := range c.Tools() {
			if x.Name == "list_firewall_rules" {
				tool = x
			}
		}
		waited, full := 0, error(nil)
		ctx := sdk.OnRoom(t.Context(), func() error { waited++; return full })
		if _, err := tool.Call(ctx, json.RawMessage(`{}`)); err != nil || waited != want {
			t.Errorf("%d more rules: waited %d times, want %d: %v", more, waited, want, err)
		}
		full = context.DeadlineExceeded
		if _, err := tool.Call(ctx, json.RawMessage(`{}`)); want > 0 && (!errors.Is(err, full) || !strings.Contains(err.Error(), "busy with other large answers")) {
			t.Errorf("no room: %v", err)
		}
	}
}

func TestConfig(t *testing.T) {
	good := opnsense.DeviceConfig{Name: "edge", URL: "https://192.0.2.1", Key: "abc+/9", Secret: "def+/9", PinSHA256: strings.Repeat("ab", 32)}
	if _, err := opnsense.NewClient(good); err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(*opnsense.DeviceConfig){
		"needs a name": func(d *opnsense.DeviceConfig) { d.Name = "" },
		"url must be":  func(d *opnsense.DeviceConfig) { d.URL = "http://192.0.2.1" },
		"or https://":  func(d *opnsense.DeviceConfig) { d.URL = "https://192.0.2.1/api" },
		"user must be": func(d *opnsense.DeviceConfig) { d.Key = "key=abc" },
		"the secret of the API key and nothing else": func(d *opnsense.DeviceConfig) { d.Secret = "abc:def" },
		"without \"key=\"":                           func(d *opnsense.DeviceConfig) { d.Secret = "" },
		"OPNsense edge: ":                            func(d *opnsense.DeviceConfig) { d.PinSHA256 = "abc" },
	} {
		bad := good
		change(&bad)
		if _, err := opnsense.NewClient(bad); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "abc") {
			t.Errorf("want %q: %v", want, err)
		}
	}
	a, _ := opnsense.NewClient(good)
	if _, err := opnsense.New(a, a); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("two with one name: %v", err)
	}
	for address, want := range map[string]string{good.URL: "192.0.2.1", "https://Hunter2/x@192.0.2.1": ""} { // only a right address is shown
		c, err := opnsense.New(opnsense.Unusable(opnsense.DeviceConfig{Name: "a", URL: address}, errors.New("no secret")))
		if err != nil {
			t.Fatal(err)
		}
		if d := c.Devices(); len(d) != 1 || d[0].Address != want {
			t.Errorf("%q: the list shows %+v", address, d)
		}
	}
	second := good
	second.Name = "second"
	c, err := opnsense.New(a, opnsense.Unusable(second, errors.New("no secret")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, c, "list_interfaces", `{}`); err == nil || !strings.Contains(err.Error(), "edge, second") {
		t.Errorf("which one: %v", err)
	}
	if _, err := call(t, c, "list_interfaces", `{"device":"second"}`); err == nil || err.Error() != "no secret" {
		t.Errorf("one that is not set up: %v", err)
	}
	if _, err := call(t, c, "list_interfaces", `{"device":"edge","offset":-1}`); err == nil {
		t.Error("a negative offset")
	}
}
