// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

func agent(password string) *mock.Agent {
	// Each device has its own id, so a late request for one that is gone reaches no other on the same port.
	id := "\x80\x00\x1f\x88\x04" + rand.Text()
	a := &mock.Agent{User: "besfort", Auth: "sha256", AuthPassword: password, Priv: "aes128", PrivPassword: password, Engine: id}
	a.SetClock(3, 200_000)
	return a
}

func connect(name, address, password string, timeout time.Duration) (sdk.Connector, error) {
	c, err := switches.NewClient(switches.DeviceConfig{Name: name, SNMP: snmp.Config{
		Address: address, User: "besfort", Auth: "sha256", AuthPassword: password, Priv: "aes128", PrivPassword: password, Timeout: timeout,
	}})
	if err != nil {
		return nil, err
	}
	c.SetWait(noWait)
	return switches.New(c)
}

func noWait(ctx context.Context, _ time.Duration) error { return ctx.Err() }

func TestConnector(t *testing.T) {
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			return connectortest.Simulation{Handler: mock.Switch().Handler(), ServePackets: agent(credential).Serve}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			return connect(d.Name, strings.TrimPrefix(d.URL, "udp://"), d.Credential, d.Timeout)
		},
		ReadPaths: []string{"/get", "/bulk"},
		Query:     []string{"oid", "rows"},
		Args:      map[string][]string{"find_device_port": {`{"mac":"00:1b:21:00:00:01"}`}},
	})
}

// ask starts a switch with these values and returns a function that calls its tools.
func ask(t *testing.T, h http.Handler) func(tool, args string) string {
	t.Helper()
	return askWith(t, agent("a-long-password"), h, snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"})
}

// open starts a simulated switch and returns a client for it.
func open(t *testing.T, a *mock.Agent, h http.Handler, cfg snmp.Config) *switches.Client {
	t.Helper()
	return openAs(t, "sw1", a, h, cfg)
}

func openAs(t *testing.T, name string, a *mock.Agent, h http.Handler, cfg snmp.Config) *switches.Client {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go a.Serve(conn, h)
	cfg.Address, cfg.Timeout = conn.LocalAddr().String(), 3*time.Second
	d, err := switches.NewClient(switches.DeviceConfig{Name: name, SNMP: cfg})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func askWith(t *testing.T, a *mock.Agent, h http.Handler, cfg snmp.Config) func(tool, args string) string {
	t.Helper()
	c, err := switches.New(open(t, a, h, cfg))
	if err != nil {
		t.Fatal(err)
	}
	return func(tool, args string) string {
		t.Helper()
		for _, tl := range c.Tools() {
			if tl.Name == tool {
				res, err := tl.Call(context.Background(), json.RawMessage(args))
				if err != nil {
					return "error: " + err.Error()
				}
				b, _ := json.Marshal(res)
				return string(b)
			}
		}
		t.Fatalf("no tool %s", tool)
		return ""
	}
}

// RouterOS 7.25.3 has no table for duplex. It does not answer a request for several rows of several
// tables when one of them ends right before the address of the bridge.
func TestSwitchThatStaysSilentAfterATable(t *testing.T) {
	const bridgeAddress = "1.3.6.1.2.1.17.1.1.0"
	v := mock.Switch()
	for name := range v {
		if strings.HasPrefix(name, "1.3.6.1.2.1.10.7.") {
			delete(v, name)
		}
	}
	v.Set(bridgeAddress, "hex", "020000000001")
	for port := range 30 { // the queue length, a column behind the ones the relay reads
		v.Set(fmt.Sprint("1.3.6.1.2.1.2.2.1.21.", port+1), "gauge", 0)
	}
	v.Set("1.3.6.1.2.1.31.1.1.1.15.101", "gauge", 0) // a port of a virtual switch names no speed
	v.Set("1.3.6.1.2.1.2.2.1.3.102", "int", 209)
	silent := false
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		v.Handler().ServeHTTP(rec, r)
		q := r.URL.Query()
		silent = r.URL.Path == "/bulk" && q.Get("rows") != "1" && len(q["oid"]) > 1 && strings.Contains(rec.Body.String(), `"`+bridgeAddress+`"`)
		_, _ = w.Write(rec.Body.Bytes())
	})
	a := &mock.Agent{Community: "lab"}
	a.SetChange(func(answer []byte) []byte { // in the same goroutine as the handler
		if silent {
			return nil
		}
		return answer
	})
	call := askWith(t, a, h, snmp.Config{Community: "lab"})
	for _, c := range []struct{ tool, args, want string }{
		{"list_interfaces", `{}`, `"not_offered":["duplex"]`},
		{"list_interfaces", `{"port":"1/1/1"}`, `"state":"up","state_for_seconds":199950,"in_bytes":`},
		{"list_interfaces", `{"port":"1/1/2"}`, `"type":"bridge"`},
		{"review_switch", `{}`, `"ports_reviewed":4`},
		{"get_device_status", `{}`, `"name":"sw-floor-1"`},
		{"list_vlans", `{}`, `"items":[{`},
		{"list_neighbors", `{}`, `"items":[{`},
		{"list_mac_addresses", `{}`, `"items":[{`},
		{"list_power_ports", `{}`, `"items":[{`},
		{"find_device_port", `{"mac":"00:1b:21:00:00:01"}`, `"port":`},
	} {
		if got := call(c.tool, c.args); !strings.Contains(got, c.want) {
			t.Errorf("%s\n got %.400s\nwant %s", c.tool, got, c.want)
		}
	}
}

func TestAnswers(t *testing.T) {
	call := ask(t, mock.Switch().Handler())
	for _, c := range []struct{ tool, args, want string }{
		{"get_device_status", `{}`, `{"device":"sw1","name":"sw-floor-1","description":"Made-up switch, 25 ports","location":"Floor 1","uptime_seconds":200000,"units":[{"model":"MS-25","software":"4.2.1","serial":"SIM0001"}]}`},
		// Without a cable for a day: 200,000 seconds up, the last change after 113,600.
		{"list_interfaces", `{"port":"1/1/3"}`, `"items":[{"index":103,"name":"1/1/3","description":"","type":"ethernet","enabled":true,"state":"down","state_for_seconds":86400,"in_bytes":5000000000103,"out_bytes":103,"in_errors":0,"out_errors":0,"in_discards":0,"out_discards":0,"port_vlan":10,"untagged_vlans":[10],"tagged_vlans":[]}]`},
		{"list_interfaces", `{"port":"1/1/2"}`, `"in_errors":17,"out_errors":18,"in_discards":19,"out_discards":20,`},
		{"list_interfaces", `{"port":"1/1/25"}`, `"description":"to sw-core","type":"ethernet","enabled":true,"state":"up","state_for_seconds":199960,"speed_mbps":10000,"duplex":"full"`},
		{"list_interfaces", `{"port":"1/1/25"}`, `"untagged_vlans":[1],"tagged_vlans":[10,20,30]`},
		{"list_interfaces", `{"port":"1/1/4"}`, `"enabled":false,"state":"down"`},
		{"list_interfaces", `{"port":"9/9/9"}`, `no interface with this name`},
		{"list_vlans", `{}`, `"items":[{"id":1,"name":"default","untagged_ports":["1/1/4","1/1/25"],"tagged_ports":[]},{"id":10,"name":"office","untagged_ports":["1/1/1","1/1/2","1/1/3"],"tagged_ports":["1/1/25"]},{"id":20,"name":"phones","untagged_ports":[],"tagged_ports":["1/1/2","1/1/25"]},{"id":30,"name":"guests","untagged_ports":[],"tagged_ports":["1/1/25"]}],"more":false}`},
		{"list_neighbors", `{"port":"1/1/2"}`, `"items":[{"port":"1/1/2","name":"phone-20","description":"Made-up phone","id":"00:1b:21:00:00:20","remote_port":"1/1/25","remote_port_description":"Uplink","addresses":["192.0.2.20"]}],"more":false}`},
		{"list_mac_addresses", `{"port":"1/1/2"}`, `"items":[{"mac":"00:1b:21:00:00:02","port":"1/1/2","vlans":[10],"kind":"learned"},{"mac":"00:1b:21:00:00:20","port":"1/1/2","vlans":[20],"kind":"learned"}],"more":false}`},
		{"list_mac_addresses", `{"mac":"001B.2100.0030"}`, `"total":1,"offset":0,"items":[{"mac":"00:1b:21:00:00:30","port":"1/1/25","vlans":[30],"kind":"learned"}]`},
		{"list_power_ports", `{}`, `{"unit":1,"port_number":2,"enabled":true,"state":"delivering power","class":2},{"unit":1,"port_number":3,"enabled":true,"state":"searching"},{"unit":1,"port_number":4,"enabled":false,"state":"disabled"}],"more":false,"power_supplies":[{"unit":1,"supply_watts":370,"consumed_watts":6}]`},
	} {
		if got := call(c.tool, c.args); !strings.Contains(got, c.want) {
			t.Errorf("%s %s\n got %s\nwant %s", c.tool, c.args, got, c.want)
		}
	}
}

// A simple switch says so little that most fields and lists are missing. None of them may look
// like an empty list or a zero.
func TestNotOffered(t *testing.T) {
	v := mock.Values{}
	v.Set("1.3.6.1.2.1.1.5.0", "text", "small")
	v.Set("1.3.6.1.2.1.2.2.1.2.1", "text", "Port 1")
	v.Set("1.3.6.1.2.1.2.2.1.8.1", "int", 1)
	call := ask(t, v.Handler())
	for tool, want := range map[string]string{
		"get_device_status":       `{"device":"sw1","name":"small","not_offered":["description","location","uptime_seconds","units"]}`,
		"list_interfaces":         `"items":[{"index":1,"name":"Port 1","state":"up"}],"more":false,"not_offered":["type","enabled","state_for_seconds","speed_mbps","duplex","in_bytes","out_bytes","in_errors","out_errors","in_discards","out_discards","description","port_vlan","untagged_vlans","tagged_vlans"]`,
		"list_vlans":              `"not_offered":["vlans"]`,
		"list_neighbors":          `"not_offered":["neighbors"]`,
		"list_mac_addresses":      `"not_offered":["addresses"]`,
		"list_power_ports":        `"not_offered":["power over Ethernet"]`,
		"list_ports_without_link": `"items":[],"more":false,"not_offered":["type","enabled","no_link_for_seconds","had_traffic","description","port_vlan","untagged_vlans","tagged_vlans","uptime_seconds"],"ports_with_link":1}`,
	} {
		if got := call(tool, `{}`); !strings.Contains(got, want) {
			t.Errorf("%s\n got %s\nwant %s", tool, got, want)
		}
	}
	// It offers these two, and there is nothing in them.
	v.Set("1.0.8802.1.1.2.1.3.2.0", "hex", "001b210000ff")
	v.Set("1.3.6.1.2.1.17.4.2.0", "int", 300)
	call = ask(t, v.Handler())
	for tool, note := range map[string]string{"list_neighbors": "", "list_mac_addresses": `,"not_offered":["addresses of other VLANs"]`} {
		if got, want := call(tool, `{}`), `{"device":"sw1","total":0,"offset":0,"items":[],"more":false`+note+`}`; got != want {
			t.Errorf("%s\n got %s\nwant %s", tool, got, want)
		}
	}
}

const (
	names       = "1.3.6.1.2.1.31.1.1.1.1."
	lastChange  = "1.3.6.1.2.1.2.2.1.9."
	softwareOf  = "1.3.6.1.2.1.47.1.1.1.1.10."
	bridgePorts = "1.3.6.1.2.1.17.1.4.1.2."
	inUse       = "1.3.6.1.2.1.17.7.1.4.2.1.4."
	untagged    = "1.3.6.1.2.1.17.7.1.4.2.1.5."
	vlanNames   = "1.3.6.1.2.1.17.7.1.4.3.1.1."
	setUp       = "1.3.6.1.2.1.17.7.1.4.3.1.2."
	uptime      = "1.3.6.1.2.1.1.3."
)

// without takes everything out of the switch that starts with one of these names.
func without(starts ...string) func(mock.Values) {
	return func(v mock.Values) {
		for name := range v {
			for _, s := range starts {
				if strings.HasPrefix(name, s) {
					delete(v, name)
				}
			}
		}
	}
}

// Each case takes something away from the made-up switch, or changes it.
func TestWhatASwitchLeavesOut(t *testing.T) {
	const port2, vlan10 = `{"port":"1/1/2"}`, `{"offset":1,"limit":1}`
	for name, c := range map[string]struct {
		change           func(mock.Values)
		tool, args, want string
	}{
		"many units": {func(v mock.Values) {
			for i := range 1001 {
				v.Set(fmt.Sprintf("1.3.6.1.2.1.47.1.1.1.1.5.%d", 1000+i), "int", 3)
			}
		}, "get_device_status", `{}`, "more than 1000 units"},
		"location": {without("1.3.6.1.2.1.1.6."), "get_device_status", `{}`, `"not_offered":["location"]}`},
		"an empty location": {func(v mock.Values) { v.Set("1.3.6.1.2.1.1.6.0", "text", "") }, "get_device_status", `{}`,
			`"location":"","uptime_seconds":200000,"units":[{"model":"MS-25","software":"4.2.1","serial":"SIM0001"}]}`},
		"software of a unit":   {without(softwareOf), "get_device_status", `{}`, `"units":[{"model":"MS-25","serial":"SIM0001"}],"not_offered":["software"]}`},
		"text that is older":   {func(v mock.Values) { v.Set("1.3.6.1.2.1.1.6.0", "hex", "42fc726f") }, "get_device_status", `{}`, `"location":"Büro"`},
		"nothing about itself": {without("1.3.6.1.2.1.1."), "get_device_status", `{}`, "does not even tell its name"},
		"no interfaces":        {without("1.3.6.1.2.1.2.", "1.3.6.1.2.1.31."), "list_interfaces", `{}`, "does not tell its interfaces"},
		"one without a state":  {without("1.3.6.1.2.1.2.2.1.8.102"), "list_interfaces", port2, `"name":"1/1/2","description":"","type":"ethernet","enabled":true,"state_for_seconds":`},
		"only the names": {without("1.3.6.1.2.1.2.", "1.3.6.1.2.1.10."), "list_interfaces", `{"limit":1}`,
			`"not_offered":["type","enabled","state","state_for_seconds","duplex","in_errors","out_errors","in_discards","out_discards"]`},
		"no clock": {without(uptime), "list_interfaces", port2, `"out_discards":20,"port_vlan":10,"untagged_vlans":[10],"tagged_vlans":[20]}],"more":false,"not_offered":["state_for_seconds"]}`},
		"the clock started again": {func(v mock.Values) { v.Set(lastChange+"102", "ticks", 100*200_001) }, "list_interfaces", port2,
			`"enabled":true,"state":"up","speed_mbps":1000`},
		"a state from the future":              {func(v mock.Values) { v.Set("1.3.6.1.2.1.2.2.1.8.102", "int", 9) }, "list_interfaces", port2, `"state":"other (9)"`},
		"two with one name":                    {func(v mock.Values) { v.Set(names+"103", "text", "1/1/2") }, "list_interfaces", port2, "2 of its interfaces have this name"},
		"an interface that is no port":         {without(bridgePorts + "2"), "list_interfaces", port2, `"out_discards":20}],"more":false}`},
		"which interface a port is":            {without(bridgePorts), "list_interfaces", port2, `"out_discards":20}],"more":false,"not_offered":["port_vlan","untagged_vlans","tagged_vlans"]}`},
		"VLANs, for a port":                    {without("1.3.6.1.2.1.17.7."), "list_interfaces", port2, `"out_discards":20}],"more":false,"not_offered":["port_vlan","untagged_vlans","tagged_vlans"]}`},
		"which are untagged, for a port":       {without(untagged), "list_interfaces", port2, `"port_vlan":10,"vlans":[10,20]}],"more":false,"not_offered":["untagged_vlans","tagged_vlans"]}`},
		"which are untagged":                   {without(untagged), "list_vlans", vlan10, `"items":[{"id":10,"name":"office","ports":["1/1/1","1/1/2","1/1/3","1/1/25"]}],"more":true,"not_offered":["untagged_ports","tagged_ports"]}`},
		"all but the untagged":                 {without(inUse), "list_vlans", vlan10, `"items":[{"id":10,"name":"office","untagged_ports":["1/1/1","1/1/2","1/1/3"]}],"more":true,"not_offered":["tagged_ports"]}`},
		"the tagged ports of one VLAN":         {without(inUse + "0.10"), "list_vlans", vlan10, `"untagged_ports":["1/1/1","1/1/2","1/1/3"],"note":"for this VLAN the switch doesn't say which ports are tagged"}],"more":true}`},
		"which are untagged in one VLAN":       {without(untagged + "0.10"), "list_vlans", vlan10, `"ports":["1/1/1","1/1/2","1/1/3","1/1/25"],"note":"for this VLAN the switch doesn't say which ports are tagged"}],"more":true}`},
		"the name of one VLAN":                 {without(vlanNames + "10"), "list_vlans", vlan10, `"items":[{"id":10,"untagged_ports":["1/1/1","1/1/2","1/1/3"],"tagged_ports":["1/1/25"]}],"more":true}`},
		"all but the untagged, for a port":     {without(inUse), "list_interfaces", `{"port":"1/1/25"}`, `"port_vlan":1,"untagged_vlans":[1]}],"more":false,"not_offered":["tagged_vlans"]}`},
		"the ports of one VLAN":                {without(inUse + "0.20"), "list_interfaces", `{"port":"1/1/25"}`, `"port_vlan":1,"untagged_vlans":[1]}],"more":false,"not_offered":["tagged_vlans"]}`},
		"the untagged ports of one VLAN":       {without(untagged + "0.20"), "list_interfaces", `{"port":"1/1/25"}`, `"port_vlan":1,"vlans":[1,10,20,30]}],"more":false,"not_offered":["untagged_vlans","tagged_vlans"]}`},
		"one list of one VLAN, one of another": {without(inUse+"0.10", untagged+"0.20"), "list_interfaces", `{"port":"1/1/25"}`, `"port_vlan":1}],"more":false,"not_offered":["untagged_vlans","tagged_vlans"]}`},
		"more ports of an interface": {func(v mock.Values) {
			for i := range 20 {
				v.Set(fmt.Sprintf("%s%d", bridgePorts, 40+i), "int", 102)
			}
		}, "list_interfaces", port2, `"untagged_vlans":[10],"tagged_vlans":[20]`},
		"an interface without a port on a page of its own": {func(v mock.Values) { v.Set("1.3.6.1.2.1.2.2.1.8.900", "int", 1) }, "list_interfaces", `{"port":"interface 900"}`, `"state":"up"}],"more":false}`},
		"names of VLANs": {without(vlanNames), "list_vlans", vlan10, `"items":[{"id":10,"untagged_ports":["1/1/1","1/1/2","1/1/3"],"tagged_ports":["1/1/25"]}],"more":true,"not_offered":["name"]}`},
		"VLANs in use": {func(v mock.Values) {
			without(inUse, untagged)(v)
			v.Set(setUp+"10", "hex", "c0000000")
			v.Set("1.3.6.1.2.1.17.7.1.4.3.1.4.10", "hex", "80000000")
		}, "list_vlans", `{}`, `"items":[{"id":10,"name":"office","untagged_ports":["1/1/1"],"tagged_ports":["1/1/2"]}],"more":false}`},
		"a port without an interface": {func(v mock.Values) { v.Set(inUse+"0.10", "hex", "e8000080") }, "list_vlans", vlan10, `"tagged_ports":["bridge port 5","1/1/25"]`},
		"the same, for a port":        {func(v mock.Values) { v.Set(inUse+"0.10", "hex", "e8000080"); v.Set(bridgePorts+"5", "int", 999) }, "list_interfaces", port2, `"untagged_vlans":[10],"tagged_vlans":[20]`},
	} {
		t.Run(name, func(t *testing.T) {
			v := mock.Switch()
			c.change(v)
			if got := ask(t, v.Handler())(c.tool, c.args); !strings.Contains(got, c.want) {
				t.Errorf("got %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestPages(t *testing.T) {
	v := mock.Switch()
	for i := range 600 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", 1000+i), "int", 1)
	}
	call := ask(t, v.Handler())
	for args, want := range map[string]struct {
		items int
		part  string
	}{
		`{}`:                        {100, `"total":605,"offset":0,`},
		`{"limit":2}`:               {2, `"more":true`},
		`{"limit":9999}`:            {500, `"more":true`},
		`{"offset":600,"limit":10}`: {5, `"more":false`},
		`{"offset":9999}`:           {0, `"offset":9999,"items":[],"more":false`},
		`{"offset":-1}`:             {0, "must not be negative"},
		`{"limit":-1}`:              {0, "must not be negative"},
	} {
		if got := call("list_interfaces", args); strings.Count(got, `"index":`) != want.items || !strings.Contains(got, want.part) {
			t.Errorf("%s: %d items, %.300s", args, strings.Count(got, `"index":`), got)
		}
	}
}

func TestReadableConnection(t *testing.T) {
	got := askWith(t, &mock.Agent{Community: "made-up"}, mock.Switch().Handler(), snmp.Config{Community: "made-up"})("get_device_status", `{}`)
	if !strings.Contains(got, `"connection_note":"SNMP v2c isn't encrypted:`) || strings.Contains(got, "made-up\"") {
		t.Errorf("got %s", got)
	}
}

// SHA-1 works when somebody wrote it into the config, and the status says so. With another sign-in it says nothing.
func TestOldSignIn(t *testing.T) {
	const note = `"connection_note":"The relay signs in to this switch with SHA-1,`
	for _, auth := range []string{"sha1", "sha256"} {
		a := agent("a-long-password")
		a.Auth = auth
		cfg := snmp.Config{User: "besfort", Auth: auth, AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"}
		got := askWith(t, a, mock.Switch().Handler(), cfg)("get_device_status", `{}`)
		if !strings.Contains(got, `"name":"sw-floor-1"`) || strings.Contains(got, note) != (auth == "sha1") || strings.Contains(got, "connection_note") != (auth == "sha1") {
			t.Errorf("%s: got %s", auth, got)
		}
	}
}

// A few KB from a switch must not become an answer that keeps the relay busy.
func TestVeryLongLists(t *testing.T) {
	for name, c := range map[string]struct {
		change     func(mock.Values)
		tool, want string
		page, less string // a page without the long ones
	}{
		"many ports": {func(v mock.Values) {
			for id := range 3 {
				v.Set(fmt.Sprintf("%s0.%d", inUse, 100+id), "hex", strings.Repeat("ff", 7000))
			}
		}, "list_vlans", "the answer would be too long; ask for fewer items with limit", `{"limit":4}`, `"id":20,"name":"phones"`},
		"many VLANs on many interfaces": {func(v mock.Values) {
			for i := range 500 {
				v.Set(fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", 1000+i), "int", 1)
				v.Set(fmt.Sprintf("%s%d", bridgePorts, 1000+i), "int", 1000+i)
			}
			for id := range 600 {
				v.Set(fmt.Sprintf("%s0.%d", inUse, 100+id), "hex", strings.Repeat("ff", 200))
				v.Set(fmt.Sprintf("%s0.%d", untagged, 100+id), "hex", "")
			}
		}, "list_interfaces", "the answer would be too long", `{"port":"1/1/1"}`, `"untagged_vlans":[10]`},
		"a long name": {func(v mock.Values) { v.Set(names+"102", "text", strings.Repeat("x", 1000)) }, "list_vlans",
			`"untagged_ports":["1/1/1","(a text of 1000 bytes, more than SNMP allows)","1/1/3"]`, `{"limit":1}`, `"id":1,`},
	} {
		v := mock.Switch()
		c.change(v)
		call := askWith(t, &mock.Agent{Community: "made-up"}, v.Handler(), snmp.Config{Community: "made-up"}) // with SNMPv3 the relay asks for shorter answers
		begin := time.Now()
		if got := call(c.tool, `{"limit":500}`); !strings.Contains(got, c.want) {
			t.Errorf("%s: %.300s", name, got)
		}
		if got := call(c.tool, c.page); !strings.Contains(got, c.less) || strings.Contains(got, "too long") {
			t.Errorf("%s, a page: %.300s", name, got)
		}
		if took := time.Since(begin); took > 20*time.Second { // each takes less than two
			t.Errorf("%s took %s", name, took)
		}
	}
}

// A switch that goes on answering does not keep the relay busy for ever.
func TestAQuestionEnds(t *testing.T) {
	all := mock.Switch().Handler()
	d := open(t, &mock.Agent{Community: "made-up"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		all.ServeHTTP(w, r)
	}), snmp.Config{Community: "made-up"})
	d.SetLimit(50 * time.Millisecond)
	_, err := d.Interfaces(t.Context(), "", 0, 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if got := err.Error(); !strings.Contains(got, "did not give the whole answer in time") || !strings.Contains(got, "Ask again when it is less busy") || strings.Contains(got, "deadline") {
		t.Errorf("the message doesn't say what to do: %s", got)
	}
}

// The relay runs this check by itself, to see whether the switch answers.
func TestCheck(t *testing.T) {
	for name, c := range map[string]struct {
		change func(mock.Values)
		want   string
	}{
		"software":    {func(mock.Values) {}, "4.2.1"},
		"no software": {without(softwareOf), ""},
		"its own form": {func(v mock.Values) {
			v.Set(softwareOf+"0", "text", "7.99beta4 (testing) zebra")
			v.Set(softwareOf+"1", "text", "7.99beta4 (testing) zebra")
		}, "7.99beta4 (testing) zebra"},
		"no units":         {without("1.3.6.1.2.1.47."), ""},
		"may read nothing": {without("1.3.6.1.2.1."), "does not even tell its name"},
	} {
		v := mock.Switch()
		c.change(v)
		a := &mock.Agent{Community: "made-up"}
		sw, err := switches.New(open(t, a, v.Handler(), snmp.Config{Community: "made-up"}))
		if err != nil {
			t.Fatal(err)
		}
		got, err := sw.Devices()[0].Check(t.Context())
		if err != nil {
			got = err.Error()
		}
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		for _, kind := range a.Seen() {
			if kind != "get" && kind != "bulk" {
				t.Errorf("%s: a request of the kind %s", name, kind)
			}
		}
	}
}

// Some switches list the VLANs again for every point in time since their start.
func TestTheSameRowsForEveryTime(t *testing.T) {
	v := mock.Switch()
	for time := range 200 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.4.%d.10", time), "hex", "e0000080")
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.5.%d.10", time), "hex", "e0000000")
	}
	a := agent("a-long-password")
	call := askWith(t, a, v.Handler(), snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"})
	if got := call("list_vlans", `{}`); strings.Count(got, `"id":10,`) != 1 || !strings.Contains(got, `"total":4,`) {
		t.Errorf("got %s", got)
	}
	if asked := len(a.Seen()); asked > 12 { // all rows take more than 20
		t.Errorf("%d requests", asked)
	}
}

// The list of devices shows an address only when it can be one.
func TestAddresses(t *testing.T) {
	why := errors.New("it is not set up")
	for address, right := range map[string]bool{
		"192.0.2.1": true, "sw1.example.lan": true, "sw1.example.lan:1161": true, "[2001:db8::1]:161": true, "2001:db8::1": true, "fe80::1%eth0": true,
		"[2001:db8::1]": true, "[fe80::1%eth0.10]:161": true, "sw1:161": true, "sw_1-a.example.lan.": true, "schalter-zürich": true, strings.Repeat("a", 253): true, "sw1:65535": true,
		"": false, "https://192.0.2.1": false, "admin:hunter22@192.0.2.1": false, "192.0.2.1/x": false, "192.0.2.1?key=hunter22": false, "192.0.2.1#x": false, "192.0.2.1 hunter22": false,
		"sw1:hunter22": false, "192.0.2.1:hunter22": false, "[2001:db8::1]:hunter22": false, "sw1,hunter22": false, "sw1;hunter22": false, "sw1&hunter22": false, "sw1%hunter22": false, `sw1\hunter22`: false, "sw1=hunter22": false, "sw1\nhunter22": false, "sw1\thunter22": false, "fe80::1%hunter22$": false,
		"sw1:": false, ":161": false, "sw1:0": false, "sw1:65536": false, "sw1:-1": false, "sw1..lan": false, ".sw1": false, "[sw1]": false, strings.Repeat("a", 254): false,
	} {
		_, err := switches.NewClient(switches.DeviceConfig{Name: "sw1", SNMP: snmp.Config{Address: address, Community: "c"}})
		if (err == nil) != right || err != nil && strings.Contains(err.Error(), "hunter22") {
			t.Errorf("%q: %v", address, err)
		}
		c, err := switches.New(switches.Unusable("sw1", address, why))
		if err != nil {
			t.Fatal(err)
		}
		want := ""
		if right {
			want = address
		}
		if d := c.Devices(); len(d) != 1 || d[0].Address != want {
			t.Errorf("%q: the list shows %+v", address, d)
		}
	}
}
