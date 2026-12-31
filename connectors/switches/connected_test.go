// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
)

const (
	localPort = "1.0.8802.1.1.2.1.3.7.1."
	typedAt   = "1.3.6.1.2.1.31.1.1.1.18." // the descriptions
)

// What a switch says only in part must not look like an answer to the whole question.
func TestPartsMissing(t *testing.T) {
	const (
		vlanTable   = "1.3.6.1.2.1.17.7.1.4.2.1.3.0." // the address table of each VLAN
		addresses   = "1.3.6.1.2.1.17.7.1.2.2.1."
		neighborID  = "1.0.8802.1.1.2.1.4.1.1."
		power       = "1.3.6.1.2.1.105."
		onPort2     = `{"port":"1/1/2"}`
		portMissing = `"total":0,"offset":0,"items":[],"more":false,"not_offered":["the ports of some `
	)
	oneTable := func(v mock.Values) { // the older table, which knows no VLANs
		without(addresses)(v)
		v.Set("1.3.6.1.2.1.17.4.3.1.2.0.27.33.0.0.1", "int", 1)
		v.Set("1.3.6.1.2.1.17.4.3.1.3.0.27.33.0.0.1", "int", 3)
	}
	local := func(kind int, id, description string) func(mock.Values) { // how the switch calls the port of the phone
		return func(v mock.Values) {
			v.Set(localPort+"2.7", "int", kind)
			v.Set(localPort+"3.7", "hex", id)
			v.Set(localPort+"4.7", "text", description)
		}
	}
	typed := func(on, text string, more func(mock.Values)) func(mock.Values) { // somebody typed this description
		return func(v mock.Values) {
			more(v)
			v.Set(typedAt+on, "text", text)
		}
	}
	const hiddenPort = `{"port":"password=Ahorn77xQ"}`
	hiddenName := func(v mock.Values) { v.Set(names+"102", "text", "password=Ahorn77xQ") }
	for name, c := range map[string]struct {
		change           func(mock.Values)
		tool, args, want string
	}{
		"addresses, no names of ports": {without(bridgePorts), "list_mac_addresses", onPort2, portMissing + `addresses"]`},
		"neighbors, no names of ports": {without(localPort), "list_neighbors", onPort2, portMissing + `neighbors"]`},
		"a port by its address":        {local(3, "001b21000002", "Desk"), "list_neighbors", `{}`, `"items":[{"port":"Desk","name":"phone-20"`},
		"no description":               {local(3, "001b21000002", ""), "list_neighbors", `{}`, `"items":[{"port":"00:1b:21:00:00:02","name":"phone-20"`},
		"an id that is no text":        {local(7, "0001", ""), "list_neighbors", `{}`, `"items":[{"port":"00 01","name":"phone-20"`},
		"an id like another interface": {local(7, "312f312f31", "1/1/2"), "list_neighbors", `{}`, `"items":[{"port":"1/1/2","name":"phone-20"`},
		"only the id is an interface":  {local(7, "312f312f32", "Desk"), "list_neighbors", `{}`, `"items":[{"port":"1/1/2","name":"phone-20"`},
		"a name of an interface":       {local(5, "312f312f32", "1/1/1"), "list_neighbors", `{}`, `"items":[{"port":"1/1/2","name":"phone-20"`},
		// Somebody typed the name of port 1/1/3 as the description of port 1/1/2, where the phone is.
		"a typed name of another port":     {typed("102", "1/1/3", local(7, "312f312f32", "1/1/3")), "list_neighbors", onPort2, `"items":[{"port":"1/1/2","name":"phone-20"`},
		"the same with an address as id":   {typed("102", "1/1/3", local(3, "001b21000002", "1/1/3")), "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		"and a question about this port":   {typed("102", "1/1/3", local(3, "001b21000002", "1/1/3")), "list_neighbors", `{"port":"1/1/3"}`, portMissing + `neighbors"]`},
		"typed at a port, not at this one": {typed("101", "1/1/3", local(7, "312f312f33", "1/1/3")), "list_neighbors", `{}`, `"items":[{"port":"1/1/3","name":"phone-20"`},
		"a port with its own name as text": {typed("102", "1/1/2", local(3, "001b21000002", "1/1/2")), "list_neighbors", onPort2, `"items":[{"port":"1/1/2","name":"phone-20"`},
		// An id of kind 1 is by definition what somebody typed. So it can't decide.
		"the typed text as id, too":     {typed("102", "1/1/3", local(1, "312f312f33", "1/1/3")), "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		"the typed text only as id":     {typed("102", "1/1/3", local(1, "312f312f33", "Desk 7")), "list_neighbors", `{}`, `"items":[{"port":"Desk 7","name":"phone-20"`},
		"the id is the name of a third": {typed("102", "1/1/3", local(7, "312f312f31", "1/1/3")), "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		"typed at two ports":            {typed("101", "1/1/3", typed("102", "1/1/3", local(7, "312f312f31", "1/1/3"))), "list_neighbors", `{}`, `"items":[{"port":"1/1/1","name":"phone-20"`},
		"letters of any size, and a blank": {func(v mock.Values) {
			v.Set(names+"103", "text", "Ge3")
			typed("102", " GE3", local(3, "001b21000002", "gE3 "))(v)
		}, "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		// LLDP calls port 1/1/2 by its name, so it doesn't send the text that somebody typed there.
		"the switch sends real names": {func(v mock.Values) {
			typed("102", "1/1/3", local(3, "001b21000002", "1/1/3"))(v)
			v.Set(localPort+"4.8", "text", "1/1/2")
		}, "list_neighbors", `{}`, `"items":[{"port":"1/1/3","name":"phone-20"`},
		"two ports with the name of the other": {func(v mock.Values) {
			typed("103", "1/1/2", typed("102", "1/1/3", local(3, "001b21000002", "1/1/3")))(v)
			v.Set(localPort+"4.8", "text", "1/1/2")
		}, "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		// The same, but the switch doesn't tell what is typed at port 1/1/3. So "1/1/2" can be typed there.
		"maybe no real names": {func(v mock.Values) {
			typed("102", "1/1/3", local(3, "001b21000002", "1/1/3"))(v)
			v.Set(localPort+"4.8", "text", "1/1/2")
			without(typedAt + "103")(v)
		}, "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		"no typed texts at all": {func(v mock.Values) {
			local(3, "001b21000002", "1/1/3")(v)
			without(typedAt)(v)
		}, "list_neighbors", `{"port":"1/1/3"}`, `"more":false,"not_offered":["the descriptions of some interfaces"]}`},
		"one typed text is missing": {func(v mock.Values) {
			local(1, "312f312f33", "Desk")(v)
			without(typedAt + "101")(v)
		}, "list_neighbors", `{"port":"1/1/3"}`, `"more":false,"not_offered":["the descriptions of some interfaces"]}`},
		"an interface without a name and a description": {func(v mock.Values) {
			local(3, "001b21000002", "1/1/3")(v)
			v.Set("1.3.6.1.2.1.2.2.1.8.999", "int", 1)
		}, "list_neighbors", `{"port":"1/1/3"}`, `"more":false,"not_offered":["the descriptions of some interfaces"]}`},
		"no typed texts, but another kind of id": {func(v mock.Values) {
			local(7, "312f312f33", "Desk")(v)
			without(typedAt)(v)
		}, "list_neighbors", `{"port":"1/1/3"}`, `"addresses":["192.0.2.20"]}],"more":false}`},
		"no typed texts, but the name is the id": {func(v mock.Values) {
			local(5, "312f312f33", "1/1/2")(v)
			without(typedAt)(v)
		}, "list_neighbors", `{"port":"1/1/3"}`, `"addresses":["192.0.2.20"]}],"more":false}`},
		"two interfaces with the name": {func(v mock.Values) {
			v.Set(names+"101", "text", "1/1/2")
			local(7, "312f312f33", "1/1/2")(v)
		}, "list_neighbors", `{}`, `"items":[{"port":"1/1/3","name":"phone-20"`},
		"an interface with a hidden name": {hiddenName, "list_interfaces", hiddenPort, "error: switch sw1: it has no interface with this name"},
		"its neighbors":                   {hiddenName, "list_neighbors", hiddenPort, "error: switch sw1: it has no interface with this name"},
		"its addresses":                   {hiddenName, "list_mac_addresses", hiddenPort, "error: switch sw1: it has no interface with this name"},
		"no neighbors, a wrong port":      {without(neighborID), "list_neighbors", `{"port":"9/9/9"}`, "no interface with this name"},
		"no addresses, a wrong port":      {without(addresses), "list_mac_addresses", `{"port":"9/9/9"}`, "no interface with this name"},
		"one table":                       {oneTable, "list_mac_addresses", `{}`, `"items":[{"mac":"00:1b:21:00:00:01","port":"1/1/1","kind":"learned"}],"more":false,"not_offered":["vlans of the addresses","addresses of other VLANs"]`},
		"no VLAN for the tables":          {without(vlanTable), "list_mac_addresses", onPort2, `{"mac":"00:1b:21:00:00:20","port":"1/1/2","address_table":1020,"kind":"learned"}],"more":false,"not_offered":["vlans of the addresses"]`},
		"VLANs with one table":            {func(v mock.Values) { v.Set(vlanTable+"10", "gauge", 1020) }, "list_mac_addresses", `{"mac":"00:1b:21:00:00:20"}`, `"vlans":[10,20]`},
		"an address without a port":       {func(v mock.Values) { v.Address(10, "0.27.33.0.0.2", 0) }, "list_mac_addresses", `{"mac":"00:1b:21:00:00:02"}`, `"items":[{"mac":"00:1b:21:00:00:02","vlans":[10],"kind":"learned"}]`},
		"a neighbor's port by its address": {func(v mock.Values) {
			v.Set(neighborID+"6.900.7.1", "int", 3)
			v.Set(neighborID+"7.900.7.1", "hex", "001b21000021")
		}, "list_neighbors", onPort2, `"remote_port":"00:1b:21:00:00:21"`},
		"no name at all": {without(localPort), "list_neighbors", `{}`, `"items":[{"port":"LLDP port 7","name":"phone-20"`},
		"a neighbor with a network address": {func(v mock.Values) {
			v.Set(neighborID+"4.900.7.1", "int", 5)
			v.Set(neighborID+"5.900.7.1", "hex", "01c0000214")
		}, "list_neighbors", onPort2, `"id":"192.0.2.20"`},
		"no name of a neighbor":       {without(neighborID + "9."), "list_neighbors", onPort2, `"items":[{"port":"1/1/2","description":"Made-up phone","id":"00:1b:21:00:00:20","remote_port":"1/1/25","remote_port_description":"Uplink","addresses":["192.0.2.20"]}],"more":false,"not_offered":["name"]}`},
		"an empty name of a neighbor": {func(v mock.Values) { v.Set(neighborID+"9.900.7.1", "text", "") }, "list_neighbors", onPort2, `"items":[{"port":"1/1/2","name":"","description"`},
		"no id of any neighbor":       {without(neighborID + "5."), "list_neighbors", onPort2, `"items":[{"port":"1/1/2","name":"phone-20","description":"Made-up phone","remote_port":"1/1/25","remote_port_description":"Uplink","addresses":["192.0.2.20"]}],"more":false,"not_offered":["id"]}`},
		"no id of one neighbor":       {func(v mock.Values) { v.Set(neighborID+"5.900.7.1", "int", 3) }, "list_neighbors", `{}`, `"total":2,"offset":0,"items":[{"port":"1/1/2","name":"phone-20","description"`},
		"an empty id of a neighbor": {func(v mock.Values) {
			v.Set(neighborID+"5.900.7.1", "hex", "")
			v.Set(neighborID+"7.900.7.1", "text", "")
		}, "list_neighbors", onPort2, `"description":"Made-up phone","id":"","remote_port":""`},
		"only the address of a neighbor": {without(neighborID), "list_neighbors", onPort2, `"items":[{"port":"1/1/2","addresses":["192.0.2.20"]}]`},
		"texts without a value": {func(v mock.Values) {
			v.Set(neighborID+"7.900.7.1", "nothing", nil)
			v.Set(neighborID+"8.900.7.1", "nothing", nil)
			v.Set(neighborID+"9.900.7.1", "int", 3)
			v.Set(neighborID+"10.900.7.1", "nothing", nil)
		}, "list_neighbors", onPort2, `"items":[{"port":"1/1/2","id":"00:1b:21:00:00:20","addresses":["192.0.2.20"]}]`},
		"other addresses of a neighbor": {func(v mock.Values) {
			without("1.0.8802.1.1.2.1.4.2.")(v)
			v.Set("1.0.8802.1.1.2.1.4.2.1.3.900.7.1.6.6.0.27.33.0.0.32", "int", 2)
			v.Set("1.0.8802.1.1.2.1.4.2.1.3.900.7.1.1.4.10.1.1.257", "int", 2)
			v.Set("1.0.8802.1.1.2.1.4.2.1.3.900.7.1.1.5.10.1.1.2", "int", 2)
		}, "list_neighbors", onPort2, `"addresses":["00:1b:21:00:00:20"]}],"more":false}`},
		"an address of an unknown kind": {func(v mock.Values) {
			without("1.0.8802.1.1.2.1.4.2.")(v)
			v.Set("1.0.8802.1.1.2.1.4.2.1.3.900.7.1.9.2.1.1", "int", 2)
		}, "list_neighbors", onPort2, `"remote_port_description":"Uplink"}],"more":false}`},
		"the second page of neighbors":    {func(mock.Values) {}, "list_neighbors", `{"offset":1,"limit":1}`, `"total":2,"offset":1,"items":[{"port":"1/1/25","name":"sw-core"`},
		"the first page of neighbors":     {func(mock.Values) {}, "list_neighbors", `{"limit":1}`, `"remote_port_description":"Uplink","addresses":["192.0.2.20"]}],"more":true`},
		"neighbors in the order of ports": {func(v mock.Values) { v.Set(neighborID+"4.800.9.1", "int", 4) }, "list_neighbors", `{}`, `"total":2,"offset":0,"items":[{"port":"1/1/2","name":"phone-20"`},
		"the same neighbors for every time": {func(v mock.Values) {
			for column := 4; column <= 10; column++ {
				v.Set(fmt.Sprintf("%s%d.901.7.1", neighborID, column), "text", "again")
			}
		}, "list_neighbors", `{}`, `"total":2,"offset":0,"items":[{"port":"1/1/2","name":"phone-20"`},
		"a port in other letters": {func(v mock.Values) {
			v.Set(names+"102", "text", "ge2")
			local(5, "474532", "")(v)
		}, "list_neighbors", `{"port":"ge2"}`, `"items":[{"port":"ge2","name":"phone-20"`},
		"addresses without their ports": {without(addresses + "2."), "list_mac_addresses", `{}`, `"total":0,"offset":0,"items":[],"more":false,"not_offered":["addresses"]}`},
		"one address without its port":  {func(v mock.Values) { v.Set(addresses+"3.1010.0.27.33.0.0.9", "int", 3) }, "list_mac_addresses", onPort2, `"more":false,"not_offered":["some addresses"]}`},
		"no table of addresses":         {without(addresses, "1.3.6.1.2.1.17.4."), "list_mac_addresses", `{}`, `"items":[],"more":false,"not_offered":["addresses"]}`},
		"an address that is none":       {func(v mock.Values) { v.Address(10, "0.27.33.0.0.300", 2) }, "list_mac_addresses", onPort2, `"total":2,`},
		"no port is no other port":      {func(v mock.Values) { v.Address(10, "0.27.33.0.0.2", 0) }, "list_mac_addresses", onPort2, `"kind":"learned"}],"more":false}`},
		"no other fields of neighbors":  {without(neighborID+"7.", neighborID+"8.", neighborID+"10.", "1.0.8802.1.1.2.1.4.2."), "list_neighbors", onPort2, `"items":[{"port":"1/1/2","name":"phone-20","id":"00:1b:21:00:00:20"}],"more":false,"not_offered":["description","remote_port","remote_port_description","addresses"]}`},
		"no kind of an address":         {without(addresses + "3."), "list_mac_addresses", onPort2, `"vlans":[20]}],"more":false,"not_offered":["kind"]}`},
		"no class, not switched on":     {without(power+"1.1.1.10.", power+"1.1.1.3."), "list_power_ports", `{"offset":3}`, `"items":[{"unit":1,"port_number":4,"state":"disabled"}],"more":false,"not_offered":["enabled","class"],"power_supplies"`},
		"no power of the units":         {without(power + "1.3."), "list_power_ports", `{"offset":4}`, `"items":[],"more":false,"not_offered":["power_supplies"]}`},
		"not how much is used":          {without(power + "1.3.1.1.4."), "list_power_ports", `{"offset":4}`, `"items":[],"more":false,"not_offered":["consumed_watts"],"power_supplies":[{"unit":1,"supply_watts":370}]}`},
		"not how much there is":         {without(power + "1.3.1.1.2."), "list_power_ports", `{"offset":4}`, `"items":[],"more":false,"not_offered":["supply_watts"],"power_supplies":[{"unit":1,"consumed_watts":6}]}`},
		"very many units": {func(v mock.Values) {
			for i := range 11_000 {
				v.Set(fmt.Sprintf("%s1.3.1.1.2.%d", power, 10+i), "gauge", 370)
			}
		}, "list_power_ports", `{}`, "the answer would be too long"},
		"very many VLANs for one address": {func(v mock.Values) {
			for id := range 4000 {
				v.Set(fmt.Sprintf("%s%d", vlanTable, 40+id), "gauge", 1030)
			}
			for i := range 60 {
				v.Address(30, fmt.Sprintf("2.0.0.0.0.%d", i), 25)
			}
		}, "list_mac_addresses", `{}`, "the answer would be too long"},
		"very many addresses of a neighbor": {func(v mock.Values) {
			for i := range 27_000 {
				v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.2.1.3.900.7.1.1.4.10.1.%d.%d", i/256, i%256), "int", 2)
			}
		}, "list_neighbors", `{}`, "the answer would be too long"},
		"no hardware address": {func(mock.Values) {}, "list_mac_addresses", `{"mac":"phone-20"}`, "12 hexadecimal digits"},
	} {
		v := mock.Switch()
		c.change(v)
		if got := ask(t, v.Handler())(c.tool, c.args); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s %s\n got %s\nwant %s", name, c.tool, c.args, got, c.want)
		}
	}
}

// When the switch doesn't answer the question about the typed texts, nobody knows whether a port is right.
func TestTypedTextsNotRead(t *testing.T) {
	v := mock.Switch()
	v.Set("1.0.8802.1.1.2.1.3.7.1.4.7", "text", "1/1/3")
	h := v.Handler()
	got := ask(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "1.3.6.1.2.1.31.1.1.1.18") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		h.ServeHTTP(w, r)
	}))("list_neighbors", `{}`)
	if !strings.HasPrefix(got, "error: ") {
		t.Errorf("got %s", got)
	}
}

func TestTenThousandAddresses(t *testing.T) {
	v := mock.Switch()
	for i := range 10_000 {
		v.Address(30, fmt.Sprintf("2.0.0.0.%d.%d", i/256, i%256), 25)
	}
	call := ask(t, v.Handler())
	seen := map[string]bool{}
	for offset := 0; ; offset += 500 {
		if offset > 0 && offset < 10_000 {
			continue // each page reads the whole table: the first and the last one are enough
		}
		var p struct {
			Total int
			More  bool
			Items []struct{ MAC, Port string }
		}
		got := call("list_mac_addresses", fmt.Sprintf(`{"port":"1/1/25","limit":500,"offset":%d}`, offset))
		if err := json.Unmarshal([]byte(got), &p); err != nil || p.Total != 10_001 {
			t.Fatalf("%d addresses, %v: %.200s", p.Total, err, got)
		}
		for _, a := range p.Items {
			seen[a.MAC] = true
		}
		if !p.More {
			break
		}
	}
	if len(seen) != 501 || !seen["02:00:00:00:27:0f"] {
		t.Errorf("two pages have %d addresses, want 501 with the last one", len(seen))
	}
}

// Many neighbors on many interfaces must not take the time of every pair.
func TestManyNeighbors(t *testing.T) {
	v := mock.Switch()
	for i := range 16_000 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", 1000+i), "int", 1)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.1.%d", 1000+i), "text", fmt.Sprintf("%0200d", i))
		v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.3.7.1.4.%d", 1000+i), "text", fmt.Sprintf("%0200d", i))
		v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.5.900.%d.1", 1000+i), "hex", "001b21000020")
	}
	// The longest time between two requests, or behind the last one. That is the work of the relay alone, so a slow computer
	// matters less than in the time of all requests.
	var mu sync.Mutex
	var pause time.Duration
	last, all := time.Now(), v.Handler()
	paused := func() {
		mu.Lock()
		defer mu.Unlock()
		pause, last = max(pause, time.Since(last)), time.Now()
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paused()
		all.ServeHTTP(w, r)
	})
	call := askWith(t, &mock.Agent{Community: "made-up"}, h, snmp.Config{Community: "made-up"}) // with SNMPv3 the relay asks for shorter answers
	if got := call("list_neighbors", `{"limit":1}`); !strings.Contains(got, `"total":16002`) {
		t.Errorf("%.300s", got)
	}
	if paused(); pause > 10*time.Second { // comparing each with each takes more than two minutes
		t.Errorf("it took %s", pause)
	}
}

// A switch goes on learning addresses while the relay reads. One that comes between the ports and the kinds is no gap.
func TestAddressLearnedWhileReading(t *testing.T) {
	const port, kind, row = "1.3.6.1.2.1.17.7.1.2.2.1.2.", "1.3.6.1.2.1.17.7.1.2.2.1.3.", "1.0.94.1.2."
	for name, c := range map[string]struct {
		learned, without int // how many addresses come in between, and how many of them have no port
		gap              bool
		most             int // requests more than without them
		fails            string
	}{
		"nothing new":             {0, 0, false, 0, ""},
		"three with their ports":  {3, 0, false, 3, ""},
		"one that shows no port":  {3, 3, true, 1, ""},
		"more than are worth it":  {201, 0, true, 0, ""},
		"the most that are asked": {200, 0, false, 200, ""},
		"an error for the second": {3, 0, true, 2, "0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			before, after := mock.Switch(), mock.Switch()
			for i := range c.learned {
				id := fmt.Sprint(row, i/200, ".", i%200)
				after.Set(kind+id, "int", 3)
				if i >= c.without {
					after.Set(port+id, "int", 1+i%3)
				}
			}
			var later atomic.Bool
			first, second := before.Handler(), after.Handler()
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Query().Get("oid"), strings.TrimSuffix(kind, ".")) {
					later.Store(true)
				}
				if c.fails != "" && r.URL.Path == "/get" && strings.HasSuffix(r.URL.Query().Get("oid"), row+c.fails) {
					http.Error(w, "no", http.StatusInternalServerError)
				} else if later.Load() {
					second.ServeHTTP(w, r)
				} else {
					first.ServeHTTP(w, r)
				}
			})
			a := agent("a-long-password")
			got := askWith(t, a, h, snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"})("list_mac_addresses", `{"limit":500}`)
			gets := 0
			for _, kind := range a.Seen() {
				if kind == "get" {
					gets++
				}
			}
			if strings.Contains(got, `"some addresses"`) != c.gap || gets != c.most {
				t.Errorf("%d single requests, %s", gets, got[max(0, len(got)-300):])
			}
			if got := strings.Count(got, `"kind":"learned"`) - strings.Count(got, `"mac":"00:1b:21:`); !c.gap && got != c.learned {
				t.Errorf("%d new addresses, want %d", got, c.learned)
			}
			if c.fails != "" && (!strings.Contains(got, `"mac":"00:5e:01:02:00:00","port":"1/1/1"`) || !strings.Contains(got, `"mac":"00:1b:21:`)) {
				t.Errorf("the others are gone: %s", got[:min(900, len(got))])
			}
			for i := range c.learned {
				want := fmt.Sprintf(`"mac":"00:5e:01:02:%02x:%02x","port":"1/1/%d"`, i/200, i%200, 1+i%3)
				if !c.gap && !strings.Contains(got, want) {
					t.Errorf("no %s in %s", want, got[:min(900, len(got))])
					break
				}
			}
		})
	}
}

// With a Besfort server the relay looks once a minute whether a switch answers, so it asks for little.
func TestCheckAsksForLittle(t *testing.T) {
	stack := mock.Switch()
	for i := range 300 { // parts of the switch that are no unit
		stack.Set(fmt.Sprintf("1.3.6.1.2.1.47.1.1.1.1.5.%d", i+3), "int", 10)
	}
	stack.Set("1.3.6.1.2.1.47.1.1.1.1.5.0", "int", 10) // one stands before the unit
	stack.Set("1.3.6.1.2.1.47.1.1.1.1.10.0", "text", "7.7.7")
	none := mock.Values{}
	none.Set("1.3.6.1.2.1.1.1.0", "text", "a small one")
	silent := mock.Values{}
	silent.Set("1.3.6.1.2.1.2.2.1.2.1", "text", "port 1")
	for name, c := range map[string]struct {
		values  mock.Values
		version string
		wrong   string
		most    int
	}{
		"many parts": {stack, "4.2.1", "", 3},
		"no units":   {none, "", "", 2},
		"no name":    {silent, "", "it does not even tell its name", 1},
	} {
		a := agent("a-long-password")
		conn, err := switches.New(open(t, a, c.values.Handler(), snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"}))
		if err != nil {
			t.Fatal(err)
		}
		version, err := conn.Devices()[0].Check(t.Context())
		if version != c.version || (err == nil) != (c.wrong == "") || err != nil && !strings.Contains(err.Error(), c.wrong) || len(a.Seen()) != c.most {
			t.Errorf("%s: %q, %v, requests %v", name, version, err, a.Seen())
		}
	}
}
