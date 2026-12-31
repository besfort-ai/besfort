// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// With hide_users_and_public_addresses, the name of a client stays in the relay, and nobody can guess it.
func TestNamesStayAtHome(t *testing.T) {
	sim, c, _, _ := startWith(t, nil, true)
	sim.Answers["sites"].(list)[0].(object)["name"] = "Office anna@example.com"
	sim.Answers[office+"devices"].(list)[0].(object)["name"] = "AP of ben@example.com"
	ap := sim.Answers[office+"devices"].(list)[0].(object)["id"]
	client := func(id, name, address, mac string) object {
		return object{"id": id, "name": name, "type": "WIRELESS", "ipAddress": address, "macAddress": mac, "uplinkDeviceId": ap}
	}
	// In UniFi's order the names go up, and the IDs don't.
	sim.Answers[office+"clients"] = list{
		client("f", "00-53-00-AA-00-01", "10.0.0.1", "00:53:00:aa:00:01"),
		client("e", "00:53:00:aa:00:77", "10.0.0.2", "00:53:00:aa:00:02"), // the address of another thing
		client("d", "10.0.0.3", "10.0.0.3", ""),
		client("c", "198.51.100.7", "198.51.100.7", ""),
		client("b", "Anna's phone", "10.0.0.5", ""),
		client("a2", "Anna's phone", "10.0.0.6", ""),
		client("a1", "carl@example.com", "10.0.0.7", ""),
		client("a0", "password=Hunter2-zebra", "10.0.0.8", ""),
	}
	s := guard.NewStandIns("abc")
	ask := func(tool, args string) (string, error) {
		t.Helper()
		got, err := callWith(guard.WithStandIns(t.Context(), s), t, c, tool, args)
		d := c.Devices()[0].Hide
		if d == nil {
			t.Fatal("the device doesn't say that it hides names")
		}
		h := &guard.Hide{StandIns: s, Users: d.Users, Comments: d.Comments}
		if err != nil {
			text, _ := h.Error(err)
			return text, err
		}
		res, err := h.CheckContext(t.Context(), json.RawMessage(got), 0)
		if err != nil {
			t.Fatal(err)
		}
		return string(res.JSON), nil
	}
	type row struct {
		Name    string `json:"name"`
		Address string `json:"address"`
		To      string `json:"connected_to"`
	}
	rows := func(args string) (out []row, whole string) {
		t.Helper()
		got, err := ask("list_connected_clients", args)
		var p struct{ Items []row }
		if err := errors.Join(err, json.Unmarshal([]byte(got), &p)); err != nil {
			t.Fatalf("%s: %v %s", args, err, got)
		}
		return p.Items, got
	}
	all, whole := rows(`{}`)
	want := [][2]string{{"", "10.0.0.8"}, {"", "10.0.0.7"}, {"", "10.0.0.6"}, {"", "10.0.0.5"}, {"public-abc-1", "public-abc-1"}, {"10.0.0.3", "10.0.0.3"}, {"", "10.0.0.2"}, {"00-53-00-AA-00-01", "10.0.0.1"}}
	if len(all) < len(want) {
		t.Fatal(whole)
	}
	for i, w := range want {
		if got := all[i]; got.Address != w[1] || w[0] != "" && got.Name != w[0] || !strings.HasPrefix(got.To, "AP of mail-abc-") {
			t.Errorf("%d: %+v", i, got)
		}
	}
	if !strings.Contains(all[0].Name, "removed by relay") || !strings.HasPrefix(all[1].Name, "mail-abc-") || !strings.HasPrefix(all[2].Name, "user-abc-") || all[2].Name != all[3].Name || !strings.HasPrefix(all[6].Name, "user-abc-") || all[6].Name == all[2].Name {
		t.Errorf("%+v", all)
	}
	for _, tool := range []string{"list_connected_clients", "list_network_devices", "list_wifi_networks", "list_vlans", "get_device_status", "review_wifi"} {
		got, err := ask(tool, `{}`)
		if err != nil {
			t.Fatal(tool, err)
		}
		for _, no := range []string{"Anna", "anna", "ben@", "carl", "zebra", "00:77", "198.51"} {
			if strings.Contains(got, no) {
				t.Errorf("%s has %q: %s", tool, no, got)
			}
		}
	}

	// A search finds a name only by what stands for it. The answer to a guess says nothing.
	const hint = "This console hides the names of connected clients."
	for search, n := range map[string]int{"Anna": 0, "Anna's phone": 0, "carl": 0, "ben@": 0, "Hunter2": 0, "password=Hunter2-zebra": 0, "00:77": 0, all[2].Name: 2, strings.ToUpper(all[2].Name): 2, strings.TrimRight(all[2].Name, "0123456789"): 0,
		all[1].Name: 1, "10.0.0.5": 1, "public-abc-1": 1, "ap of": 8} {
		args, _ := json.Marshal(map[string]string{"search": search})
		got, whole := rows(string(args))
		if len(got) != n || !strings.Contains(whole, hint) {
			t.Errorf("%q: %s", search, whole)
		}
	}
	if strings.Contains(whole, hint) {
		t.Error("a hint about a search that nobody asked for")
	}
	if got, err := ask("list_connected_clients", `{"search":"user-xyz-1"}`); !errors.As(err, new(*sdk.ArgError)) || !strings.Contains(got, "didn't give since it started") {
		t.Errorf("%v %s", err, got)
	}

	// A site is asked for by the name that an answer shows.
	if got, err := ask("list_vlans", `{"site":"Office anna@example.com"}`); err == nil || strings.Contains(got, "anna") || !strings.Contains(got, "there are: Office mail-abc-") {
		t.Errorf("%v %s", err, got)
	} else {
		shown := strings.Split(strings.SplitAfter(got, "there are: ")[1], ",")[0]
		if got, err := ask("list_vlans", `{"site":"`+shown+`"}`); err != nil {
			t.Errorf("%s: %v %s", shown, err, got)
		}
	}

	// Without what stands for the names, there are none.
	if got, err := call(t, c, "list_connected_clients", `{}`); err != nil || strings.Contains(got, "Anna") || !strings.Contains(got, `"name":"(name not shown)"`) {
		t.Errorf("%v %s", err, got)
	}
	if d := unifiUnusable(t).Devices()[0]; d.Hide == nil {
		t.Error("a console that can't be asked doesn't say that it hides names")
	}
}

func unifiUnusable(t *testing.T) *unifi.Connector {
	t.Helper()
	c, err := unifi.New(unifi.Unusable(unifi.DeviceConfig{Name: "home", URL: "https://192.0.2.1", Hide: true}, errors.New("no key")))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
