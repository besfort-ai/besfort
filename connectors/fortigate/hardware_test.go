// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

func TestHardwareAddress(t *testing.T) {
	t.Parallel()
	type list = []map[string]any
	later, before := time.Now().Add(time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
	arp := func(ip, mac string) map[string]any {
		return map[string]any{"ip": ip, "age": 1, "mac": mac, "interface": "port2"}
	}
	lease := func(ip, mac, name string, ends int64) map[string]any {
		return map[string]any{"ip": ip, "mac": mac, "hostname": name, "expire_time": ends, "status": "leased", "interface": "port2"}
	}
	const pc, other, third = "02:00:5e:00:10:47", "02:00:5e:00:10:48", "02:00:5e:00:10:49"
	for name, c := range map[string]struct {
		ask    string
		table  list
		leases list
		want   string // answer, and each computer as ip mac name seen_in
		notes  []string
		not    []string
	}{
		"in both lists": {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", pc), arp("192.0.2.48", other)}, list{lease("192.0.2.47", pc, "PC-7", later)},
			"found: 192.0.2.47 " + pc + " PC-7 [ARP table DHCP lease]", []string{"what the computer says about itself"}, []string{other, "192.0.2.48", "Not found", "other_ip_addresses"}},
		"only in the ARP table":          {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", "02-00-5E-00-10-47")}, nil, "found: 192.0.2.47 " + pc + "  [ARP table]", nil, nil},
		"only a lease":                   {`{"ip_address":"192.0.2.47"}`, nil, list{lease("192.0.2.47", pc, "PC-7", later)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease]", nil, []string{"is_over", "ip_now_at_another_address"}},
		"by name":                        {`{"computer_name":"pc-7"}`, list{arp("192.0.2.47", pc)}, list{lease("192.0.2.47", pc, "PC-7", later), lease("192.0.2.48", other, "PC-77", later)}, "found: 192.0.2.47 " + pc + " PC-7 [ARP table DHCP lease]", nil, []string{"PC-77", other}},
		"by name with a domain":          {`{"computer_name":"pc-7.example.com."}`, nil, list{lease("192.0.2.47", pc, "PC-7.example.com", later), lease("192.0.2.48", other, "PC-7", later)}, "found: 192.0.2.47 " + pc + " PC-7.example.com [DHCP lease]", nil, []string{other}},
		"the lease has the domain":       {`{"computer_name":"PC-7"}`, nil, list{lease("192.0.2.47", pc, "pc-7.example.com", later)}, "not found:", []string{"only a whole name, with the domain when there is one"}, []string{pc}},
		"the question has the domain":    {`{"computer_name":"pc-7.example.com"}`, nil, list{lease("192.0.2.47", pc, "PC-7", later)}, "not found:", nil, []string{pc}},
		"digits before a dot":            {`{"computer_name":"192.0.2.47:443"}`, nil, list{lease("192.0.2.48", other, "192", later)}, "not found:", nil, []string{other}},
		"an old lease and a running one": {`{"ip_address":"192.0.2.47"}`, nil, list{lease("192.0.2.47", pc, "PC-7", later), lease("192.0.2.47", pc, "PC-OLD", before)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease]", nil, []string{"PC-OLD", "is_over"}},
		"the other way round":            {`{"ip_address":"192.0.2.47"}`, nil, list{lease("192.0.2.47", pc, "PC-OLD", before), lease("192.0.2.47", pc, "PC-7", later)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease]", nil, []string{"PC-OLD", "is_over"}},
		"a lease without an end":         {`{"ip_address":"192.0.2.47"}`, nil, list{lease("192.0.2.47", pc, "PC-7", 0), lease("192.0.2.47", pc, "PC-OLD", before)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease]", nil, []string{"PC-OLD", "is_over"}},
		"another domain":                 {`{"computer_name":"pc-7.example.com"}`, nil, list{lease("192.0.2.47", pc, "pc-7.example.net", later)}, "not found:", nil, []string{pc}},
		"a part of a name":               {`{"computer_name":"PC"}`, nil, list{lease("192.0.2.47", pc, "PC-7", later), lease("192.0.2.48", other, "", later)}, "not found:", []string{"does not mean that the computer is not there", "name no port, also not as a guess"}, []string{pc, "PC-7", "what the computer says"}},
		"two with the same name":         {`{"computer_name":"iPhone"}`, nil, list{lease("192.0.2.47", pc, "iPhone", later), lease("192.0.2.48", other, "iPhone", later)}, "several: 192.0.2.47 " + pc + " iPhone [DHCP lease], 192.0.2.48 " + other + " iPhone [DHCP lease]", []string{"do not pick one"}, nil},
		"one computer, two networks":     {`{"computer_name":"PC-7"}`, nil, list{lease("192.0.2.47", pc, "PC-7", later), lease("198.51.100.47", pc, "PC-7", later)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease], 198.51.100.47 " + pc + " PC-7 [DHCP lease]", nil, nil},
		"the address moved on": {`{"computer_name":"PC-7"}`, list{arp("192.0.2.47", other)}, list{lease("192.0.2.47", pc, "PC-7", before)},
			"found: 192.0.2.47 " + pc + " PC-7 [DHCP lease] over replaced", []string{"ip_now_at_another_address: ", "is_over"}, []string{other}},
		"the address moved on, asked by address": {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", other)}, list{lease("192.0.2.47", pc, "PC-7", before)},
			"several: 192.0.2.47 " + other + "  [ARP table], 192.0.2.47 " + pc + " PC-7 [DHCP lease] over replaced", []string{"do not pick one", "is_over"}, nil},
		"two use one address": {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", other), arp("192.0.2.47", pc)}, nil, "several: 192.0.2.47 " + other + "  [ARP table], 192.0.2.47 " + pc + "  [ARP table]", nil, nil},
		"behind a router":     {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", pc), arp("192.0.2.48", pc), arp("192.0.2.49", pc), arp("192.0.2.50", third)}, nil, "found: 192.0.2.47 " + pc + "  [ARP table] +2", []string{"it is a router or a server"}, []string{"192.0.2.48"}},
		"no answer yet":       {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", "00:00:00:00:00:00")}, nil, "not found:", []string{"without an IP address or without a hardware address"}, []string{"00:00"}},
		"for all computers":   {`{"ip_address":"192.0.2.255"}`, list{arp("192.0.2.255", "ff:ff:ff:ff:ff:ff")}, nil, "not found:", nil, []string{"ff:ff"}},
		"no hardware address": {`{"ip_address":"192.0.2.47"}`, list{{"ip": "192.0.2.47"}, {"mac": pc}}, nil, "not found:", []string{"can be incomplete"}, []string{pc}},
		"a second one uses the address": {`{"computer_name":"PC-7"}`, list{arp("192.0.2.47", pc), arp("192.0.2.47", other)}, list{lease("192.0.2.47", pc, "PC-7", later)},
			"found: 192.0.2.47 " + pc + " PC-7 [ARP table DHCP lease] shared", []string{"a second computer uses the same IP address"}, []string{other}},
		"a name with signs nobody sees": {`{"computer_name":"PC-7"}`, nil, list{lease("192.0.2.47", pc, "\u200bPC\x00-7", later)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease]", nil, nil},
		"a router, asked by name":       {`{"computer_name":"PC-7"}`, list{arp("192.0.2.47", pc), arp("192.0.2.48", pc)}, list{lease("192.0.2.47", pc, "PC-7", later)}, "found: 192.0.2.47 " + pc + " PC-7 [ARP table DHCP lease] +1", []string{"it is a router or a server"}, nil},
		"an unclear lease":              {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", pc)}, list{{"hostname": "PC-7"}}, "found: 192.0.2.47 " + pc + "  [ARP table]", []string{"can be incomplete"}, nil},
		"there now, with an old lease":  {`{"ip_address":"192.0.2.47"}`, list{arp("192.0.2.47", pc)}, list{lease("192.0.2.47", pc, "PC-7", before)}, "found: 192.0.2.47 " + pc + " PC-7 [ARP table DHCP lease] over", []string{"lease_is_over: "}, nil},
		"only an old lease":             {`{"ip_address":"192.0.2.47"}`, nil, list{lease("192.0.2.47", pc, "PC-7", before)}, "found: 192.0.2.47 " + pc + " PC-7 [DHCP lease] over", []string{"lease_is_over: "}, nil},
		"nothing":                       {`{"ip_address":"192.0.2.47"}`, nil, nil, "not found:", nil, []string{"incomplete"}},
	} {
		t.Run(name, func(t *testing.T) {
			conn, m := lab(t, time.Now())
			if c.table == nil {
				c.table = list{}
			}
			if c.leases == nil {
				c.leases = list{}
			}
			if err := m.SetResults(fortigate.PathARP, c.table); err != nil {
				t.Fatal(err)
			}
			if err := m.SetResults(fortigate.PathDHCP, c.leases); err != nil {
				t.Fatal(err)
			}
			got, note, text := hardware(t, conn, c.ask)
			if got != c.want {
				t.Errorf("the answer is\n%s\nand not\n%s", got, c.want)
			}
			for _, want := range c.notes {
				if !strings.Contains(note, want) {
					t.Errorf("%q is missing in the note: %s", want, note)
				}
			}
			for _, not := range c.not {
				if strings.Contains(text, not) {
					t.Errorf("%q is in %s", not, text)
				}
			}
		})
	}
}

// hardware asks, and returns the answer in one line, its note, and all of it.
func hardware(t *testing.T, conn *fortigate.Connector, ask string) (short, note, text string) {
	t.Helper()
	out, err := toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(ask))
	if err != nil {
		t.Fatal(err)
	}
	a := out.(*fortigate.HardwareAnswer)
	var all []string
	for _, f := range a.Found {
		one := fmt.Sprintf("%s %s %s %s", f.IP, f.MAC, f.Name, f.SeenIn)
		if f.LeaseOver {
			one += " over"
		}
		if f.Shared {
			one += " shared"
		}
		if f.Replaced {
			one += " replaced"
		}
		if f.OtherIPs > 0 {
			one += fmt.Sprintf(" +%d", f.OtherIPs)
		}
		all = append(all, one)
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(a.Answer + ": " + strings.Join(all, ", ")), a.Note, string(b)
}

// An answer never has the whole list, also when all computers have the same name.
func TestHardwareAddressOfMany(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	var leases []map[string]any
	for i := range 50 {
		leases = append(leases, map[string]any{"ip": fmt.Sprintf("192.0.2.%d", i+1), "mac": fmt.Sprintf("02:00:5e:00:10:%02x", i), "hostname": "iPhone", "expire_time": 4102444800})
	}
	if err := m.SetResults(fortigate.PathDHCP, leases); err != nil {
		t.Fatal(err)
	}
	out, err := toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(`{"computer_name":"iphone"}`))
	if a, ok := out.(*fortigate.HardwareAnswer); err != nil || !ok || a.Answer != "several" || len(a.Found) != 20 || a.More != 30 {
		t.Errorf("%+v, %v", out, err)
	}
	// The one that is there now never falls out of the list. Second is the one with a running lease.
	for i := range leases {
		leases[i]["expire_time"] = 1
	}
	leases[40]["expire_time"] = 4102444800
	leases[41]["expire_time"] = 4102444800 // but somebody else has its address now
	leases[44]["ip"] = "198.51.100.45"     // over, and the computer is there with another address
	if err := m.SetResults(fortigate.PathDHCP, leases); err != nil {
		t.Fatal(err)
	}
	if err := m.SetResults(fortigate.PathARP, []map[string]any{{"ip": "192.0.2.50", "mac": "02:00:5e:00:10:31"}, {"ip": "192.0.2.42", "mac": "02:00:5e:00:10:ff"}, {"ip": "192.0.2.45", "mac": "02:00:5e:00:10:2c"}}); err != nil {
		t.Fatal(err)
	}
	out, err = toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(`{"computer_name":"iphone"}`))
	if a, ok := out.(*fortigate.HardwareAnswer); err != nil || !ok || a.Found[0].IP != "192.0.2.50" || a.Found[1].IP != "198.51.100.45" || a.Found[2].IP != "192.0.2.41" || a.Found[3].IP != "192.0.2.1" || !strings.Contains(a.Note, "how many more fit") || !strings.Contains(a.Note, "come first") {
		t.Errorf("%+v, %v", out, err)
	}
	// Eleven are there now, and the FortiGate lists two old leases of each before the new one. All eleven are in the answer.
	leases = nil
	var table []map[string]any
	for i := range 11 {
		mac := fmt.Sprintf("02:00:5e:00:10:%02x", i)
		for old := range 2 {
			leases = append(leases, map[string]any{"ip": fmt.Sprintf("198.51.100.%d", 2*i+old+1), "mac": mac, "hostname": "iPhone", "expire_time": 1})
		}
		leases = append(leases, map[string]any{"ip": fmt.Sprintf("192.0.2.%d", i+1), "mac": mac, "hostname": "iPhone", "expire_time": 4102444800})
		table = append(table, map[string]any{"ip": fmt.Sprintf("192.0.2.%d", i+1), "mac": mac})
	}
	if err := errors.Join(m.SetResults(fortigate.PathDHCP, leases), m.SetResults(fortigate.PathARP, table)); err != nil {
		t.Fatal(err)
	}
	out, err = toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(`{"computer_name":"iphone"}`))
	a, ok := out.(*fortigate.HardwareAnswer)
	if err != nil || !ok || len(a.Found) != 20 || a.More != 13 {
		t.Fatalf("%+v, %v", out, err)
	}
	for i, f := range a.Found[:11] {
		if f.IP != fmt.Sprintf("192.0.2.%d", i+1) {
			t.Errorf("number %d is %s", i+1, f.IP)
		}
	}
	// The ARP table is empty, or has only another computer. Then nobody comes first.
	for _, table := range [][]map[string]any{{}, {{"ip": "192.0.2.200", "mac": "02:00:5e:00:10:ff"}}} {
		if err := m.SetResults(fortigate.PathARP, table); err != nil {
			t.Fatal(err)
		}
		out, err = toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(`{"computer_name":"iphone"}`))
		if a, ok := out.(*fortigate.HardwareAnswer); err != nil || !ok || a.More != 13 || !strings.Contains(a.Note, "how many more fit") || strings.Contains(a.Note, "come first") {
			t.Errorf("%+v, %v", out, err)
		}
	}
	// Without the ARP table nobody knows who is there.
	m.Hidden[fortigate.PathARP] = true
	out, err = toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(`{"computer_name":"iphone"}`))
	if a, ok := out.(*fortigate.HardwareAnswer); err != nil || !ok || a.More == 0 || strings.Contains(a.Note, "come first") {
		t.Errorf("%+v, %v", out, err)
	}
}

func TestHardwareAddressAsksForOne(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	for args, want := range map[string]string{
		`{}`: "pass either", `{"ip_address":"192.0.2.47","computer_name":"PC-7"}`: "pass either", `{"computer_name":" . "}`: "pass either",
		`{"ip_address":"192.0.2.0/24"}`: "must be one IP address", `{"ip_address":"PC-7"}`: "must be one IP address", `{"ip_address":"2001:db8::1"}`: "must be IPv4",
		`{"computer_name":"192.0.2.47"}`: "as ip_address", `{"computer_name":" 192.0.2.47. "}`: "as ip_address", `{"computer_name":"192.0.2.47/32"}`: "as ip_address", `{"computer_name":"192.0.2.470"}`: "as ip_address",
		`{"computer_name":"192.0.2.\u200b47"}`: "as ip_address", `{"computer_name":"2001:db8::1"}`: "as ip_address", `{"computer_name":"02:00:5e:00:10:47"}`: "a hardware address already", `{"computer_name":"0200.5e00.1047"}`: "a hardware address already",
		`{"computer_name":"2001:db8::/32"}`: "as ip_address", `{"computer_name":"[2001:db8::1]"}`: "as ip_address",
	} {
		if out, err := toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(args)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, %v", args, out, err)
		}
	}
	if n := m.Requests["GET"]; n != 0 {
		t.Errorf("the FortiGate was asked %d times", n)
	}
}

// One of the two lists is enough for an address, but a name is only in the leases.
func TestHardwareAddressWithoutAList(t *testing.T) {
	t.Parallel()
	call := func(ask string, hidden ...string) (*fortigate.HardwareAnswer, error) {
		conn, m := lab(t, time.Now())
		for _, path := range hidden {
			m.Hidden[path] = true
		}
		out, err := toolByName(t, conn, "find_hardware_address").Call(t.Context(), json.RawMessage(ask))
		a, _ := out.(*fortigate.HardwareAnswer)
		return a, err
	}
	const ip, name = `{"ip_address":"192.168.10.47"}`, `{"computer_name":"PC-BOOKS-07"}`
	for _, c := range []struct{ ask, hidden, notRead, seen string }{{ip, fortigate.PathDHCP, "DHCP leases: ", "ARP table"}, {ip, fortigate.PathARP, "ARP table: ", "DHCP lease"}, {name, fortigate.PathARP, "ARP table: ", "DHCP lease"}} {
		a, err := call(c.ask, c.hidden)
		if err != nil || a.Answer != "found" || len(a.NotRead) != 1 || !strings.HasPrefix(a.NotRead[0], c.notRead) || !slices.Equal(a.Found[0].SeenIn, []string{c.seen}) {
			t.Errorf("%s without %s: %+v, %v", c.ask, c.hidden, a, err)
		}
	}
	if a, err := call(name, fortigate.PathDHCP); err == nil || !strings.Contains(err.Error(), "ask with ip_address") {
		t.Errorf("a name without the leases: %+v, %v", a, err)
	}
	if a, err := call(ip, fortigate.PathDHCP, fortigate.PathARP); err == nil {
		t.Errorf("without both lists: %+v", a)
	}
}
