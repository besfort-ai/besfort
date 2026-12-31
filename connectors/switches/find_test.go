// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	wanted    = "00:1b:21:00:00:01" // the PC behind 1/1/1 of the floor
	wantedOID = "0.27.33.0.0.1"
	floor     = "001b210000ff"
	core      = "001b21000099"
)

// find asks several simulated switches where the address is.
func find(t *testing.T, address string, all map[string]http.Handler, more ...*switches.Client) (*switches.Found, error) {
	t.Helper()
	clients := more
	for name, h := range all {
		clients = append(clients, named(t, name, h))
	}
	c, err := switches.New(clients...)
	if err != nil {
		t.Fatal(err)
	}
	return c.Find(t.Context(), address)
}

// where is the answer in one line.
func where(f *switches.Found) string {
	line := f.Answer
	for _, p := range f.Ports {
		line += fmt.Sprintf(" [%s %s %v +%d]", p.Device, p.Port, p.VLANs, p.Others)
	}
	for _, p := range f.Between {
		line += fmt.Sprintf(" (%s %s to %s)", p.Device, p.Port, p.LeadsTo)
	}
	return line
}

// coreSwitch sees the address behind 1/1/25, where the switch with this chassis is.
func coreSwitch(neighbor string) mock.Values {
	v := mock.Switch()
	v.Chassis(core)
	v.Address(10, wantedOID, 25)
	v.Neighbor(9, "1/1/25", neighbor, "sw-floor-1", "Made-up switch", "192.0.2.2")
	return v
}

// lacking takes out all values whose name begins like this.
func lacking(v mock.Values, begin ...string) mock.Values {
	for name := range v {
		if slices.ContainsFunc(begin, func(b string) bool { return strings.HasPrefix(name, b) }) {
			delete(v, name)
		}
	}
	return v
}

// second adds another neighbor to port 1/1/25.
func second(v mock.Values, chassis string) {
	v.Set("1.0.8802.1.1.2.1.4.1.1.4.900.9.2", "int", 4)
	v.Set("1.0.8802.1.1.2.1.4.1.1.5.900.9.2", "hex", chassis)
}

func TestFind(t *testing.T) {
	// The third switch is behind the floor: floor 1/1/25 leads to the core, and 1/1/3 to the desk.
	behind := func() (mock.Values, mock.Values) {
		f, desk := mock.Switch(), mock.Switch()
		f.Address(10, wantedOID, 3)
		f.Neighbor(8, "1/1/3", "001b21000077", "sw-desk", "Made-up switch", "192.0.2.3")
		desk.Chassis("001b21000077")
		desk.Neighbor(9, "1/1/25", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
		return f, desk
	}
	// The device on port 1/1/3 of core says that it is the switch floor, with the same port as the real one.
	liar := func() mock.Values {
		c := coreSwitch(floor)
		c.Address(10, wantedOID, 3)
		c.Neighbor(8, "1/1/3", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
		return c
	}
	group := func(v mock.Values, name string, of ...int) mock.Values {
		v.Set("1.3.6.1.2.1.2.2.1.8.900", "int", 1)
		v.Set("1.3.6.1.2.1.31.1.1.1.1.900", "text", name)
		v.Set("1.3.6.1.2.1.17.1.4.1.2.90", "int", 900)
		for _, index := range of {
			v.Set(fmt.Sprintf("1.2.840.10006.300.43.1.2.1.1.13.%d", index), "int", 900)
		}
		return v
	}
	for name, q := range map[string]struct {
		want string
		all  func() map[string]http.Handler
	}{
		"one switch": {"one port [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": mock.Switch().Handler()}
		}},
		"the way to it is left out": {"one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"over three switches": {"one port [desk 1/1/1 [10] +0] (core 1/1/25 to floor) (floor 1/1/3 to desk)", func() map[string]http.Handler {
			f, desk := behind()
			return map[string]http.Handler{"floor": f.Handler(), "core": coreSwitch(floor).Handler(), "desk": desk.Handler()}
		}},
		"the switch between is not in the relay": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": coreSwitch("001b21000055").Handler()}
		}},
		"the next switch did not see it": {"one port [core 1/1/25 [10] +1]", func() map[string]http.Handler {
			f := mock.Switch()
			for name := range f {
				if strings.HasSuffix(name, "."+wantedOID) {
					delete(f, name)
				}
			}
			return map[string]http.Handler{"floor": f.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"somebody says to be the other switch": {"several ports [core 1/1/3 [10] +0] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": liar().Handler()}
		}},
		"somebody says it on a later port": {"several ports [core 1/1/4 [10] +0] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := coreSwitch(floor)
			c.Address(10, wantedOID, 4)
			c.Neighbor(10, "1/1/4", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		// The same, and the relay can't place the real port of the uplink.
		"somebody says it, and LLDP calls the uplink something else": {"several ports [core 1/1/3 [10] +0] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := liar()
			c.Set("1.0.8802.1.1.2.1.3.7.1.3.9", "text", "to the floor")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"somebody says it, behind many others on the uplink": {"several ports [core 1/1/3 [10] +0] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := liar()
			for i := range 40 {
				c.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.4.900.9.%d", 1+i), "int", 4)
				c.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.5.900.9.%d", 1+i), "hex", floor)
				c.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.7.900.9.%d", 1+i), "text", fmt.Sprintf("made-up %d", i))
			}
			c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.9.40", "text", "1/1/25")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"somebody says it in the second message": {"several ports [core 1/1/3 [10] +0] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := liar()
			c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.8.1", "text", "made-up")
			c.Set("1.0.8802.1.1.2.1.4.1.1.4.900.8.2", "int", 4)
			c.Set("1.0.8802.1.1.2.1.4.1.1.5.900.8.2", "hex", floor)
			c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.8.2", "text", "1/1/25")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"two cables of a port group with one name": {"one port [floor 1/1/1 [10] +0] (core Trk1 to floor)", func() map[string]http.Handler {
			c := group(coreSwitch(floor), "Trk1", 125, 103)
			c.Address(10, wantedOID, 90)
			c.Neighbor(8, "1/1/3", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
			c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.8.1", "text", "Trk1")
			c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.9.1", "text", "Trk1")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"two that name each other": {"several ports [core 1/1/25 [10] +1] [floor 1/1/25 [10] +1]", func() map[string]http.Handler {
			f := mock.Switch()
			f.Address(10, wantedOID, 25)
			return map[string]http.Handler{"floor": f.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"behind a port of its own and behind the other switch": {"several ports [floor 1/1/1 [10] +0] [floor 1/1/25 [20] +1] (core 1/1/25 to floor)", func() map[string]http.Handler {
			f := mock.Switch()
			f.Address(20, wantedOID, 25)
			return map[string]http.Handler{"floor": f.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"two ports with one name": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			v := coreSwitch(floor)
			v.Set("1.3.6.1.2.1.31.1.1.1.1.104", "text", "1/1/25")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": v.Handler()}
		}},
		"two ports with one name, the other one later": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			v := group(coreSwitch(floor), "1/1/25")
			v.Neighbor(11, "1/1/99", floor, "sw-floor-1", "Made-up switch", "192.0.2.2") // on a port that it doesn't have
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": v.Handler()}
		}},
		"three in a ring": {"several ports [a 1/1/25 [10] +1] [b 1/1/25 [10] +1] [c 1/1/25 [10] +1]", func() map[string]http.Handler {
			all, ids := map[string]http.Handler{}, []string{"001b21000001", "001b21000002", "001b21000003"}
			for i, name := range []string{"a", "b", "c"} {
				v := coreSwitch(ids[(i+1)%3])
				v.Chassis(ids[i])
				all[name] = v.Handler()
			}
			return all
		}},
		"two switches with one name over LLDP": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0] [other 1/1/1 [10] +0]", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "other": mock.Switch().Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"over a port group": {"one port [floor 1/1/1 [10] +0] (core Trk1 to floor)", func() map[string]http.Handler {
			v := group(coreSwitch(floor), "Trk1", 125)
			v.Address(10, wantedOID, 90)
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": v.Handler()}
		}},
		"the same address in two VLANs": {"one port [floor 1/1/1 [10 20] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(20, wantedOID, 1)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"on two ports of one switch": {"several ports [floor 1/1/1 [10] +0] [floor 1/1/3 [20] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(20, wantedOID, 3)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"the address of a switch itself": {"one port [floor  [10] +0] (core 1/1/25 to floor)", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(10, wantedOID, 0)
			v.Set("1.3.6.1.2.1.17.7.1.2.2.1.3.1010."+wantedOID, "int", 4)
			return map[string]http.Handler{"floor": v.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"VLANs in another order than their address tables": {"one port [floor 1/1/1 [10 20] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(20, wantedOID, 1)
			v.Set("1.3.6.1.2.1.17.7.1.4.2.1.3.0.10", "gauge", 1020)
			v.Set("1.3.6.1.2.1.17.7.1.4.2.1.3.0.20", "gauge", 1010)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"two addresses without a port are not on one port": {"port not known [floor  [10] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(10, wantedOID, 0)
			v.Address(10, "0.27.33.0.0.2", 0)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"behind a port that the next switch has no name for": {"several ports [core 1/1/25 [10] +1] [floor bridge port 77 [10] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(10, wantedOID, 77)
			return map[string]http.Handler{"floor": v.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"only one of the two names the other": {"several ports [core 1/1/25 [10] +1] [floor 1/1/25 [10] +1]", func() map[string]http.Handler {
			f := lacking(mock.Switch(), "1.0.8802.1.1.2.1.4.")
			f.Address(10, wantedOID, 25)
			return map[string]http.Handler{"floor": f.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"the next switch names nobody": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": lacking(mock.Switch(), "1.0.8802.1.1.2.1.4.").Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"an unknown switch with the name of the next": {"several ports [core 1/1/3 [10] +0] [floor 1/1/25 [10] +1]", func() map[string]http.Handler {
			f, c := lacking(mock.Switch(), "1.0.8802.1.1.2.1.4."), mock.Switch()
			f.Address(10, wantedOID, 25)
			c.Chassis(core)
			c.Address(10, wantedOID, 3)
			c.Neighbor(8, "1/1/3", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
			c.Neighbor(9, "1/1/25", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
			return map[string]http.Handler{"floor": f.Handler(), "core": c.Handler()}
		}},
		"in one of its VLANs the next switch did not see it": {"several ports [core 1/1/25 [10 20] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := coreSwitch(floor)
			c.Address(20, wantedOID, 25)
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"in both VLANs it did": {"several ports [floor 1/1/1 [10] +0] [floor 1/1/3 [20] +0] (core 1/1/25 to floor)", func() map[string]http.Handler {
			f, c := mock.Switch(), coreSwitch(floor)
			f.Address(20, wantedOID, 3)
			c.Address(20, wantedOID, 25)
			return map[string]http.Handler{"floor": f.Handler(), "core": c.Handler()}
		}},
		"each saw it in another VLAN": {"several ports [core 1/1/25 [20] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := lacking(coreSwitch(floor), "1.3.6.1.2.1.17.7.1.2.2.1.2.1010."+wantedOID, "1.3.6.1.2.1.17.7.1.2.2.1.3.1010."+wantedOID)
			c.Address(20, wantedOID, 25)
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"one of its tables has no VLAN": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			c := coreSwitch(floor)
			c.Address(40, wantedOID, 25)
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"two ports of one switch have the same name": {"several ports [floor 1/1/1 [10] +0] [floor 1/1/1 [20] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Set("1.3.6.1.2.1.31.1.1.1.1.103", "text", "1/1/1")
			v.Address(20, wantedOID, 3)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"the next switch has two ports with the name": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Set("1.3.6.1.2.1.31.1.1.1.1.103", "text", "1/1/1")
			return map[string]http.Handler{"floor": v.Handler(), "core": coreSwitch(floor).Handler()}
		}},
		"two switches call themselves like the one before": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0] [other 1/1/25 [10] +1]", func() map[string]http.Handler {
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": coreSwitch(floor).Handler(), "other": coreSwitch(floor).Handler()}
		}},
		"two ports without a name": {"several ports [floor bridge port 77 [10] +0] [floor bridge port 78 [20] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(10, wantedOID, 77)
			v.Address(20, wantedOID, 78)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"names of ports with capital letters": {"one port [floor 1/1/1 [10] +0] (core GigaPort25 to floor)", func() map[string]http.Handler {
			c := coreSwitch(floor)
			c.Set("1.3.6.1.2.1.31.1.1.1.1.125", "text", "GigaPort25")
			c.Set("1.0.8802.1.1.2.1.3.7.1.3.9", "text", "GigaPort25")
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
		}},
		"three switches on one cable box": {"one port [a 1/1/1 [10] +0] (b 1/1/25 to a) (c 1/1/25 to a)", func() map[string]http.Handler {
			all, ids := map[string]http.Handler{}, []string{"001b21000001", "001b21000002", "001b21000003"}
			for i, name := range []string{"a", "b", "c"} {
				v := lacking(mock.Switch(), "1.0.8802.1.1.2.1.4.", "1.3.6.1.2.1.17.7.1.2.2.1.2.1010."+wantedOID, "1.3.6.1.2.1.17.7.1.2.2.1.3.1010."+wantedOID)
				v.Chassis(ids[i])
				v.Neighbor(9, "1/1/25", ids[(i+1)%3], "x", "Made-up switch", "192.0.2.2")
				second(v, ids[(i+2)%3])
				v.Address(10, wantedOID, map[bool]int{true: 1, false: 25}[i == 0])
				all[name] = v.Handler()
			}
			return all
		}},
		"a cable from a switch to itself": {"several ports [floor 1/1/1 [10] +0] [floor 1/1/3 [20] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Address(20, wantedOID, 3)
			v.Neighbor(8, "1/1/3", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
			return map[string]http.Handler{"floor": v.Handler()}
		}},
		"switches without a name over LLDP": {"several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			v := mock.Switch()
			v.Chassis("")
			return map[string]http.Handler{"floor": v.Handler(), "core": coreSwitch("").Handler()}
		}},
		"a number of a port group that is too large": {"several ports [core Trk1 [10] +0] [floor 1/1/1 [10] +0]", func() map[string]http.Handler {
			v := group(coreSwitch(floor), "Trk1")
			v.Set("1.2.840.10006.300.43.1.2.1.1.13.125", "counter64", uint64(1)<<32+900)
			v.Address(10, wantedOID, 90)
			return map[string]http.Handler{"floor": mock.Switch().Handler(), "core": v.Handler()}
		}},
		"an entry that is not valid any more": {"not seen", func() map[string]http.Handler {
			v := mock.Switch()
			v.Set("1.3.6.1.2.1.17.7.1.2.2.1.3.1010."+wantedOID, "int", 2)
			return map[string]http.Handler{"floor": v.Handler()}
		}},
	} {
		f, err := find(t, "001B.2100.0001", q.all())
		var gaps map[string][]string
		if strings.HasPrefix(name, "two ports with one name") || strings.HasSuffix(name, "calls the uplink something else") { // so nobody knows at which of them the neighbor is
			gaps = map[string][]string{"core": {"the ports of some neighbors"}}
		}
		if err != nil || where(f) != q.want || f.MAC != wanted || f.NotRead != nil || !reflect.DeepEqual(f.Gaps, gaps) {
			t.Errorf("%s: %v\n got %s %+v\nwant %s %+v", name, err, where(f), f.Gaps, q.want, gaps)
		}
	}
	// Somebody typed the name of the uplink as the description of port 1/1/3 of core. It can be one of the two,
	// until LLDP calls port 1/1/3 by its name, too.
	typed := coreSwitch(floor)
	typed.Set("1.3.6.1.2.1.31.1.1.1.18.103", "text", "1/1/25")
	typed.Set("1.0.8802.1.1.2.1.3.7.1.2.9", "int", 3) // the id of the uplink is an address
	typed.Set("1.0.8802.1.1.2.1.3.7.1.3.9", "hex", "001b21000098")
	typed.Set("1.0.8802.1.1.2.1.3.7.1.4.9", "text", "1/1/25")
	f, err := find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "core": typed.Handler()})
	if err != nil || where(f) != "several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]" || !slices.Equal(f.Gaps["core"], []string{"the ports of some neighbors"}) {
		t.Errorf("a typed name of the uplink: %v %s %v", err, where(f), f.Gaps)
	}
	typed.Set("1.0.8802.1.1.2.1.3.7.1.4.8", "text", "1/1/3")
	f, err = find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "core": typed.Handler()})
	if err != nil || where(f) != "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)" || f.Gaps != nil {
		t.Errorf("a typed name of the uplink, and LLDP sends names: %v %s %v", err, where(f), f.Gaps)
	}
	// Two cables to a switch that doesn't name its ports: nothing says that one of them is wrong.
	c := coreSwitch(floor)
	c.Neighbor(8, "1/1/3", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
	f, err = find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "core": lacking(c, "1.0.8802.1.1.2.1.4.1.1.7.").Handler()})
	if err != nil || where(f) != "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)" || !slices.Equal(f.Gaps["core"], []string{"remote_port"}) {
		t.Errorf("two cables without names of ports: %v %s %+v", err, where(f), f.Gaps)
	}
	f, err = find(t, "00:1b:21:00:00:30", map[string]http.Handler{"floor": mock.Switch().Handler()})
	if err != nil || where(f) != "one port [floor 1/1/25 [30] +0]" || !slices.Equal(f.Ports[0].Neighbors, []string{"sw-core"}) || f.Ports[0].LeadsTo != "" {
		t.Errorf("behind a switch that the relay doesn't know: %v %+v", err, f.Ports[0])
	}
	// Without the VLAN nobody knows whether both switches mean the same.
	f, err = find(t, wanted, map[string]http.Handler{"floor": lacking(mock.Switch(), "1.3.6.1.2.1.17.7.1.4.2.").Handler(), "core": coreSwitch(floor).Handler()})
	if err != nil || where(f) != "several ports [core 1/1/25 [10] +1] [floor 1/1/1 [] +0]" || !slices.Equal(f.Gaps["floor"], []string{"vlans of the addresses"}) {
		t.Errorf("the next switch does not say the VLAN: %v %s %v", err, where(f), f.Gaps)
	}
	bridge := lacking(coreSwitch(floor), "1.3.6.1.2.1.17.7.1.2.")
	bridge.Set("1.3.6.1.2.1.17.4.3.1.2."+wantedOID, "int", 25)
	f, err = find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "core": bridge.Handler()})
	if err != nil || where(f) != "several ports [core 1/1/25 [] +0] [floor 1/1/1 [10] +0]" || f.Ports[0].LeadsTo != "floor" {
		t.Errorf("the switch before has one table for all VLANs: %v %s %v", err, where(f), f.Ports[0])
	}
	itself := mock.Switch()
	itself.Neighbor(8, "1/1/1", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
	if f, err = find(t, wanted, map[string]http.Handler{"floor": itself.Handler()}); err != nil || where(f) != "one port [floor 1/1/1 [10] +0]" || f.Ports[0].LeadsTo != "" {
		t.Errorf("a port that leads to the switch itself: %v %s %v", err, where(f), f.Ports[0])
	}
	// A neighbor that is there twice, and an address table that belongs to no VLAN.
	v := mock.Switch()
	v.Address(40, wantedOID, 25)
	v.Neighbor(10, "1/1/25", "001b21000099", "sw-core", "Made-up core switch", "192.0.2.1")
	f, err = find(t, wanted, map[string]http.Handler{"floor": v.Handler()})
	if err != nil || len(f.Ports) != 2 || !slices.Equal(f.Ports[1].Database, []uint32{1040}) || f.Ports[0].Database != nil || !slices.Equal(f.Ports[1].Neighbors, []string{"sw-core"}) {
		b, _ := json.Marshal(f)
		t.Errorf("a table without a VLAN: %v %s", err, b)
	}
}

// A name that two ports have is no answer to the question where the device is, and the answer says so.
func TestFindNamesTheSameName(t *testing.T) {
	v := mock.Switch()
	f, err := find(t, wanted, map[string]http.Handler{"floor": v.Handler()})
	if err != nil || f.Ports[0].SameName {
		t.Errorf("one port has the name: %v %+v", err, f)
	}
	v.Set("1.3.6.1.2.1.31.1.1.1.1.103", "text", "1/1/1")
	if f, err = find(t, wanted, map[string]http.Handler{"floor": v.Handler()}); err != nil || !f.Ports[0].SameName {
		t.Errorf("two ports have the name: %v %+v", err, f)
	}
}

// A switch can name a VLAN for two of its address tables. The answer has it once.
func TestFindNamesAVLANOnce(t *testing.T) {
	v := mock.Switch()
	v.Address(20, wantedOID, 1)
	v.Set("1.3.6.1.2.1.17.7.1.4.2.1.3.5.10", "int", 1020)
	if f, err := find(t, wanted, map[string]http.Handler{"floor": v.Handler()}); err != nil || where(f) != "one port [floor 1/1/1 [10 20] +0]" {
		t.Errorf("%v %s", err, where(f))
	}
}

// A port without a name of its own over LLDP is no reason to doubt the way to it.
func TestFindOnAPortWithoutAnID(t *testing.T) {
	const ids, hears = "1.0.8802.1.1.2.1.3.7.1.3.", "1.0.8802.1.1.2.1.4.1.1.7."
	f, c := mock.Switch(), coreSwitch(floor)
	f.Set(ids+"7", "text", "")
	f.Set("1.0.8802.1.1.2.1.3.7.1.4.7", "text", "1/1/1")
	lacking(f, hears)
	lacking(c, hears)
	c.Set(hears+"900.9.1", "text", "")
	if got, err := find(t, wanted, map[string]http.Handler{"floor": f.Handler(), "core": c.Handler()}); err != nil || where(got) != "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)" {
		t.Errorf("%v %s", err, where(got))
	}
}

// A group of ports to two switches: the answer names the one where the device is, whichever comes first.
func TestFindOverAGroupToTwoSwitches(t *testing.T) {
	for _, first := range []bool{true, false} {
		there, other := mock.Switch(), mock.Switch()
		other.Chassis("001b21000077")
		lacking(other, "1.3.6.1.2.1.17.7.1.2.2.1.2.1010."+wantedOID, "1.3.6.1.2.1.17.7.1.2.2.1.3.1010."+wantedOID)
		c := coreSwitch(floor)
		if second(c, "001b21000077"); !first {
			c.Neighbor(9, "1/1/25", "001b21000077", "x", "Made-up switch", "192.0.2.2")
			second(c, floor)
		}
		for _, name := range []string{"a", "z"} { // the names say nothing either
			f, err := find(t, wanted, map[string]http.Handler{"floor": there.Handler(), name: other.Handler(), "core": c.Handler()})
			if err != nil || where(f) != "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)" {
				t.Errorf("%v: %s", err, where(f))
			}
		}
	}
}

// Slow switches don't take the answer of the others away, also when as many as are asked at once come first.
func TestFindWithSlowSwitches(t *testing.T) {
	t.Parallel()
	quick := mock.Switch().Handler()
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(800 * time.Millisecond) // about 11 answers are needed
		quick.ServeHTTP(w, r)
	})
	var clients []*switches.Client
	for i := range 8 {
		clients = append(clients, named(t, fmt.Sprintf("a slow one %d", i), slow))
	}
	clients = append(clients, named(t, "floor", quick), named(t, "late", quick))
	for i := range 8 {
		clients = append(clients, named(t, fmt.Sprintf("slow%d", i), slow))
	}
	c, err := switches.New(clients...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 7*time.Second)
	defer stop()
	f, err := c.Find(ctx, wanted)
	if err != nil || !strings.Contains(where(f), "[floor 1/1/1 [10] +0] [late 1/1/1 [10] +0]") || len(f.NotRead) != 16 || f.NotRead[0].Why != "switch a slow one 0: it did not give the whole answer in time" {
		t.Fatalf("%v %+v", err, f)
	}
}

// With too many slow ones in front, some switches never get their turn. The answer says exactly that.
func TestFindWithoutATurn(t *testing.T) {
	t.Parallel()
	slow := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	clients := []*switches.Client{named(t, "a first one", mock.Switch().Handler())}
	for i := range 20 {
		clients = append(clients, named(t, fmt.Sprintf("a slow one %02d", i), slow))
	}
	c, err := switches.New(append(clients, named(t, "floor", mock.Switch().Handler()))...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	f, err := c.Find(ctx, wanted)
	if err != nil || len(f.NotRead) != 21 || f.NotRead[0].Why != "switch a slow one 00: it did not give the whole answer in time" || f.NotRead[20].Why != "switch floor: it was not asked, because the others took all the time" {
		t.Errorf("%v %+v", err, f)
	}
}

// Only two switches of one search have a large table in memory at the same time, and then the others get their turn.
func TestFindWithLargeTables(t *testing.T) {
	t.Parallel()
	v := mock.Switch()
	for i := range 10_001 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.2.2.1.2.1.2.0.0.%d.%d.%d", i>>16, i>>8&255, i&255), "int", 1)
	}
	var clients []*switches.Client
	for i := range 5 {
		clients = append(clients, named(t, fmt.Sprintf("large%d", i), v.Handler()))
	}
	c, err := switches.New(append(clients, named(t, "small", mock.Switch().Handler()))...)
	if err != nil {
		t.Fatal(err)
	}
	var waiting atomic.Int32
	goOn := make(chan struct{})
	ctx := sdk.OnRoom(t.Context(), func() error { waiting.Add(1); <-goOn; return nil })
	go func() {
		defer close(goOn)
		for end := time.Now().Add(time.Minute); waiting.Load() < 2 && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(time.Second) // a third one would come now
		if n := waiting.Load(); n != 2 {
			t.Errorf("%d switches with a large table at the same time, want 2", n)
		}
	}()
	f, err := c.Find(ctx, wanted)
	if err != nil || len(f.NotRead) != 0 || f.Asked != 6 {
		t.Errorf("%v %+v", err, f)
	}
	if n := waiting.Load(); n < 5 {
		t.Errorf("%d times a place for a large table, want one for each of 5 switches", n)
	}
}

// Somebody changes the name of a port while the relay asks. Then the switch has the port under one of the two
// names, and nothing crashes, at whatever moment it is.
func TestFindWhileANameChanges(t *testing.T) {
	const names = "1.3.6.1.2.1.31.1.1.1.1"
	leftOut := 0
	for after := range 40 {
		v := coreSwitch(floor)
		var asked, fromStart atomic.Int32
		v.Set("1.0.8802.1.1.2.1.3.7.1.3.9", "text", "new25")
		v.Set("1.0.8802.1.1.2.1.3.7.1.4.9", "text", "new25")
		f, err := find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "core": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if asked.Add(1) == int32(after) {
				v.Set(names+".125", "text", "new25")
			}
			if slices.Contains(r.URL.Query()["oid"], names) {
				fromStart.Add(1)
			}
			v.Handler().ServeHTTP(w, r)
		})})
		if n := fromStart.Load(); n != 1 {
			t.Fatalf("the names were read %d times", n)
		}
		if err != nil || f.NotRead != nil || len(f.Ports)+len(f.Between) != 2 {
			t.Errorf("after %d questions: %v %+v", after, err, f)
			continue
		}
		if leftOut += len(f.Between); int32(after) > asked.Load() && asked.Load() < 5 {
			t.Errorf("only %d questions", asked.Load())
		}
	}
	if leftOut == 0 || leftOut == 40 {
		t.Errorf("the port was left out %d times", leftOut)
	}
}

// A crash while one switch is read must not end the relay. The others still answer.
func TestFindWithACrash(t *testing.T) {
	f, err := find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler()}, switches.Crashing("core"))
	if err != nil || where(f) != "one port [floor 1/1/1 [10] +0]" || len(f.NotRead) != 1 || f.NotRead[0].Device != "core" || !regexp.MustCompile(`^switch core: the check crashed \(\S+ at \S+\.go:\d+\)$`).MatchString(f.NotRead[0].Why) {
		t.Errorf("%v %+v %+v", err, f, f.NotRead)
	}
}

// One switch with very many neighbors, or with the address in too many places, must not take the answer of the others away.
func TestFindWithTooMuch(t *testing.T) {
	c := coreSwitch(floor)
	for i := range 3000 {
		c.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.9.900.9.%d", 2+i), "text", fmt.Sprintf("neighbor %d %s", i%2000, strings.Repeat("x", 200)))
	}
	all := map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()}
	f, err := find(t, wanted, all)
	if err != nil || where(f) != "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)" || len(f.Between[0].Neighbors) != 10 || f.Between[0].MoreNeighbors != 1991 || f.Between[0].Neighbors[9] != "neighbor 8 "+strings.Repeat("x", 200) {
		t.Errorf("many neighbors: %v %.500s", err, fmt.Sprint(f))
	}
	for what, v := range map[string]mock.Values{"ports": mock.Switch(), "times": mock.Switch()} {
		for i := range map[string]int{"ports": 60, "times": 5010}[what] {
			v.Address(2000+i, wantedOID, map[string]int{"ports": 1000 + i, "times": 1}[what])
		}
		all["core"] = v.Handler()
		f, err := find(t, wanted, all)
		if err != nil || len(f.NotRead) != 1 || !strings.Contains(f.NotRead[0].Why, "switch core: it names the address more than 5000 times or behind more than 50 ports") || len(f.Ports) > 51 || !strings.Contains(where(f), "[floor 1/1/1 [10] +0]") {
			t.Errorf("many %s: %v %.500s", what, err, fmt.Sprint(f))
		}
		// What a switch said before it broke off counts, also when no other one answers.
		if f, err = find(t, wanted, map[string]http.Handler{"core": v.Handler()}); err != nil || len(f.Ports) == 0 || len(f.NotRead) != 1 {
			t.Errorf("many %s on the only switch: %v %.500s", what, err, fmt.Sprint(f))
		}
	}
}

// Long names of neighbors on many switches must not take the ports out of the answer.
func TestFindWithLongNames(t *testing.T) {
	all := map[string]http.Handler{}
	for i := range 15 {
		v := mock.Switch()
		v.Chassis(fmt.Sprintf("001b210001%02x", i))
		v.Neighbor(6, "1/1/1", "001b21000200", strings.Repeat("<", 250), "Made-up device", "192.0.2.9")
		for n := range 9 {
			v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.9.900.6.%d", 2+n), "text", strings.Repeat("<", 240+n))
		}
		all[fmt.Sprintf("switch-%02d", i)] = v.Handler()
	}
	f, err := find(t, wanted, all)
	if err != nil || len(f.Ports) != 15 || f.NotRead != nil || f.Ports[0].Neighbors != nil || f.Ports[0].MoreNeighbors != 10 {
		t.Errorf("%v %.600s", err, fmt.Sprint(f))
	}
}

// What the relay can't place on an interface says nothing about another port.
func TestFindWithUnknownInterfaces(t *testing.T) {
	v := mock.Switch()
	v.Address(10, wantedOID, 0)
	v.Neighbor(11, "1/1/99", core, "sw-core", "Made-up switch", "192.0.2.1")
	f, err := find(t, wanted, map[string]http.Handler{"floor": v.Handler()})
	if err != nil || where(f) != "port not known [floor  [10] +0]" || f.Ports[0].Neighbors != nil {
		t.Errorf("a neighbor on a port that doesn't exist: %v %+v", err, f.Ports[0])
	}
	c := coreSwitch(floor)
	c.Set("1.2.840.10006.300.43.1.2.1.1.13.125", "int", 555)
	f, err = find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "core": c.Handler()})
	if err != nil || where(f) != "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)" {
		t.Errorf("a port group that doesn't exist: %v %s", err, where(f))
	}
}

// Two switches that are connected twice: only the cable on which both hear each other leads to the other one.
// The floor calls its port 1/1/25 and hears "uplink" there.
func TestFindOverTwoCables(t *testing.T) {
	const (
		one  = "one port [floor 1/1/1 [10] +0] (core 1/1/25 to floor)"
		both = "several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]"
		// columns of the core, for its port 9 (1/1/25) and its port 8 (1/1/3)
		hears, calls = "1.0.8802.1.1.2.1.4.1.1.7.900.", "1.0.8802.1.1.2.1.3.7.1.3."
	)
	for name, q := range map[string]struct {
		change func(floor, core mock.Values)
		want   string
	}{
		"it hears the port of the floor": {func(_, c mock.Values) { c.Set(hears+"9.1", "text", "1/1/25") }, one},
		"the floor hears its port":       {func(_, c mock.Values) { c.Set(calls+"9", "text", "uplink") }, one},
		"on the other cable":             {func(_, c mock.Values) { c.Set(hears+"8.1", "text", "1/1/25") }, both},
		"nobody can tell":                {func(_, _ mock.Values) {}, both},
		"no names of ports": {func(f, c mock.Values) {
			lacking(f, "1.0.8802.1.1.2.1.4.1.1.7.", calls)
			f.Set("1.0.8802.1.1.2.1.3.7.1.4.9", "text", "1/1/25")
			lacking(c, "1.0.8802.1.1.2.1.4.1.1.7.", calls)
		}, both},
		"the second neighbor on this port": {func(_, c mock.Values) {
			second(c, floor)
			c.Set(hears+"9.2", "text", "1/1/25")
		}, one},
	} {
		f, c := mock.Switch(), coreSwitch(floor)
		c.Neighbor(8, "1/1/3", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
		c.Set("1.0.8802.1.1.2.1.3.7.1.4.8", "text", "1/1/3") // so that the relay knows the ports also without calls
		c.Set("1.0.8802.1.1.2.1.3.7.1.4.9", "text", "1/1/25")
		f.Set(hears+"9.1", "text", "uplink")
		c.Set(hears+"8.1", "text", "x8")
		c.Set(hears+"9.1", "text", "x9")
		q.change(f, c)
		if got, err := find(t, wanted, map[string]http.Handler{"floor": f.Handler(), "core": c.Handler()}); err != nil || where(got) != q.want {
			t.Errorf("%s: %v\n got %s\nwant %s", name, err, where(got), q.want)
		}
	}
}

// The device is on a box in the cable between the core and the floor, and the floor doesn't use this cable: it
// sees the device over mid. One port of the floor doesn't hear who is there, but mid hears the floor on it. So
// the way doesn't end at this port, and the right one stays in the answer.
func TestFindInARing(t *testing.T) {
	const mid = "001b21000077"
	ring := func() (f, c, m mock.Values) {
		f, c, m = mock.Switch(), coreSwitch(floor), mock.Switch()
		m.Chassis(mid)
		m.Address(10, wantedOID, 3)
		m.Neighbor(8, "1/1/3", core, "sw-core", "Made-up switch", "192.0.2.1")
		m.Set("1.0.8802.1.1.2.1.4.1.1.7.900.8.1", "text", "1/1/3")
		c.Neighbor(8, "1/1/3", mid, "sw-mid", "Made-up switch", "192.0.2.3")
		c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.8.1", "text", "1/1/3")
		m.Neighbor(9, "1/1/25", floor, "sw-floor-1", "Made-up switch", "192.0.2.2")
		m.Set("1.0.8802.1.1.2.1.4.1.1.7.900.9.1", "text", "1/1/1")
		f.Set("1.0.8802.1.1.2.1.3.7.1.3.7", "text", "1/1/1")
		return f, c, m
	}
	for name, change := range map[string]func(f mock.Values){
		"it calls the port as the interface": func(mock.Values) {},
		"it hears nobody at all":             func(f mock.Values) { lacking(f, "1.0.8802.1.1.2.1.4.1.1.") },
		"the port is in a group": func(f mock.Values) {
			f.Set("1.3.6.1.2.1.2.2.1.8.900", "int", 1)
			f.Set("1.3.6.1.2.1.31.1.1.1.1.900", "text", "Trk1")
			f.Set("1.3.6.1.2.1.17.1.4.1.2.1", "int", 900)
			f.Set("1.2.840.10006.300.43.1.2.1.1.13.101", "int", 900)
		},
	} {
		f, c, m := ring()
		change(f)
		got, err := find(t, wanted, map[string]http.Handler{"floor": f.Handler(), "core": c.Handler(), "mid": m.Handler()})
		if err != nil || got.Answer != "several ports" || !strings.Contains(where(got), "[core 1/1/25 [10] +1]") {
			t.Errorf("%s: %v %s", name, err, where(got))
		}
	}
	// Only the floor hears that somebody is on its port.
	f, c, m := mock.Switch(), coreSwitch(floor), mock.Switch()
	m.Chassis(mid)
	lacking(m, "1.3.6.1.2.1.17.7.1.2.", "1.0.8802.1.1.2.1.4.1.1.")
	f.Neighbor(7, "1/1/1", mid, "sw-mid", "Made-up switch", "192.0.2.3")
	if got, err := find(t, wanted, map[string]http.Handler{"floor": f.Handler(), "core": c.Handler(), "mid": m.Handler()}); err != nil || where(got) != "several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]" {
		t.Errorf("only one of the two hears the other: %v %s", err, where(got))
	}
	// Each hears the other one on one port, but the names say that these are two cables.
	f, c = mock.Switch(), coreSwitch(floor)
	c.Set("1.0.8802.1.1.2.1.4.1.1.7.900.9.1", "text", "1/1/3")
	f.Set("1.0.8802.1.1.2.1.4.1.1.7.900.9.1", "text", "1/1/3")
	if got, err := find(t, wanted, map[string]http.Handler{"floor": f.Handler(), "core": c.Handler()}); err != nil || where(got) != "several ports [core 1/1/25 [10] +1] [floor 1/1/1 [10] +0]" {
		t.Errorf("two cables: %v %s", err, where(got))
	}
}

// One switch that says too much must not take the place of the others in the answer.
func TestFindWithALongAnswer(t *testing.T) {
	many, vlans := mock.Switch(), mock.Switch()
	for i := range 49 {
		many.Set(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.1.%d", 2000+i), "text", strings.Repeat("<", 250)+fmt.Sprint(i))
		many.Set(fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", 2000+i), "int", 1)
		many.Set(fmt.Sprintf("1.3.6.1.2.1.17.1.4.1.2.%d", 1000+i), "int", 2000+i)
		many.Address(2000+i, wantedOID, 1000+i)
		many.Set(fmt.Sprintf("1.0.8802.1.1.2.1.3.7.1.4.%d", 100+i), "text", strings.Repeat("<", 250)+fmt.Sprint(i))
		for n := range 12 {
			many.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.9.900.%d.%d", 100+i, n+1), "text", strings.Repeat("<", 250)+fmt.Sprint(n))
		}
	}
	for v := range 6000 {
		vlans.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.3.0.%d", v+1), "int", 1010)
	}
	for name, h := range map[string]mock.Values{"many ports": many, "many VLANs": vlans} {
		f, err := find(t, wanted, map[string]http.Handler{"floor": mock.Switch().Handler(), "one": h.Handler(), "two": h.Handler(), "three": h.Handler()})
		if err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if answer, err := guard.Check(f, 0); err != nil || !strings.Contains(string(answer.JSON), `{"device":"floor","kind":"learned","other_addresses":0,"port":"1/1/1"`) {
			t.Errorf("%s: %d bytes %v", name, len(out), err)
		}
		left := 0
		for _, n := range f.NotRead {
			if strings.Contains(n.Why, "of its ports are left out here") {
				left++
			}
		}
		for _, p := range f.Ports {
			if len(p.VLANs) > 50 || p.Device != "floor" && name == "many VLANs" && p.MoreVLANs != 4094-50 {
				t.Errorf("%s: %s has %d VLANs and %d more", name, p.Device, len(p.VLANs), p.MoreVLANs)
			}
		}
		if want := map[string]int{"many ports": 3}[name]; left != want {
			t.Errorf("%s: %d switches are too long: %+v", name, left, f.NotRead)
		}
	}
}

// What could not be asked is named, and never looks like "not there".
func TestFindWithGaps(t *testing.T) {
	why := errors.New("it is not set up")
	off := switches.Unusable("off", "192.0.2.9", why)
	empty := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	f, err := find(t, "00:1b:21:00:00:77", map[string]http.Handler{"floor": mock.Switch().Handler(), "broken": empty}, off)
	if err != nil || where(f) != "not seen" || f.Asked != 3 || len(f.NotRead) != 2 || f.NotRead[0].Device != "broken" || f.NotRead[1].Why != why.Error() {
		b, _ := json.Marshal(f)
		t.Errorf("%v %s", err, b)
	}
	if _, err := find(t, wanted, nil, off); !errors.Is(err, why) {
		t.Errorf("no switch could be asked: %v", err)
	}
	if _, err := find(t, wanted, nil); err == nil || err.Error() != "no switch is configured" {
		t.Errorf("no switch: %v", err)
	}
	if _, err := find(t, "00:1b:21", nil, off); err == nil || !strings.Contains(err.Error(), "12 hexadecimal digits") {
		t.Errorf("half an address: %v", err)
	}
	v := mock.Switch()
	for name := range v {
		if strings.HasPrefix(name, "1.3.6.1.2.1.17.7.1.2.") { // no table for each VLAN
			delete(v, name)
		}
	}
	f, err = find(t, wanted, map[string]http.Handler{"floor": v.Handler()})
	if err != nil || where(f) != "not seen" || !slices.Contains(f.Gaps["floor"], "addresses of other VLANs") {
		t.Errorf("a switch that shows less: %v %+v", err, f)
	}
	c, err := switches.New(named(t, "floor", mock.Switch().Handler()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := c.Find(ctx, wanted); !errors.Is(err, context.Canceled) {
		t.Errorf("a call that was canceled: %v", err)
	}
}

func named(t *testing.T, name string, h http.Handler) *switches.Client {
	t.Helper()
	const password = "a-long-password"
	return openAs(t, name, agent(password), h, snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: password, Priv: "aes128", PrivPassword: password})
}
