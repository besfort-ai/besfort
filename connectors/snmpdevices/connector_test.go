// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmpdevices_test

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/snmpdevices"
	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// open starts a simulated device and returns a client for it.
func open(t *testing.T, h http.Handler) *switches.Client {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go (&mock.Agent{Community: "lab"}).Serve(conn, h)
	cl, err := switches.NewClient(switches.DeviceConfig{Name: "any1", SNMP: snmp.Config{Address: conn.LocalAddr().String(), Community: "lab", Timeout: 3 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// allInOne is one device with everything.
func allInOne() mock.Values {
	all := mock.Printer()
	for _, more := range []mock.Values{mock.Storage(), mock.UPS()} {
		for name, row := range more {
			all[name] = row
		}
	}
	return all
}

func TestConnector(t *testing.T) {
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			a := &mock.Agent{User: "besfort", Auth: "sha256", AuthPassword: credential, Priv: "aes128", PrivPassword: credential, Engine: "\x80\x00\x1f\x88\x04" + rand.Text()}
			a.SetClock(3, 200_000)
			return connectortest.Simulation{Handler: allInOne().Handler(), ServePackets: a.Serve}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := switches.NewClient(switches.DeviceConfig{Name: d.Name, SNMP: snmp.Config{Address: strings.TrimPrefix(d.URL, "udp://"),
				User: "besfort", Auth: "sha256", AuthPassword: d.Credential, Priv: "aes128", PrivPassword: d.Credential, Timeout: d.Timeout}})
			if err != nil {
				return nil, err
			}
			return snmpdevices.New(c)
		},
		ReadPaths: []string{"/get", "/bulk"},
		Query:     []string{"oid", "rows"},
	})
}

func health(t *testing.T, h http.Handler) *switches.Health {
	t.Helper()
	cl := open(t, h)
	if _, err := snmpdevices.New(cl); err != nil {
		t.Fatal(err)
	}
	got, err := cl.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func is[T any](v T) *T { return &v }

func TestHealthOfAPrinter(t *testing.T) {
	h := health(t, mock.Printer().Handler())
	if h.Support != switches.GeneralSupport || fmt.Sprint(h.NotOffered) != "[storage ups]" || h.UPS != nil || len(h.Printers) != 1 {
		t.Fatalf("%s", asJSON(t, h))
	}
	want := `{"name":"Made-up Color 400","state":"idle","problems":["low toner","input tray empty"],"supplies":[` +
		`{"name":"Black toner","kind":"supply","left_percent":5},{"name":"Cyan toner","kind":"supply","left_percent":40},{"name":"Drum","kind":"supply","some_left":true},` +
		`{"name":"Waste box","kind":"waste container","left_percent":90},{"name":"Staples","kind":"supply"}]}`
	if got := asJSON(t, h.Printers[0]); got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
}

func TestHealthOfStorage(t *testing.T) {
	h := health(t, mock.Storage().Handler())
	want := `[{"name":"Physical memory","kind":"memory","size_bytes":8192000000,"used_bytes":7782400000,"used_percent":95},` +
		`{"name":"/volume1","kind":"fixed disk","size_bytes":6553600000000,"used_bytes":5996544000000,"used_percent":91},{"name":"/backup","kind":"network disk","size_bytes":0,"used_bytes":0}]`
	if got := asJSON(t, h.Storage); got != want || fmt.Sprint(h.NotOffered) != "[printers ups]" {
		t.Errorf("%s\nwant\n%s\n%v", got, want, h.NotOffered)
	}
}

func TestHealthOfAUPS(t *testing.T) {
	h := health(t, mock.UPS().Handler())
	want := &switches.UPS{Maker: is("Made-up Power"), Model: is("MP 3000"), Software: is("2.1"), Battery: "normal", Source: "battery", OnBatterySeconds: is[uint64](95),
		MinutesLeft: is[uint64](38), ChargePercent: is[uint64](87), LoadPercent: is[uint64](44), Alarms: is[uint64](1)}
	if !reflect.DeepEqual(h.UPS, want) {
		t.Error(asJSON(t, h.UPS))
	}
	if fmt.Sprint(h.NotOffered) != "[printers storage]" {
		t.Error(h.NotOffered)
	}
}

// What a device says wrong or not at all is missing, and nothing is made up for it.
func TestHealthOfOddDevices(t *testing.T) {
	v := mock.Storage()
	v.Set("1.3.6.1.2.1.25.2.3.1.5.1", "int", -5)              // too large for its 31 bits
	v.Set("1.3.6.1.2.1.25.2.3.1.6.2", "int", 200_000_000)     // more used than there is
	v.Set("1.3.6.1.2.1.25.2.3.1.6.1", "gauge", 3_000_000_000) // the table has no such numbers
	v.Set("1.3.6.1.2.1.25.2.3.1.4.3", "int", 0)
	v.Set("1.3.6.1.2.1.25.2.3.1.2.3", "oid", "1.3.6.1.4.1.99999.1")
	h := health(t, v.Handler())
	want := `[{"name":"Physical memory","kind":"memory"},{"name":"/volume1","kind":"fixed disk","size_bytes":6553600000000,"used_bytes":13107200000000},{"name":"/backup"}]`
	if got := asJSON(t, h.Storage); got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}

	v = mock.Storage()
	for i := range 300 {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.25.2.3.1.3.%d", 100+i), "text", "/folder")
	}
	if h := health(t, v.Handler()); len(h.Storage) != 200 || h.MoreStorage != 103 {
		t.Error(len(h.Storage), h.MoreStorage)
	}

	v = mock.Printer()
	v.Set("1.3.6.1.2.1.25.3.5.1.2.1", "hex", "")
	v.Set("1.3.6.1.2.1.43.11.1.1.9.1.1", "int", 13_000) // more than fits
	v.Set("1.3.6.1.2.1.43.11.1.1.9.3.1", "int", -3)     // of a printer without a state
	h = health(t, v.Handler())
	if len(h.Printers) != 2 || h.Printers[0].Problems == nil || len(h.Printers[0].Problems) != 0 || h.Printers[0].Supplies[0].LeftPercent != nil || h.Printers[1].Problems != nil || !h.Printers[1].Supplies[0].SomeLeft {
		t.Error(asJSON(t, h.Printers))
	}
}

// The list of programs can hold passwords. No tool asks for it, and the device doesn't send what a program was started with,
// also when it has none of the tables before that list.
func TestProgramsStayOut(t *testing.T) {
	for name, device := range map[string]mock.Values{"all tables": allInOne(), "no printer": mock.Storage(), "no storage": mock.Printer(), "only programs": mock.UPS()} {
		for number, value := range mock.Storage() {
			if strings.HasPrefix(number, "1.3.6.1.2.1.25.4.") {
				device[number] = value
			}
		}
		var mu sync.Mutex
		var asked []string
		var sent strings.Builder
		h := device.Handler()
		c, err := snmpdevices.New(open(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			answer := httptest.NewRecorder()
			h.ServeHTTP(answer, r)
			mu.Lock()
			asked = append(asked, r.URL.Query()["oid"]...)
			sent.Write(answer.Body.Bytes())
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(answer.Body.Bytes())
		})))
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range c.Tools() {
			got, err := tool.Call(t.Context(), json.RawMessage(`{}`))
			mu.Lock()
			for _, number := range asked {
				if strings.HasPrefix(number, "1.3.6.1.2.1.25.4") || strings.HasPrefix(number, "1.3.6.1.2.1.25.5") || strings.HasPrefix(number, "1.3.6.1.2.1.25.6") {
					t.Error(name, tool.Name, "asked for", number)
				}
			}
			if text := asJSON(t, got); err != nil || len(asked) < 3 || strings.Contains(text, "Hunter22") || strings.Contains(sent.String(), "Hunter22") {
				t.Error(name, tool.Name, err, len(asked), text)
			}
			asked = nil
			sent.Reset()
			mu.Unlock()
		}
	}
}

// Every answer names the general support, and no text calls it a switch.
func TestGeneralSupport(t *testing.T) {
	cl := open(t, mock.Switch().Handler())
	c, err := snmpdevices.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range c.Tools() {
		res, err := tool.Call(t.Context(), json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(tool.Name, err)
		}
		got := asJSON(t, res)
		if !strings.Contains(got, `"support":"General support. A value can be missing or wrong, so compare important ones with the device."`) || strings.Contains(got, "This switch") {
			t.Errorf("%s: %s", tool.Name, got)
		}
		if !strings.Contains(tool.Description, "support means") {
			t.Errorf("%s doesn't explain support", tool.Name)
		}
	}
	if d := c.Devices(); len(d) != 1 || d[0].Type != "SNMP device (general support)" {
		t.Error(d)
	}
	nobody := mock.Values{}
	nobody.Set("1.3.6.1.2.1.99.1.0", "int", 1)
	other := open(t, nobody.Handler())
	if _, err := snmpdevices.New(other); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Health(t.Context()); err == nil || !strings.HasPrefix(err.Error(), "device any1: ") || !strings.Contains(err.Error(), "does not even tell its name") {
		t.Error(err)
	}
}
