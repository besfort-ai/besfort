// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const endDates = "list_end_dates"

func ends(day, note string, err error) func(context.Context) (sdk.End, error) {
	return func(context.Context) (sdk.End, error) { return sdk.End{Day: day, Note: note}, err }
}

// Every device is there once: with its day, the first one on top, or with the reason why nobody knows it.
func TestEndDatesOfAllDevices(t *testing.T) {
	log := &memAudit{}
	var logged strings.Builder
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log, Logger: slog.New(slog.NewTextHandler(&logged, nil))}, owner{
		{Name: "office", Type: "FortiGate", Ends: ends("2028-03-01", "", nil)},
		{Name: "branch", Type: "FortiGate", Ends: ends("2027-01-05", "ends soon", nil)},
		{Name: "gone", Type: "FortiGate", Ends: ends("2020-01-01", "never shown", errors.New("the device doesn't answer"))},
	}, owner{
		{Name: "rack", Type: "Switch"},
		{Name: "silent", Type: "Veeam", Ends: ends("", "", nil)},
		{Name: "broken", Type: "UniFi", Ends: func(context.Context) (sdk.End, error) { panic("password=hunter2") }},
		{Name: "closed", Type: "Microsoft Entra ID", Hide: &sdk.Hide{}, Ends: ends("", "", errors.New("anna@office.example can't sign in"))},
		{Name: "caught", Type: "FortiGate", Ends: ends("", "", fmt.Errorf("FortiGate caught: %w", &crash.Error{Place: "string at fortigate/made-up.go:7"}))},
		{Name: "open", Type: "FortiGate", Ends: ends("", "", errors.New("wrong ENC c2VjcmV0c2VjcmV0c2VjcmV0"))},
		{Name: "noted", Type: "FortiGate", Ends: ends("2029-01-01", "it says ENC c2VjcmV0c2VjcmV0c2VjcmV0", nil)}, // the guard finds this one in the answer, and that of open before
	})
	if err != nil {
		t.Fatal(err)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: endDates})
	if res.Failed || len(res.Texts) == 0 {
		t.Fatalf("%+v", res)
	}
	var got struct {
		Certificates []struct{ Device, Type, Ends, Note string }
		NotKnown     []struct{ Device, Type, Reason string } `json:"not_known"`
		Notes        []string
	}
	if err := json.Unmarshal([]byte(res.Texts[0]), &got); err != nil {
		t.Fatal(err)
	}
	if want := "[{branch FortiGate 2027-01-05 ends soon} {office FortiGate 2028-03-01 } {noted FortiGate 2029-01-01 [removed by relay: secret]}]"; fmt.Sprint(got.Certificates) != want {
		t.Errorf("%v, want %s", got.Certificates, want)
	}
	reasons := []string{"gone FortiGate the device doesn't answer", "rack Switch the relay knows no such date for this kind of device", "silent Veeam the device showed no certificate", "broken UniFi the check crashed", "closed Microsoft Entra ID mail-", "caught FortiGate FortiGate caught: the check crashed", "open FortiGate The call failed. The error message held something the relay does not pass on"}
	for i, want := range reasons {
		if len(got.NotKnown) != len(reasons) {
			t.Fatalf("%v", got.NotKnown)
		}
		if one := got.NotKnown[i]; !strings.HasPrefix(one.Device+" "+one.Type+" "+one.Reason, want) {
			t.Errorf("%v, want %s", one, want)
		}
	}
	all := strings.Join(res.Texts, " ")
	if len(got.Notes) != 1 || !strings.Contains(all, "hidden_notice") || strings.Contains(all, "anna") || strings.Contains(all, "hunter2") || strings.Contains(all, "c2VjcmV0") ||
		!strings.Contains(all, `"path":"$.not_known[6].reason"`) || strings.Contains(all, "marks_notice") || !strings.Contains(all, `"removed_total":2`) {
		t.Errorf("%s", all)
	}
	if e := log.last(t, 1); e.Tool != endDates || e.Outcome != audit.OK || e.Removed != 2 {
		t.Errorf("audit line: %+v", e)
	}
	for _, want := range []string{"device=broken panic=\"string at ", "device=caught panic=\"string at fortigate/made-up.go:7\""} {
		if !strings.Contains(logged.String(), want) || strings.Contains(logged.String(), "hunter2") {
			t.Errorf("the log needs %q: %s", want, logged.String())
		}
	}
}

// What runs out inside a device stands apart from the certificates at the addresses. A part that nobody could read has a reason.
func TestEndDatesInside(t *testing.T) {
	one := func(what, day, note string) sdk.NamedEnd {
		return sdk.NamedEnd{What: what, End: sdk.End{Day: day, Note: note}}
	}
	inside := func(errs []error, all ...sdk.NamedEnd) func(context.Context) ([]sdk.NamedEnd, []error) {
		return func(ctx context.Context) ([]sdk.NamedEnd, []error) {
			if _, limited := ctx.Deadline(); !limited {
				t.Error("no time limit")
			}
			return all, errs
		}
	}
	never := func(context.Context) ([]sdk.NamedEnd, []error) { t.Error("asked"); return nil, nil }
	var many []sdk.NamedEnd
	for i := range 250 {
		many = append(many, one("license", fmt.Sprintf("2030-01-%03d", 250-i), ""))
	}
	for name, c := range map[string]struct {
		devices owner
		inside  string // the first ones
		count   int
		unknown string
		notes   int
	}{
		"two devices": {owner{
			{Name: "office", Type: "FortiGate", Ends: ends("2028-03-01", "", nil), Inside: inside(nil, one("license", "2027-05-01", ""), one("certificate vpn", "2027-02-01", "soon"))},
			{Name: "branch", Type: "FortiGate", Ends: ends("2028-03-01", "", nil), Inside: inside([]error{errors.New("licenses: no right")}, one("certificate vpn", "2027-03-01", ""))},
			{Name: "backup", Type: "Veeam", Ends: ends("2028-03-01", "", nil)},
		}, "[{office certificate vpn 2027-02-01 soon} {branch certificate vpn 2027-03-01 } {office license 2027-05-01 }]", 3, "[{branch FortiGate licenses: no right}]", 1},
		"doesn't answer": {owner{{Name: "gone", Type: "FortiGate", Ends: ends("", "", errors.New("no answer")), Inside: never}}, "[]", 0, "[{gone FortiGate no answer}]", 1},
		"crashes": {owner{{Name: "office", Type: "FortiGate", Ends: ends("2028-03-01", "", nil), Inside: func(context.Context) ([]sdk.NamedEnd, []error) { panic("password=hunter2") }}},
			"[]", 0, "[{office FortiGate licenses and other certificates: the check crashed}]", 1},
		"many": {owner{{Name: "office", Type: "FortiGate", Ends: ends("2028-03-01", "", nil), Inside: inside(nil, many...)}}, "[{office license 2030-01-001 } {office license 2030-01-002 }", 200, "[]", 2},
	} {
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}, Logger: slog.New(slog.DiscardHandler)}, c.devices)
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: endDates})
		var got struct {
			Inside   []struct{ Device, What, Ends, Note string }
			NotKnown []struct{ Device, Type, Reason string } `json:"not_known"`
			Notes    []string
		}
		if res.Failed || json.Unmarshal([]byte(res.Texts[0]), &got) != nil {
			t.Fatalf("%s: %+v", name, res)
		}
		if !strings.HasPrefix(fmt.Sprint(got.Inside), c.inside) || len(got.Inside) != c.count || fmt.Sprint(got.NotKnown) != c.unknown || len(got.Notes) != c.notes || strings.Contains(res.Texts[0], "hunter2") {
			t.Errorf("%s: %s", name, res.Texts[0])
		}
	}
}

// A call that is only for some devices asks no other one, and doesn't name it.
func TestEndDatesOnlyOfTheAllowed(t *testing.T) {
	never := func(context.Context) (sdk.End, error) { t.Error("a device was asked"); return sdk.End{}, nil }
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, owner{{Name: "office", Type: "FortiGate", Ends: ends("2028-03-01", "", nil)}, {Name: "secret", Type: "FortiGate", Ends: never}})
	if err != nil {
		t.Fatal(err)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: endDates, Only: []string{"office"}})
	if all := strings.Join(res.Texts, " "); res.Failed || strings.Contains(all, "secret") || !strings.Contains(all, "office") {
		t.Errorf("%+v", res)
	}
}

// A device that has no call left isn't asked. It stands in the answer with the reason, and the others have their day.
func TestEndDatesWithoutABusyDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var asked atomic.Int32
		log := &memAudit{}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, asking{new(atomic.Int32)}, owner{
			{Name: "busy", Type: "FortiGate", Hide: &sdk.Hide{}, Ends: func(context.Context) (sdk.End, error) { asked.Add(1); return sdk.End{Day: "2028-03-01"}, nil }},
			{Name: "office", Type: "FortiGate", Ends: ends("2029-03-01", "for anna@office.example", nil)},
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := range 10 {
			if res := tools.RunLink(t.Context(), link.Call{Tool: "ask_device", Person: link.Party{ID: fmt.Sprint("p", i)}, Args: []byte(`{"device":"busy"}`)}); res.Failed {
				t.Fatalf("%+v", res)
			}
		}
		start := time.Now()
		res := tools.RunLink(t.Context(), link.Call{Tool: endDates, Person: link.Party{ID: "ann"}})
		all := strings.Join(res.Texts, " ")
		if res.Failed || asked.Load() != 0 || time.Since(start) > 0 || !strings.Contains(all, `"device":"office","ends":"2029-03-01"`) ||
			!strings.Contains(all, `"not_known":[{"device":"busy","reason":"the relay did not ask this device, because it got too many calls in a short time. Wait a minute and ask again","type":"FortiGate"}]`) {
			t.Errorf("asked %d times, after %s: %+v", asked.Load(), time.Since(start), res)
		}
		if strings.Contains(all, "anna") {
			t.Errorf("what the busy device hides is in the answer: %s", all)
		}
		if e := log.last(t, 11); e.Tool != endDates || e.Outcome != audit.OK || e.Device != "" {
			t.Errorf("audit line: %+v", e)
		}
		time.Sleep(time.Minute)
		if res := tools.RunLink(t.Context(), link.Call{Tool: endDates, Person: link.Party{ID: "ann"}}); res.Failed || asked.Load() != 1 || !strings.Contains(res.Texts[0], `"not_known":[]`) {
			t.Errorf("a minute later, asked %d times: %+v", asked.Load(), res)
		}
		tools.Flush()
	})
}

// An address on the edge of a long reason stays in the relay too, and the record names the only device.
func TestEndDatesHideBeforeTheCut(t *testing.T) {
	for before := link.MaxDeviceText - 45; before < link.MaxDeviceText; before++ {
		log := &memAudit{}
		reason := strings.Repeat("x", before) + " anna.albers@office.example"
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, owner{{Name: "office", Type: "Veeam", Hide: &sdk.Hide{}, Ends: ends("", "", errors.New(reason))}})
		if err != nil {
			t.Fatal(err)
		}
		if res := tools.RunLink(t.Context(), link.Call{Tool: endDates}); res.Failed || strings.Contains(res.Texts[0], "anna") {
			t.Fatalf("%d: %+v", before, res)
		}
		if e := log.last(t, 1); e.Device != "office" {
			t.Fatalf("audit line: %+v", e)
		}
	}
}

// Without a device that has such a date, there is no such tool.
func TestNoEndDatesForSwitchesAlone(t *testing.T) {
	for name, x := range map[string]struct {
		all  []sdk.Connector
		want bool
	}{
		"a switch":               {[]sdk.Connector{owner{{Name: "rack", Type: "Switch"}}}, false},
		"a switch and a Veeam":   {[]sdk.Connector{owner{{Name: "rack", Type: "Switch"}}, owner{{Name: "backup", Type: "Veeam", Ends: ends("", "", nil)}}}, true},
		"a Veeam, then a switch": {[]sdk.Connector{owner{{Name: "backup", Type: "Veeam", Ends: ends("", "", nil)}}, owner{{Name: "rack", Type: "Switch"}}}, true},
	} {
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, x.all...)
		if err != nil {
			t.Fatal(err)
		}
		offered, err := tools.Link()
		if got := slices.ContainsFunc(offered, func(o link.Tool) bool { return o.Name == endDates }); err != nil || got != x.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

// All are asked at the same time, not one after the other, and a stop ends the call without an answer.
func TestEndDatesAtTheSameTime(t *testing.T) {
	const n = 20
	var here atomic.Int32
	together := make(chan struct{})
	var all owner
	for i := range n {
		all = append(all, sdk.Device{Name: fmt.Sprint("fw", i), Type: "FortiGate", Ends: func(ctx context.Context) (sdk.End, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("a device has no time limit")
			}
			if here.Add(1) == n {
				close(together)
			}
			select {
			case <-together:
				return sdk.End{Day: "2028-03-01"}, nil
			case <-ctx.Done():
				return sdk.End{}, ctx.Err()
			}
		}})
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, all)
	if err != nil {
		t.Fatal(err)
	}
	if res := tools.RunLink(t.Context(), link.Call{Tool: endDates}); res.Failed || strings.Count(res.Texts[0], "2028-03-01") != n {
		t.Errorf("%+v", res)
	}
	here.Store(-n) // now they never come together
	together = make(chan struct{})
	ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	if res := tools.RunLink(ctx, link.Call{Tool: endDates}); !res.Failed {
		t.Errorf("%+v", res)
	}
}
