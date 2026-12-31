// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
)

func TestWhatRunsOutInside(t *testing.T) {
	t.Parallel()
	const secret = "right-7Hs2kW9c+4mPz"
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	in := func(days int) int64 { return now.AddDate(0, 0, days).Unix() }
	type m = map[string]any
	own := func(more m) []m {
		one := m{"name": "vpn", "source": "user", "is_built_in": false, "status": "valid", "valid_from": in(-400), "valid_to": in(200)}
		for k, v := range more {
			if one[k] = v; v == nil {
				delete(one, k)
			}
		}
		return []m{one}
	}
	some := m{"ips": m{"expires": in(100)}}
	for name, c := range map[string]struct {
		licenses, certificates any
		hidden                 string
		want                   string // the entries, then the errors
	}{
		"both":                     {some, own(nil), "", "license: ips 2027-04-11 |certificate vpn 2027-07-20 |"},
		"one day for many":         {m{"f": m{"expires": in(100)}, "a": m{"expires": in(100)}, "d": m{"expires": in(100)}, "c": m{"expires": in(100)}, "b": m{"expires": in(100)}, "e": m{"expires": in(100)}}, own(nil), "", "license: a, b, c, d, e, f 2027-04-11 |"},
		"the contract":             {m{"forticare": m{"support": m{"enhanced": m{"expires": in(10)}}}}, own(nil), "", "license: forticare support enhanced 2027-01-11 It ends on 2027-01-11, days left: 10.|"},
		"a number as text":         {m{"ips": m{"expires": fmt.Sprint(in(100))}}, own(nil), "", "license: ips 2027-04-11 |"},
		"30 days left":             {m{"ips": m{"expires": in(30)}}, own(nil), "", "days left: 30."},
		"31 days left":             {m{"ips": m{"expires": in(31)}}, own(nil), "", "license: ips 2027-02-01 |"},
		"over":                     {m{"ips": m{"expires": in(-1)}}, own(nil), "", "license: ips 2026-12-31 It ended on 2026-12-31.|"},
		"no date":                  {m{"ips": m{"status": "licensed", "expires": 0}, "vdom": m{"used": 1}}, own(nil), "", "licenses and support contract: the FortiGate named none with an end date. That doesn't mean that they are fine|"},
		"a date that is none":      {m{"ips": m{"expires": "hunter2"}}, own(nil), "", "licenses and support contract: an end date: expected a number"},
		"too deep":                 {m{"a": m{"a": m{"a": m{"a": m{"a": m{"expires": in(1)}}}}}}, own(nil), "", "goes deeper than the relay reads"},
		"no right for licenses":    {some, own(nil), PathLicenses, "certificate vpn 2027-07-20 |licenses and support contract: "},
		"no right for the others":  {some, own(nil), PathCertificates, "license: ips 2027-04-11 |certificates in the FortiGate: "},
		"built in":                 {some, own(m{"is_built_in": true}), "", "license: ips 2027-04-11 |"},
		"from the factory":         {some, own(m{"source": "factory", "is_built_in": nil}), "", "license: ips 2027-04-11 |"},
		"from the bundle":          {some, own(m{"source": "bundle", "is_built_in": nil}), "", "license: ips 2027-04-11 |"},
		"without a source":         {some, own(m{"source": nil, "is_built_in": nil}), "", "certificate vpn 2027-07-20 |"},
		"not signed yet":           {some, own(m{"status": "pending", "valid_to": nil}), "", "license: ips 2027-04-11 |"},
		"a certificate, no date":   {some, own(m{"valid_to": nil}), "", "certificates in the FortiGate: 1 came without an end date|"},
		"a short one, not near":    {some, own(m{"valid_from": in(-60), "valid_to": in(25)}), "", "certificate vpn 2027-01-26 |"},
		"a short one, near":        {some, own(m{"valid_from": in(-60), "valid_to": in(15)}), "", "certificate vpn 2027-01-16 It ends on 2027-01-16, days left: 15.|"},
		"begins after its end":     {some, own(m{"valid_from": in(90), "valid_to": in(20)}), "", "days left: 20."},
		"begins nobody knows when": {some, own(m{"valid_from": nil, "valid_to": in(20)}), "", "days left: 20."},
	} {
		t.Run(name, func(t *testing.T) {
			fw, err := fortios.New(secret)
			if err != nil {
				t.Fatal(err)
			}
			fw.Hidden[c.hidden] = true
			for path, v := range map[string]any{PathLicenses: c.licenses, PathCertificates: c.certificates} {
				if err := fw.SetResults(path, v); err != nil {
					t.Fatal(err)
				}
			}
			ts := httptest.NewTLSServer(fw)
			defer ts.Close()
			sum := sha256.Sum256(ts.Certificate().Raw)
			client, err := NewClient(DeviceConfig{Name: "lab", URL: ts.URL, Token: secret, PinSHA256: devicetls.FormatPin(sum[:])})
			if err != nil {
				t.Fatal(err)
			}
			client.now = func() time.Time { return now }
			all, unread := client.inside(t.Context())
			var got strings.Builder
			for _, e := range all {
				fmt.Fprintf(&got, "%s %s %s|", e.What, e.Day, e.Note)
			}
			for _, err := range unread {
				fmt.Fprintf(&got, "%v|", err)
			}
			if !strings.Contains(got.String(), c.want) || strings.Contains(got.String(), "hunter2") {
				t.Errorf("%s, want %s", &got, c.want)
			}
			if alone := map[string]bool{"built in": true, "from the factory": true, "from the bundle": true, "not signed yet": true}[name]; alone && got.String() != c.want {
				t.Errorf("%s, want only %s", &got, c.want)
			}
		})
	}
}
