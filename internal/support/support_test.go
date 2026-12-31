// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package support

import (
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/guard"
)

func TestClean(t *testing.T) {
	var c Cleaner
	c.Call("device 1", "office")
	c.Call("[address 1]", "https://fw.zebra.example:8443", "fw.zebra.example:8443", "fw.zebra.example")
	c.Call("device 2", "office-2")
	c.Call("[...]", "a.b")
	for in, want := range map[string]string{
		"":                                 "",
		"connection refused":               "connection refused",
		"no such host.":                    "no such host.",
		"lookup FW.Zebra.example: timeout": "lookup [address 1]: timeout",
		"Get \"https://fw.zebra.example:8443/api/v2/monitor/system/status\": EOF": "Get \"[address 1]/api/v2/monitor/system/status\": EOF",
		"device office-2 and office":            "device device 2 and device 1",
		"officer":                               "[...]", // a longer word is not the name
		"user=anna, group=zebra":                "user=[...], group=[...]",
		"10.0.0.1 -> [2001:db8::1]:443 refused": "[...]> [[...]]:443 refused",
		`C:\Users\anna\x and \\server\share`:    "[...] and [...]",
		"FGT60FTK20001234 VDOM_A 00:11:22:33":   "[...]",
		"HTTP 401 after 10.0 s, 3 of 12":        "HTTP 401 after 10.0 s, 3 of 12",
		"it is disabled: enable it":             "it is disabled: enable it",
		"or set allow_unencrypted_snmp_v2c":     "or set allow_unencrypted_snmp_v2c",
		"\x1b[31mzebra\u202e":                   "[[...]",
		"4111111111111111":                      "[...]",
		"straße büro 東京":                        "[...]",
		"what this change touches looks different from both before and after": "what this change touches looks different from both before and after",
	} {
		if got := c.Clean(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

// A setting inside of something else makes nothing readable of the rest.
func TestCleanAroundASetting(t *testing.T) {
	var c Cleaner
	c.Call("[VDOM 1]", "100")
	c.Call("device 1", "fw1")
	c.Call("[address 1]", "fw1.internal:8443", "fw1.internal")
	c.Call("[a folder]", "/srv/Our Management Network")
	c.Quote("url")
	for in, want := range map[string]string{
		"dial tcp 10.1.100.9:8443: timeout":                   "dial tcp [...] timeout",
		"dial tcp 10.1.100.9 timeout":                         "dial tcp [...] timeout",
		"dial tcp 100.1.2.3: timeout":                         "dial tcp [...] timeout",
		"lookup fw1.local: no such host":                      "lookup [...] no such host",
		"lookup fw1.internal: timeout":                        "lookup [address 1]: timeout",
		"mgmt.fw1 refused":                                    "[...] refused",
		"VDOM 100, device fw1.":                               "VDOM [VDOM 1], device device 1.",
		"fw1:443: timeout":                                    "device 1:443: timeout",
		"fw1:443x timeout":                                    "[...] timeout",
		"https://fw1.internal/network":                        "[...]",
		"fw1.internal/api/v2/monitor/system/status: timeout":  "[address 1]/api/v2/monitor/system/status: timeout",
		"fw1.internal/api/v2/monitor/system/company: timeout": "[...] timeout",
		"open /srv/Our Management Network/company: denied":    "open [...] denied",
		"open /srv/Our Management Network: denied":            "open [a folder]: denied",
		// Between quotation marks stands what somebody typed.
		`certificate "Management Network" is unknown`:  `certificate "[...]" is unknown`,
		`the value "url", not "company" or "12"`:       `the value "url", not "[...]" or "[...]"`,
		`the "management \" network" of "fw1"`:         `the "[...]" of "device 1"`,
		`Get "/api/v2/monitor/system/status": timeout`: `Get "/api/v2/monitor/system/status": timeout`,
		`Get "/api/v2/company": timeout`:               `Get "[...]": timeout`,
		"unknown user Jan, Mark or Claude":             "unknown user [...] or [...]",
	} {
		if got := c.Clean(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

// Names can hold spaces, quotation marks and words that the relay uses too.
func TestCleanNamesOfManyWords(t *testing.T) {
	var c Cleaner
	c.Call("[a folder]", `/srv/Our "Bern" Company Network`)
	c.Call("[...]", "/", "own", "/mnt/Our Management Files/")
	for in, want := range map[string]string{
		`mkdir /srv/Our "Bern" Company Network: not a directory`:   "mkdir [a folder]: not a directory",
		`read /private/srv/Our "Bern" Company Network: is invalid`: "read [...] is invalid",
		"unknown user in /mnt/Our Management Files/Bern":           "unknown user in [...]",
		// These paths stand in no setting.
		"open /mnt/Company Network/Management: permission denied":            "open [...]: permission denied",
		`stat C:\Company Network\Management: Access is denied.`:              "stat [...]: Access is denied.",
		"device 1: open certs/Company Network: permission denied":            "device 1: open [...]: permission denied",
		"open /mnt/a: Our Company Network/x: permission denied":              "open [...]: permission denied",
		"read the answer of /api/v2/monitor/system/status: HTTP 401: denied": "read the answer of /api/v2/monitor/system/status: HTTP 401: denied",
		"open /mnt/Company Network":                                          "open [...]",
		"read tcp: i/o timeout":                                              "read tcp: i/o timeout",
		"x509: “Company Management Network” certificate is invalid":          "x509: “[...]” certificate is invalid",
		"the certificate is for ‘Company Network’ and not for “Company":      "the certificate is for ‘[...]’ and not for “[...]",
		`the certificate is for "Company Network`:                            `the certificate is for "[...]`,
		"a name \U000F0000 is unknown":                                       "a name is unknown",
	} {
		if got := c.Clean(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

// A long message is cut somewhere. No half of a name or an address stays, wherever that is.
func TestCleanAfterACut(t *testing.T) {
	var c Cleaner
	c.Call("device 1", "company network bern")
	c.Call("[address 1]", "10.20.30.40")
	c.Call("[a folder]", "/srv/Management Company")
	for _, end := range []string{
		`the device "company network bern" is unknown`, "the device company network bern is unknown", "dial tcp 10.20.30.40 failed", "dial tcp 10.99.3.4 failed",
		"the device COMPANY Network Bern is unknown",
		"open /srv/Management Company: denied", "open /mnt/Management Company: denied", `for "Management Company" only`,
	} {
		for n := range len(end) + 1 {
			long := strings.Repeat("x", 2000-n-1) + " " + end + strings.Repeat(" failed", 20)
			for _, in := range []string{long, "device: " + end[:n] + guard.CutSign + ", failed", "device: " + end[:n] + " [cut" + guard.CutSign} { // cut before, or twice
				got := c.Clean(in)
				if !strings.Contains(got, guard.CutSign) {
					t.Fatalf("%q wasn't cut", got)
				}
				for _, mark := range []string{"company", "bern", "network", "management", "srv", "mnt", "10", "20", " c", " m", " b"} {
					if strings.Contains(strings.ToLower(strings.ReplaceAll(got, guard.CutSign, "")), mark) {
						t.Fatalf("%q became %q", in[max(0, len(in)-200):], got)
					}
				}
			}
		}
	}
}

// Without anything in the settings, no word comes through that isn't one of the relay's own.
func TestCleanKeepsUnknownWordsOut(t *testing.T) {
	var c Cleaner
	for _, sep := range []string{" ", ".", "-", "_", "/", `\`, ":", "@", "'", "(", "=", "\n", "\u00a0", "\u200b", ";", "%", "+", "\x00"} {
		for _, in := range []string{"zebra" + sep + "refused", "refused" + sep + "zebra", "connection" + sep + "zebra" + sep + "refused"} {
			if got := c.Clean(in); strings.Contains(got, "zebra") {
				t.Errorf("%q became %q", in, got)
			}
		}
	}
}

func FuzzClean(f *testing.F) {
	f.Add("dial tcp fw1.example:443: connect: connection refused")
	f.Fuzz(func(t *testing.T, in string) {
		var c Cleaner
		c.Call("[name]", "timeout")
		for _, w := range word.FindAllString(c.Clean(in), -1) {
			core := strings.ToLower(strings.Trim(w, ".,:!?`"))
			if core == "timeout" || core != "" && core != "name" && core != "..." && core != `\` && !known[core] && !number.MatchString(core) {
				t.Errorf("%q: %q came through", in, w)
			}
		}
	})
}
