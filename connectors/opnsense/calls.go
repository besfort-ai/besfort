// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	_ "embed"
	"strings"
)

// callsText says for each kind in kinds.txt how OPNsense 26.7 saves it, from its public source. First more rights with their names,
// then a line for each kind: the name around the values, the field that a person knows an entry by, the address that puts what is saved
// into use ("-" when it is in use at once), and the addresses that add, set and delete an entry. A page has only the one that sets it.
// After "with=" stand fields that OPNsense expects each time, after "not=" those that it lists in another meaning than it saves them,
// and after "also=" one more right. "only" means that this kind is only for reading, and is followed by the reason.
//
//go:embed calls.txt
var callsText string

// Calls are the addresses, below /api/, with which OPNsense changes a kind of setting. Nothing in this package sends one of them: its key
// is the one for reading, and the gate stops them. They stand next to what it reads, so that one test sees that no kind is missing.
type Calls struct {
	// Only says why this kind is only for reading. Then there are no addresses.
	Only                 string
	Around, Name         string
	Apply, Add, Set, Del string
	With, Not            []string
	Right                string // what a key needs for these calls, in the words of OPNsense
}

// whyOnly are the reasons in words.
var whyOnly = map[string]string{
	"accounts": "it is about accounts, sign-in or rights on the OPNsense",
	"all":      "OPNsense lets only a key with every right put such a change into use",
	"certs":    "it is about certificates and their keys",
	"command":  "it runs commands, or another program can send it some",
	"files":    "it holds whole files",
	"form":     "OPNsense takes its address in another form than it shows it, so the relay couldn't put an entry back",
	"ha":       "it is about high availability, and a mistake there can stop both firewalls",
	"keys":     "it holds the keys of a VPN",
	"late":     "OPNsense writes such a change into its settings only when it is in use, so the relay couldn't look at it before",
	"own":      "the relay has an object of its own for it: rule or alias. Take that one",
	"part":     "OPNsense lists only a part of its fields, so the relay couldn't compare the whole entry",
	"type":     "OPNsense can make an entry of another type out of it when it saves it",
}

var calls = readCalls(callsText)

func readCalls(text string) map[string]Calls {
	all, rights := map[string]Calls{}, map[string]string{}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if f[0] == "=" {
			rights[f[1]] = `"` + strings.Join(f[2:], " ") + `"`
			continue
		}
		if f[1] == "only" {
			all[f[0]] = Calls{Only: whyOnly[f[2]]}
			continue
		}
		c := Calls{Around: f[1], Name: f[2], Apply: strings.Trim(f[3], "-")}
		k := kinds[f[0]]
		if k != nil {
			c.Right = k.right
		}
		if f[1] == "page" {
			c.Around, c.Name, c.Set = k.around, "", f[4]
			all[f[0]] = c
			continue
		}
		c.Add = f[4]
		in := c.Add[:strings.LastIndex(c.Add, "/")+1]
		c.Set, c.Del = in+f[5], in+f[6]
		for _, more := range f[7:] {
			switch what, is, _ := strings.Cut(more, "="); what {
			case "with":
				c.With = strings.Split(is, ",")
			case "not":
				c.Not = strings.Split(is, ",")
			case "also":
				c.Right += " and " + rights[is]
			}
		}
		all[f[0]] = c
	}
	return all
}

// CallsOf says how a kind is changed. ok is false for one that the relay doesn't know.
func CallsOf(kind string) (c Calls, ok bool) {
	c, ok = calls[kind]
	return c, ok
}
