// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
)

const feed = "https://lists.example.com/drop/ipv4-level1.txt"

// withLists has aliases that fetch their list. A rule for port 8081 uses the first one.
func withLists(t *testing.T) *world {
	w := withAliases(t).knowsWays()
	for i, a := range []struct {
		name, kind, content string
		more                map[string]any
	}{
		{"Feed", "urltable", feed, map[string]any{"updatefreq": "1.5"}},
		{"Once", "url", "http://192.0.2.8:8080/a.txt\nhttps://lists.example.com", nil},
		{"Cloud", "urljson", "https://cloud.example.com/ip-ranges.json", map[string]any{"path_expression": ".prefixes[].ipv4Prefix"}},
		{"Lands", "geoip", "CH\nLI", nil},
		{"Provider", "asn", "64496", nil},
		{"Key_in_it", "urltable", "https://lists.example.com/3f9a1bcd77e0/not-asked-for.txt", nil},
		{"Query", "urltable", "https://lists.example.com/a.txt?id=not-asked-for", nil},
		{"Signs_in", "urltable", feed, map[string]any{"username": "not-asked-for", "authtype": "Basic"}},
		{"Newer", "urltable", feed, map[string]any{"new_header": "not-asked-for"}},
	} {
		one := maps.Clone(w.fw.Alias("Web_servers"))
		maps.Copy(one, map[string]any{"uuid": strings.Replace(rule(800+i), "8000", "9000", 1), "name": a.name, "type": a.kind, "%type": a.kind, "content": a.content, "description": "Made up"})
		maps.Copy(one, a.more)
		w.fw.Answers["firewall/alias/search_item"] = append(slices.Clone(w.fw.Answers["firewall/alias/search_item"].([]any)), any(one))
	}
	w.fw.Edit(rule(911), map[string]any{"source_net": "Feed"}) // port 8081
	return w
}

// The address of a list changes and comes back. The preview says what nobody can see here.
func TestFetchedAliasesThereAndBack(t *testing.T) {
	const itself, later = "by itself. Nobody sees here what is in it, not even the relay", "can change at any time without an approval"
	for name, c := range map[string]struct {
		values []change.Value
		says   []string
	}{
		"Feed":     {[]change.Value{one("content", "https://lists.example.com/drop/other.txt")}, []string{`["` + feed + `"]`, "THIS CHANGES TRAFFIC", "from the web address " + itself, "set to fetch it again every 1 day and 12 hours", later, "one rule uses this alias: " + rule(911)}},
		"Once":     {[]change.Value{one("content", feed, "https://lists.example.com/b.txt")}, []string{"from the web address " + itself, "can fetch it again later", later, "no rule uses this alias now"}},
		"Cloud":    {[]change.Value{one("content", "https://cloud.example.com/new.json"), one("comment", "The new one")}, []string{"from the web address " + itself, later}},
		"Lands":    {[]change.Value{one("content", "CH", "LI", "AT")}, []string{"for these countries " + itself, later}},
		"Provider": {[]change.Value{one("content", "64496", "64497")}, []string{"for these networks " + itself, later}},
	} {
		w := withLists(t)
		was := w.fw.Alias(name)
		p, err := w.steps(alias(change.Edit, name, c.values...))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, part := range c.says {
			if !strings.Contains(p.Text(), part) && !strings.Contains(p.Text(), strings.Trim(part, "[]")) {
				t.Errorf("%s: %q is missing in\n%s", name, part, p.Text())
			}
		}
		s := w.approves(p)
		if now := w.fw.Alias(name); s.Where != change.Done || now["content"] != strings.Join(c.values[0].After, "\n") || now["updatefreq"] != was["updatefreq"] || now["path_expression"] != was["path_expression"] || w.fw.Tables[name] != now["content"] {
			t.Errorf("%s: %s %s %v", name, s.Where, s.Why, now)
		}
		back, err := w.relay.TakeBack(t.Context(), s.ID, ann)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s = w.approves(back); s.Where != change.Done || !maps.EqualFunc(w.fw.Alias(name), was, func(a, b any) bool { _, list := b.([]any); return list || a == b }) {
			t.Errorf("%s, back: %s %s %v", name, s.Where, s.Why, w.fw.Alias(name))
		}
	}
}

func TestFetchedAliasesRefused(t *testing.T) {
	const kept, entry = "did not say what the content", "doesn't write one of the new entries"
	fine := one("content", "https://lists.example.com/b.txt")
	for name, c := range map[string]struct {
		step change.Step
		want string
	}{
		"a key in the address now": {alias(change.Edit, "Key_in_it", fine), kept},
		"a query in it now":        {alias(change.Edit, "Query", fine), kept},
		"a sign-in now":            {alias(change.Edit, "Signs_in", fine), kept},
		"a field that is new":      {alias(change.Edit, "Newer", fine), kept},
		"its comment":              {alias(change.Edit, "Key_in_it", one("comment", "x")), "Change this one on the device"},
		"a sign-in":                {alias(change.Edit, "Feed", one("content", "https://me:pw@lists.example.com/b.txt")), "such as a password"},
		"a query":                  {alias(change.Edit, "Feed", one("content", "https://lists.example.com/b.txt?key=1")), entry},
		"a key":                    {alias(change.Edit, "Feed", one("content", "https://lists.example.com/1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed/b.txt")), entry},
		"another scheme":           {alias(change.Edit, "Feed", one("content", "ftp://lists.example.com/b.txt")), entry},
		"no web address":           {alias(change.Edit, "Feed", one("content", "192.0.2.1")), entry},
		"one good and one bad":     {alias(change.Edit, "Feed", one("content", feed, "Printers")), entry},
		"no country":               {alias(change.Edit, "Lands", one("content", "Switzerland")), entry},
		"no number":                {alias(change.Edit, "Provider", one("content", "AS64496")), entry},
		"it goes":                  {alias(change.Delete, "Feed"), "It deletes none that fetches its list"},
		"a new one":                {alias(change.Add, "New", one("type", "urltable"), fine), "doesn't know this value"},
		"the same address as now":  {alias(change.Edit, "Feed", one("content", feed)), "like this already"},
		"the kind":                 {alias(change.Edit, "Feed", one("type", hosts)), "doesn't know this value"},
	} {
		w := withLists(t)
		if _, err := w.steps(c.step); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "not-asked-for") || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %v %q", name, err, w.fw.Sent())
		}
	}
}

// Nobody knows what is in such a list, so it can hold the relay itself or the other end of its tunnel.
func TestFetchedAliasesKeepTheWay(t *testing.T) {
	step := alias(change.Edit, "Feed", one("content", "https://lists.example.com/b.txt"))
	for name, c := range map[string]struct {
		rule  map[string]any
		blind bool // nobody knows the ways
		fine  bool
	}{
		"another port":                {map[string]any{"destination_port": "8081"}, false, true},
		"another port, ways unknown":  {map[string]any{"destination_port": "8081"}, true, true},
		"web, behind what lets it in": {map[string]any{"destination_port": "443"}, false, true},
		"web, ways unknown":           {map[string]any{"destination_port": "443"}, true, false},
		"every port":                  {map[string]any{"destination_port": "", "action": "block"}, false, false},
		"off":                         {map[string]any{"destination_port": "", "enabled": "0"}, false, true},
	} {
		w := withLists(t)
		w.fw.Edit(rule(911), c.rule)
		w.fw.Apply()
		if c.blind {
			w.dev.ways = nil
		}
		if _, err := w.steps(step); c.fine != (err == nil) || !c.fine && !strings.Contains(err.Error(), errAlias.Error()) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFetchedAliasChangedSince(t *testing.T) {
	for name, fields := range map[string]map[string]any{"the address": {"content": "https://lists.example.com/c.txt"}, "how often": {"updatefreq": "7"}, "a sign-in": {"username": "somebody"}} {
		w := withLists(t)
		p, err := w.steps(alias(change.Edit, "Feed", one("content", "https://lists.example.com/b.txt")))
		if err != nil {
			t.Fatal(err)
		}
		w.fw.EditAlias("Feed", fields)
		if s := w.approves(p); s.Where != change.NotDone || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %s %s %q", name, s.Where, s.Why, w.fw.Sent())
		}
	}
}

// The backup has the address of a list that the relay can change, and none that can hold a key.
func TestFetchedAliasesInTheBackup(t *testing.T) {
	b, err := withLists(t).dev.Backup(t.Context(), []change.Step{alias(change.Edit, "Feed", one("comment", "x"))})
	if err != nil || !strings.Contains(string(b), `"content":"`+feed+`"`) || strings.Contains(string(b), fetchedFrom) || strings.Contains(string(b), "not-asked-for") {
		t.Error(err, string(b))
	}
}

func TestOpenAddress(t *testing.T) {
	for s, want := range map[string]bool{
		"https://lists.example.com": true, "https://lists.example.com/": true, feed: true, "http://192.0.2.8:8080/a.txt": true, "https://[2001:db8::1]/a": true, "https://git.example.com/lists/blocklist-ipsets/master/level1.netset": true,
		"https://lists.example.com/a8Kd93jfk2/list": false, "https://lists.example.com/84736251": false, "https://lists.example.com/abcdefghijklmnopqrstuvwxyz": false, "https://a@lists.example.com/": false,
		"https://lists.example.com/a?": false, "https://lists.example.com/a#b": false, "https://lists.example.com/%41": false, "https://lists.example.com/a;b=c": false, "HTTPS://lists.example.com/a": false,
		"https:lists.example.com": false, "https:///a": false, "lists.example.com/a": false, "file:///etc/passwd": false, "https://3f9a1bcd77e0.lists.example.com/": false, "": false,
	} {
		if isOpenAddress(s) != want {
			t.Error(s)
		}
	}
	for days, want := range map[string]string{"1": "1 day", "0.5": "12 hours", "1.0416667": "1 day and 1 hour", "0.0104167": "15 minutes", "": "", "0": "", "-1": "", "NaN": "", "x": ""} {
		if got := everyTime(days); got != want {
			t.Errorf("%s: %q", days, got)
		}
	}
}
