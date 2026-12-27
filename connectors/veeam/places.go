// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// backup is a set of copies as Veeam sends it. It says where they are.
type backup struct {
	ID    string `json:"id"`
	Kind  string `json:"jobType"`
	Place string `json:"repositoryId"`
}

func (b backup) id() string { return b.ID }

// machine is one in all backups that have it.
type machine struct {
	shown   string // its name in the review
	name    string // as Veeam sends it
	id      string // of all its entries
	entries []int
}

// place is where copies can be: a storage, or a larger one with all its parts.
type place struct {
	name  string
	tiers bool // it has a part for older copies, or one that the relay doesn't know
}

// placesOf returns the place behind each ID in the list of storage, in small letters. A part counts as the larger one that it
// is in. The list has no fixed order: a larger one can stand before its parts, behind them, or not at all.
func placesOf(all []repository) (places map[string]*place, larger map[string]string) {
	places, larger = map[string]*place{}, map[string]string{}
	at := func(id string) *place {
		if places[id] == nil {
			places[id] = &place{}
		}
		return places[id]
	}
	for _, one := range all {
		of, part := one.part()
		if of == "" {
			at(strings.ToLower(one.ID)).name = one.Name
			continue
		}
		id := strings.ToLower(one.Larger.ID)
		if id == "" { // nobody knows which one
			continue
		}
		larger[strings.ToLower(one.ID)] = id
		p := at(id)
		p.name, p.tiers = cmp.Or(p.name, one.Larger.Name), p.tiers || part != "Performance"
	}
	return places, larger
}

func (c *Client) reviewBackups(ctx context.Context, _ *clock, r *Report) error {
	all, err := list[backup](ctx, c, backupsPath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return err
	}
	r.backups = map[string]string{}
	for _, b := range all {
		if strings.Contains(b.Kind, "Replica") { // such a copy lies at another host, and not in the storage
			b.Place = ""
		}
		r.backups[strings.ToLower(b.ID)] = strings.ToLower(b.Place)
	}
	return nil
}

// seen are the places of all machines that have something in common, such as a name.
type seen map[string][]string

func (s seen) add(key string, places []string) {
	if key != "" {
		s[key] = append(s[key], places...)
	}
}

// elsewhere reports whether one of them is in another place, or in one that nobody knows. The lists are sorted, each place once.
func (s seen) elsewhere(key, place string) bool {
	list := s[key]
	return key != "" && (len(list) > 1 || len(list) == 1 && list[0] != place)
}

func (s seen) sort() {
	for key, list := range s {
		slices.Sort(list)
		s[key] = slices.Compact(list)
	}
}

// reviewPlaces looks for machines whose copies are all in one place. The list of machines names the backup, and the list of
// backups the place.
func (r *Report) reviewPlaces(k *clock, all []object, found []Machine, machines []machine) {
	if len(machines) == 0 || r.backups == nil {
		return // said already
	}
	if r.places == nil {
		r.gap("The relay doesn't have the list of storage, so it can't tell which places are the same.", checkOnePlace)
		return
	}
	places, larger := placesOf(r.places)

	// spots are the places of a machine, "" for one that nobody knows. A second place counts only with a good copy that isn't old.
	type spots struct {
		all, good []string
		copy      bool   // it has one, apart from those that Veeam calls corrupted or incomplete
		maybe     bool   // Veeam didn't say how many it has
		id        string // of the machine on its platform
		name      spelled
	}
	where := make([]spots, len(machines))
	names, ids, short, long := seen{}, seen{}, seen{}, seen{}
	for i, m := range machines {
		at := &where[i]
		at.name = spell(m.name)
		for _, e := range m.entries {
			o, s := all[e], found[e]
			if strings.Trim(o.PlatformID, "0-") != "" && strings.Trim(o.ObjectID, "0-") != "" {
				at.id = strings.ToLower(strings.Join([]string{o.Platform, o.PlatformID, o.ObjectID}, "\x00"))
			}
			if s.State == noCopy {
				continue
			}
			id := r.backups[strings.ToLower(o.Backup)]
			id = cmp.Or(larger[id], id)
			if places[id] == nil {
				id = ""
			}
			at.all = append(at.all, id)
			switch s.State {
			case noGoodCopy: // maybe it has none at all, and that is a finding of its own
			case goodCopy, noCheck:
				at.copy = true
				if made, _, ok := parse(s.Newest); ok && s.AgeHours != nil && k.at.Sub(made) <= oldCopy {
					at.good = append(at.good, id)
				}
			case markedCopy, brokenCopy, snapshot:
				at.copy = true
			default: // the relay didn't get an answer about the newest one
				at.copy, at.maybe = at.copy || o.Copies != nil, at.maybe || o.Copies == nil
			}
		}
		for _, list := range []*[]string{&at.all, &at.good} {
			slices.Sort(*list)
			*list = slices.Compact(*list)
		}
		names.add(thing(m.name), at.all)
		ids.add(at.id, at.all)
		if at.name.domain == "" {
			short.add(at.name.host, at.all)
		} else {
			long.add(at.name.host, at.all)
		}
	}
	for _, s := range []seen{names, ids, short, long} {
		s.sort()
	}

	only, order := map[string][]machine{}, []string{}
	var unknown, notGood, same, tiers, noNumber []string
	for i, m := range machines {
		at, other := where[i], short
		if at.name.domain == "" {
			other = long
		}
		known := slices.DeleteFunc(slices.Clone(at.good), func(id string) bool { return id == "" })
		switch {
		case !at.copy && !at.maybe || len(known) > 1:
		case !at.copy:
			noNumber = append(noNumber, m.shown)
		case slices.Contains(at.all, ""):
			unknown = append(unknown, m.shown)
		case len(at.all) > 1:
			notGood = append(notGood, m.shown)
		case places[at.all[0]].tiers:
			tiers = append(tiers, m.shown)
		case names.elsewhere(thing(m.name), at.all[0]) || ids.elsewhere(at.id, at.all[0]) || other.elsewhere(at.name.host, at.all[0]):
			same = append(same, m.shown)
		default:
			id := at.all[0]
			if only[id] == nil {
				order = append(order, id)
			}
			only[id] = append(only[id], m)
		}
	}
	for _, id := range order {
		var names, ids []string
		for _, m := range only[id] {
			names, ids = append(names, m.shown), append(ids, m.id)
		}
		slices.Sort(names)
		slices.Sort(ids)
		name, title := label(places[id].name), "1 machine has all its copies only in the storage "
		if n := len(names); n > 1 {
			title = fmt.Sprintf("%d machines have all their copies only in the storage ", n)
		}
		r.found(checkOnePlace, checkOnePlace.Severity, "storage "+name, title+name, "Veeam's lists name no copy anywhere else for: "+some(names)+".", id, ids)
	}
	r.unclear(noNumber, "Veeam doesn't say whether these have a copy at all", checkOnePlace)
	r.unclear(unknown, "Veeam doesn't say in which storage a copy of these is, or names one that isn't in its list", checkOnePlace)
	r.unclear(notGood, "These have copies in more than one place, but the relay knows of a good one that isn't older than 8 days in at most one of them", checkOnePlace)
	r.unclear(tiers, "The storage of these has a part for older copies, or one that the relay doesn't know. Veeam's list doesn't say whether their copies are there too", checkOnePlace)
	r.unclear(same, "Another entry with this name, or with the same ID on its platform, has its copies in another place, and nobody can say whether it is the same machine", checkOnePlace)
}
