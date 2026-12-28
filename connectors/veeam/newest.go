// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// olderThan begins what the relay says about a place whose newest copy stands behind the part of the list that it read.
const olderThan = "older than "

// newestOn returns when the newest copy on each of these places was made, in their order. It is empty for a part of a larger
// place, because Veeam names only the larger one. why says what the relay could not read, and only a stop is an error.
//
// It reads the list of all copies that Veeam calls neither corrupted nor incomplete, newest first, like latest does for
// machines. It asks for no single copy.
func (c *Client) newestOn(ctx context.Context, k *clock, places []repository, limit time.Duration) (newest []string, why, err error) {
	newest = make([]string, len(places))
	missing := map[string]int{}
	for i, one := range places {
		if of, _ := one.part(); of == "" {
			newest[i], missing[strings.ToLower(one.ID)] = notKnown, i
		}
	}
	if len(missing) == 0 {
		return newest, nil, nil
	}
	ends := time.Now().Add(limit)
	if end, ok := ctx.Deadline(); ok {
		if two := time.Now().Add(time.Until(end) / 3 * 2); two.Before(ends) {
			ends = two
		}
	}
	all, why := list[backup](ctx, c, backupsPath, url.Values{"orderColumn": {"Name"}})
	if why != nil {
		return newest, why, ctx.Err()
	}
	const elsewhere = "at another host"
	placeOf, used, lost := map[string]string{}, map[string]bool{}, false
	for _, b := range all {
		place := strings.ToLower(b.Place)
		if strings.Contains(b.Kind, "Replica") { // such a copy isn't in the storage
			place = elsewhere
		}
		placeOf[strings.ToLower(b.ID)], used[place], lost = place, true, lost || place == ""
	}
	// rest is for each place that has no copy up to there.
	rest := func(says string) {
		for place, i := range missing {
			newest[i] = says
			if !used[place] {
				newest[i] = noCopy
			}
		}
	}
	if !lost { // otherwise a copy that nobody can place may be there
		rest(notKnown)
	}
	var last restorePoint
	read, before := 0, 0
	for page := 0; page < mostPages && len(missing) > 0 && time.Now().Before(ends); page++ {
		var answer copies
		if _, why = c.get(ctx, copiesPath, url.Values{
			"isCorruptedFilter": {"false"}, "isIncompleteFilter": {"false"},
			"limit": {strconv.Itoa(atOnce)}, "orderAsc": {"false"}, "orderColumn": {"CreationTime"}, "skip": {strconv.Itoa(max(read-1, 0))},
		}, maxAnswer, &answer); why != nil {
			return newest, why, ctx.Err()
		}
		if answer.Data == nil || answer.Pages == nil || answer.Pages.Total == nil || *answer.Pages.Total < before {
			return newest, nil, nil
		}
		before = *answer.Pages.Total
		data := *answer.Data
		if read > 0 { // each part begins with the last copy of the one before. Otherwise the list has moved
			if len(data) == 0 || data[0].ID == "" || data[0].ID != last.ID {
				return newest, nil, nil
			}
			data = data[1:]
		}
		for _, one := range data {
			at, zone, ok := parse(one.Created)
			was, _, _ := parse(last.Created)
			place := placeOf[strings.ToLower(one.Backup)]
			switch {
			case ok && zone && last.Created != "" && at.After(was): // it isn't in this order, so nothing in it is sure to be the newest
				for i := range newest {
					if newest[i] != "" && newest[i] != noCopy {
						newest[i] = notKnown
					}
				}
				return newest, nil, nil
			case place == "": // it can be on each of the places without a copy up to here, also on one that no backup in the list uses
				for _, i := range missing {
					newest[i] = notKnown
				}
				return newest, nil, nil
			case !ok || !zone || at.After(k.now().Add(drift)): // nobody knows when it was made
				return newest, nil, nil
			}
			last = one
			if i, ok := missing[place]; ok {
				newest[i], _ = k.when(one.Created, true)
				delete(missing, place)
			}
		}
		if read += len(data); read >= before {
			if !lost {
				rest(noGoodCopy)
			}
			return newest, nil, nil
		}
		if len(data) == 0 {
			return newest, nil, nil
		}
	}
	if at, _ := k.when(last.Created, true); !lost && at != "" && at != notKnown {
		rest(olderThan + at)
	}
	return newest, nil, nil
}
