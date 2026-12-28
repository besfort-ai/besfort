// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
)

// Known is a value in an answer, or the words "not known". A 0 or a gap could be taken for what the server said.
type Known[T any] struct{ value *T }

// MarshalJSON implements [json.Marshaler].
func (k Known[T]) MarshalJSON() ([]byte, error) {
	if k.value == nil {
		return json.Marshal(notKnown)
	}
	return json.Marshal(*k.value)
}

// Storage is a place where backups are, which Veeam calls a repository.
type Storage struct {
	Name        string         `json:"name"`
	Kind        string         `json:"kind"`
	State       string         `json:"state"`
	PartOf      string         `json:"part_of,omitempty"` // the name of a larger place
	Part        string         `json:"part,omitempty"`    // what Veeam uses this one for in it
	PercentFree Known[float64] `json:"percent_free"`
	Capacity    Known[float64] `json:"capacity_gb"`
	Free        Known[float64] `json:"free_gb"`
	Used        Known[float64] `json:"used_gb"`
	OutOfDate   Known[bool]    `json:"out_of_date"`
	Newest      string         `json:"newest_copy,omitempty"` // not for a part of a larger place
}

// Storages is a part of the list of these places.
type Storages struct {
	Device string         `json:"device"`
	States map[string]int `json:"states"`
	Page
	Items []Storage `json:"items"`
	Notes []string  `json:"notes,omitempty"`
}

const (
	online  = "online"
	offline = "offline"
)

// repository is a place as Veeam sends it. The description, the host and the path are left out.
type repository struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Capacity  *float64 `json:"capacityGB"`
	Free      *float64 `json:"freeGB"`
	Used      *float64 `json:"usedSpaceGB"`
	Online    *bool    `json:"isOnline"`
	OutOfDate *bool    `json:"isOutOfDate"`
	Larger    *struct {
		ID   string `json:"scaleOutRepositoryId"`
		Name string `json:"membership"`
		Part string `json:"extentType"`
	} `json:"scaleOutRepositoryDetails"` // only for a part of one
}

// part returns the name of the larger place that this one is a part of, and which part it is.
func (r repository) part() (of, part string) {
	if r.Larger == nil || r.Larger.ID == "" && r.Larger.Name == "" && r.Larger.Part == "" {
		return "", ""
	}
	if part = r.Larger.Part; !slices.Contains([]string{"Performance", "Capacity", "Archive"}, part) {
		part = notKnown
	}
	return cmp.Or(r.Larger.Name, notKnown), part
}

func (r repository) id() string { return r.ID }

// setup says how a place for backups is set up.
type setup struct {
	ID         string `json:"id"`
	Repository struct {
		Advanced struct {
			Rotated bool `json:"rotatedDrives"`
		} `json:"advancedSettings"`
	} `json:"repository"`
}

func (s setup) id() string { return s.ID }

// swapped are the places that are set up for drives that somebody swaps, by their ID.
func (c *Client) swapped(ctx context.Context) (map[string]bool, error) {
	all, err := list[setup](ctx, c, setupPath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, one := range all {
		out[one.ID] = one.Repository.Advanced.Rotated
	}
	return out, nil
}

func (r repository) state() string {
	switch {
	case r.Online == nil:
		return notKnown
	case *r.Online:
		return online
	}
	return offline
}

// space returns only numbers that can be right, and percent is how much of the capacity is free. A free space without a
// capacity says nothing, and with more free space than capacity nobody knows which of the two is wrong.
func (r repository) space() (capacity, free, used, percent *float64) {
	if r.Used != nil && *r.Used > 0 {
		used = r.Used
	}
	if r.Capacity == nil || *r.Capacity <= 0 || r.Free != nil && *r.Free > *r.Capacity {
		return nil, nil, used, nil // and here a used space of 0 is no number either
	}
	if r.Used != nil && *r.Used == 0 {
		used = r.Used
	}
	if r.Free == nil || *r.Free < 0 {
		return r.Capacity, nil, used, nil
	}
	share := *r.Free / *r.Capacity * 100
	return r.Capacity, r.Free, used, &share
}

// notSeen is what a person has to know about storage on disks that somebody can take out.
const notSeen = "The relay can't see whether a disk that somebody can take out is there right now."

// urgent puts first what is offline, then what nobody knows, and then the least free space.
func (r repository) urgent() (group int, percent float64) {
	_, _, _, share := r.space()
	if share != nil {
		percent = *share
	}
	switch {
	case r.state() == offline:
		return 0, percent
	case r.state() == notKnown:
		return 1, percent
	case share == nil:
		return 2, 0
	}
	return 3, percent
}

// storage doesn't show the clock of the server: Veeam doesn't say from when its numbers are, and a time beside them would look
// as if it did. The newest copy has a time of its own.
func (c *Client) storage(ctx context.Context, search string, offset, limit int) (*Storages, error) {
	all, err := list[repository](ctx, c, storagePath, url.Values{"orderColumn": {"Name"}})
	if err != nil {
		return nil, err
	}
	var more []string
	switch {
	case len(all) == 0:
		more = append(more, "The server names no storage for backups. That doesn't prove that there is none: maybe the application of the relay may not see it.")
	case search != "":
		all = slices.DeleteFunc(all, func(r repository) bool { return !c.named(ctx, r.Name, search) })
		if len(all) == 0 {
			more = append(more, "No name in the list has this text. That doesn't prove that there is no such storage: maybe it has another name there, or stands in a list of Veeam that the relay doesn't read.")
		}
	}
	if search != "" {
		more = append(more, hiddenName)
	}
	slices.SortFunc(all, func(a, b repository) int {
		one, less := a.urgent()
		two, more := b.urgent()
		return cmp.Or(one-two, cmp.Compare(less, more), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	out := &Storages{Device: c.name, States: map[string]int{}, Items: []Storage{}}
	unclear, full, old, parts := 0, 0, 0, 0
	for _, r := range all {
		out.States[r.state()]++
		if _, _, _, percent := r.space(); percent == nil {
			unclear++
		} else if *percent == 0 {
			full++
		}
		if of, _ := r.part(); of != "" {
			parts++
		}
		if r.OutOfDate != nil && *r.OutOfDate {
			old++
		}
	}
	var shown []repository
	shown, out.Page = part(all, offset, limit)
	k, newest, why := (*clock)(nil), []string(nil), error(nil)
	if len(shown) > 0 {
		if k, why = c.clock(ctx); why == nil {
			newest, why, err = c.newestOn(ctx, k, shown, askTime)
		}
		if err = cmp.Or(ctx.Err(), err); err != nil {
			return nil, err
		}
	}
	noCopyTime := 0
	for i, r := range shown {
		capacity, free, used, percent := r.space()
		if percent != nil { // rounded down, so that it never looks better than it is
			down := math.Floor(*percent*10+1e-9) / 10
			percent = &down
		}
		of, which := r.part()
		var copied string
		if of == "" {
			copied = notKnown
			if newest != nil {
				copied = newest[i]
			}
			if copied == notKnown {
				noCopyTime++
			}
		}
		out.Items = append(out.Items, Storage{
			Name: r.Name, Kind: cmp.Or(r.Type, notKnown), State: r.state(), PartOf: of, Part: which, OutOfDate: Known[bool]{r.OutOfDate},
			PercentFree: Known[float64]{percent}, Capacity: Known[float64]{capacity}, Free: Known[float64]{free}, Used: Known[float64]{used}, Newest: copied,
		})
	}
	note := func(n int, format string) {
		if n > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf(format, n))
		}
	}
	out.Notes = more
	note(full, "Storage without any free space: %d.")
	note(out.States[offline], "Storage that is offline: %d. A disk that somebody took out looks the same. The state and the numbers there can be old, and this answer has no date for them.")
	note(out.States[online], "Storage that is online: %d. "+notSeen)
	note(out.States[notKnown], "Storage where Veeam doesn't say whether it is online: %d. The numbers there can be old, too.")
	note(unclear, "Storage where it is not known how much is free: %d. Veeam sends no number there, or one that can't be right. Don't call it full, and don't call it fine. Look at it in Veeam.")
	note(parts, "Storage that is part of a larger one: %d. The relay doesn't know whether such a part is in maintenance or sealed. Then it takes no new backups, and its free space is no use.")
	if note(noCopyTime, "Storage in this answer where the time of the newest copy is not known: %d."); why != nil {
		out.Notes = append(out.Notes, "The relay could not read all newest copies: "+why.Error())
	}
	if k != nil {
		out.Notes = append(out.Notes, k.notes()...)
	}
	note(old, "Storage with parts of Veeam that are out of date: %d. That says nothing about the space.")
	if left := out.Total - out.Offset - len(shown); left > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Not in this answer: %d more. Ask again with offset %d.", left, out.Offset+len(shown)))
	}
	return out, nil
}
