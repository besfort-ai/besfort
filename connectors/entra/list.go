// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/microsoft"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	usersPath  = "users"
	groupsPath = "groups"
	rolesPath  = "roleManagement/directory/"

	// The fields that the relay asks for. The gate has them once more.
	userFields   = "id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,lastPasswordChangeDateTime,onPremisesSyncEnabled,externalUserState"
	groupFields  = "id,displayName,description,groupTypes,securityEnabled,mailEnabled,isAssignableToRole,visibility,onPremisesSyncEnabled"
	memberFields = "id,displayName,userPrincipalName,accountEnabled,userType"

	atOnce     = "999"    // entries in one page, the most Microsoft gives
	mostPages  = 600      // of one list. Microsoft may send fewer entries in a page
	maxList    = 32 << 20 // the most the relay reads for one question, in all its lists together
	nextField  = "$skiptoken"
	countField = "$count"
)

// pageRE is the form of the text that says where the next page begins. The guide doesn't describe it. These are the
// characters of base64 and the ones that need no quotes in a query.
var pageRE = regexp.MustCompile(`^[0-9A-Za-z._~'=+/:;,!*()-]+$`)

const changed = "Maybe the directory changed in that moment: ask again"

// question is one call of a tool, with everything that it reads.
type question struct {
	c      *Client
	read   int      // bytes
	inside *inside  // only for the admin roles
	notes  []string // about the rights, of each session that a part of the answer came with
}

func (q *question) about() About { return About{q.c.name, strings.Join(q.notes, " ")} }

func (q *question) incomplete(path, format string, args ...any) error {
	return q.c.Failed("GET "+base+path, fmt.Errorf("%w: "+format, append([]any{microsoft.ErrIncomplete}, args...)...))
}

// list reads a whole list, page by page, and sorts it by ID. What it can't read as a whole is an error, never a shorter list.
func list[T interface{ id() string }](ctx context.Context, q *question, path, fields string) ([]T, error) {
	query := url.Values{"$select": {fields}, "$top": {atOnce}}
	if fields == memberFields {
		query.Set(countField, "true")
	}
	return listWith[T](ctx, q, path, query)
}

// listWith does the same with another query, which is its own from then on.
func listWith[T interface{ id() string }](ctx context.Context, q *question, path string, query url.Values) ([]T, error) {
	all, seen, pages := []T{}, map[string]bool{}, map[string]bool{}
	for {
		var answer struct {
			Value *[]T    `json:"value"`
			Next  *string `json:"@odata.nextLink"`
		}
		size, s, err := q.c.Get(ctx, path, query, maxList, &answer)
		if err != nil {
			return nil, err
		}
		if note := s.Rights.note(); note != "" && !slices.Contains(q.notes, note) {
			q.notes = append(q.notes, note)
		}
		if answer.Value == nil {
			return nil, q.incomplete(path, "it has no list")
		}
		if q.read += size; q.read > maxList {
			return nil, q.incomplete(path, "all of it is larger than %d MB, %s", maxList>>20, devicejson.TheMost)
		}
		if q.read > devicejson.Large { // many small pages are a large answer, too
			if err := sdk.Room(ctx); err != nil {
				return nil, q.c.Failed("GET "+base+path, fmt.Errorf("%w: %w", devicejson.ErrBusy, err))
			}
		}
		for _, one := range *answer.Value {
			id := strings.ToLower(one.id())
			switch {
			case id == "":
				return nil, q.incomplete(path, "an entry has no ID")
			case seen[id]:
				return nil, q.incomplete(path, "an entry stands in it twice. "+changed)
			case len(all) == devicejson.MostEntries:
				return nil, q.incomplete(path, "the list has more than %d entries, %s", devicejson.MostEntries, devicejson.TheMost)
			}
			seen[id] = true
			all = append(all, one)
		}
		if answer.Next == nil {
			break
		}
		token, ok := nextToken(*answer.Next, path, query)
		switch {
		case !ok:
			return nil, q.incomplete(path, "the address of its next page is not one of this list")
		case pages[token]:
			return nil, q.incomplete(path, "a page of it comes twice. "+changed)
		case len(pages) == mostPages-1:
			return nil, q.incomplete(path, "it has more than %d pages, %s", mostPages, devicejson.TheMost)
		}
		pages[token] = true
		query.Set(nextField, token)
	}
	slices.SortFunc(all, func(a, b T) int { return strings.Compare(strings.ToLower(a.id()), strings.ToLower(b.id())) })
	return all, nil
}

// nextToken takes the token out of the address of a next page. Everything else in it has to be the same as in the
// question before. The relay then puts the token into an address of its own.
func nextToken(link, path string, query url.Values) (string, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Host != readHost || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.EscapedPath() != base+path {
		return "", false
	}
	fields, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(fields[nextField]) != 1 || !pageRE.MatchString(fields[nextField][0]) {
		return "", false
	}
	token := fields[nextField][0]
	want := maps.Clone(query)
	want.Set(nextField, token)
	if !fields.Has(countField) { // the guide doesn't say whether it stands there again, and the relay sends it anyway
		delete(want, countField)
	}
	return token, len(want.Encode()) <= microsoft.MaxQuery-len("%24count=true&") && fields.Encode() == want.Encode()
}

// PageArgs are the arguments every list has.
type PageArgs struct {
	DeviceArg
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 200."`
}

// Page is a part of a longer list.
type Page[T any] struct {
	About
	Group    *Group   `json:"group,omitempty"`    // whose members they are
	Eligible string   `json:"eligible,omitempty"` // whether the list of admin roles has these, too
	Total    int      `json:"total"`
	Offset   int      `json:"offset"`
	More     bool     `json:"more"`
	Items    []T      `json:"items"`
	Notes    []string `json:"notes,omitempty"`
}

func page[T any](q *question, all []T, a PageArgs, notes []string) *Page[T] {
	from := min(a.Offset, len(all))
	to := min(from+min(cmp.Or(a.Limit, 100), 200), len(all))
	return &Page[T]{About: q.about(), Total: len(all), Offset: a.Offset, More: to < len(all), Items: append([]T{}, all[from:to]...), Notes: notes}
}

// What somebody finds, and in which order, must not depend on a text that the relay hides.

// hiddenName is in every answer to a search, so that it says nothing about one of the entries.
const (
	hiddenName = "A name that the relay hides can't be found."
	standIns   = " This directory hides the names of people. The search finds somebody only by the whole text that stands for the name, such as user-abc-1."
	oldStandIn = "The question has a text like user-abc-1 that this relay didn't give since it started. After a restart all of them are different, so ask for the list again."
)

// shown is a text the way an answer shows it. ok: it isn't removed.
func (c *Client) shown(ctx context.Context, text string) (string, bool) {
	clean, reason := guard.Text(ctx, text)
	return guard.HideIn(ctx, c.hide).Text(clean), reason == ""
}

// has reports whether a text has the search in it. Both are lower case. A search that ends with a text for a hidden name
// finds only the whole one: mail-abc-1 is not in mail-abc-10.
func (c *Client) has(ctx context.Context, text, search string) bool {
	h, start := guard.HideIn(ctx, c.hide), strings.TrimRight(search, "0123456789")
	part := start[strings.LastIndex(strings.TrimSuffix(start, "-"), "-")+1:]
	if h == nil || start == search || !h.StandIns.In([]byte("-"+part)) {
		return strings.Contains(text, search)
	}
	for from := 0; ; {
		at := strings.Index(text[from:], search)
		if at < 0 {
			return false
		}
		end := from + at + len(search)
		if end == len(text) || text[end] < '0' || text[end] > '9' {
			return true
		}
		from += at + 1
	}
}

// finds reports whether a search finds a person with these names.
func (c *Client) finds(ctx context.Context, search string, names ...string) bool {
	h, search := guard.HideIn(ctx, c.hide), strings.ToLower(search)
	if c.hide != nil && (h == nil || !h.StandIns.In([]byte(search))) {
		return false // without a look at the names
	}
	return slices.ContainsFunc(names, func(name string) bool {
		clean, reason := guard.Text(ctx, name)
		switch {
		case reason != "":
			return false
		case c.hide != nil:
			return strings.EqualFold(h.User(clean), search)
		}
		return strings.Contains(strings.ToLower(clean), search)
	})
}

// order is what a person is sorted by. Where names are hidden, that is nothing, and the order by ID stays.
func (c *Client) order(ctx context.Context, name string) string {
	if c.hide != nil {
		return ""
	}
	clean, _ := guard.Text(ctx, name)
	return strings.ToLower(clean)
}

// sorted sorts by a key that takes a while to make. Entries with the same one keep their order.
func sorted[T any](all []T, key func(T) string) []T {
	type entry struct {
		key string
		of  T
	}
	list := make([]entry, len(all))
	for i, one := range all {
		list[i] = entry{key(one), one}
	}
	slices.SortStableFunc(list, func(a, b entry) int { return strings.Compare(a.key, b.key) })
	for i, one := range list {
		all[i] = one.of
	}
	return all
}

// What the relay says about a value that Microsoft didn't send.
const notKnown = "not known"

func yesNo(b *bool) string {
	switch {
	case b == nil:
		return notKnown
	case *b:
		return "yes"
	}
	return "no"
}

func date(text string) string {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil || t.Year() < 1900 {
		return notKnown
	}
	return t.UTC().Format(time.RFC3339)
}

// unknown counts the fields without a value, by name.
type unknown map[string]int

func (u unknown) look(field, value string) {
	if value == notKnown {
		u[field]++
	}
}

func (u unknown) note() []string {
	if len(u) == 0 {
		return nil
	}
	var all []string
	for _, field := range slices.Sorted(maps.Keys(u)) {
		all = append(all, fmt.Sprintf("%s %d", field, u[field]))
	}
	return []string{`Where it says "not known", or a name is missing, the relay got no value or one that it doesn't know, and that is not a no. How often, also on other pages: ` + strings.Join(all, ", ") + "."}
}
