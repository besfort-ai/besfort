// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"strings"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/microsoft"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	mostPages    = 100      // of one list
	maxList      = 32 << 20 // the most the relay reads for one question, in all its lists together
	versionField = "api-version"
	filterField  = "$filter"
	changed      = "Maybe something changed in that moment: ask again"
)

// skipFields are the names under which Microsoft's pages have the text that says where the next page begins.
var skipFields = []string{"$skiptoken", "$skipToken"}

// pageRE is the form of that text. The pages don't describe it. These are the characters of base64 and a few that
// separate its parts.
var pageRE = regexp.MustCompile(`^[0-9A-Za-z._~=+/:;,!-]+$`)

// question is one call of a tool, with everything that it reads.
type question struct {
	c    *Client
	read int // bytes
}

func (q *question) incomplete(path, format string, args ...any) error {
	return q.c.Failed("GET "+base+path, fmt.Errorf("%w: "+format, append([]any{microsoft.ErrIncomplete}, args...)...))
}

// list reads a whole list, page by page. What it can't read as a whole is an error, never a shorter list. The rights are
// those of the token that the last page came with.
func list[T interface{ id() string }](ctx context.Context, q *question, path string, query url.Values, most int) (all []T, last *rights, err error) {
	seen, pages, query := map[string]bool{}, map[string]bool{}, maps.Clone(query)
	for {
		var answer struct {
			Value *[]T    `json:"value"`
			Next  *string `json:"nextLink"`
		}
		size, s, err := q.c.Get(ctx, path, query, maxList, &answer)
		q.read += size // also of an answer that the relay can't use
		switch {
		case err != nil:
			return nil, nil, err
		case answer.Value == nil:
			return nil, nil, q.incomplete(path, "it has no list")
		case q.read > maxList:
			return nil, nil, q.incomplete(path, "all of it is larger than %d MB, %s", maxList>>20, devicejson.TheMost)
		}
		if q.read > devicejson.Large { // many small pages are a large answer, too
			if err := sdk.Room(ctx); err != nil {
				return nil, nil, q.c.Failed("GET "+base+path, fmt.Errorf("%w: %w", devicejson.ErrBusy, err))
			}
		}
		for _, one := range *answer.Value {
			id := strings.ToLower(one.id())
			switch {
			case id == "":
				return nil, nil, q.incomplete(path, "an entry has no ID in the form Microsoft uses")
			case seen[id]:
				return nil, nil, q.incomplete(path, "an entry stands in it twice. "+changed)
			case len(all) == most:
				return nil, nil, q.incomplete(path, "the list has more than %d entries, %s", most, devicejson.TheMost)
			}
			seen[id] = true
			all = append(all, one)
		}
		if answer.Next == nil || *answer.Next == "" { // Microsoft's guide: the list goes on until this has no address any more
			return all, s.Rights, nil
		}
		field, token, ok := nextToken(*answer.Next, path, query)
		switch {
		case !ok:
			return nil, nil, q.incomplete(path, "the address of its next page is not one of this list")
		case pages[token]:
			return nil, nil, q.incomplete(path, "a page of it comes twice. "+changed)
		case len(pages) == mostPages-1:
			return nil, nil, q.incomplete(path, "it has more than %d pages, %s", mostPages, devicejson.TheMost)
		}
		pages[token] = true
		for _, name := range skipFields {
			query.Del(name)
		}
		query.Set(field, token)
	}
}

// nextToken takes the token out of the address of a next page, and the name it has there. Everything else has to be the
// same as in the question before. The relay then puts the token into an address of its own.
func nextToken(link, path string, query url.Values) (field, token string, ok bool) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Host != readHost || u.User != nil || u.Opaque != "" || u.Fragment != "" || !strings.EqualFold(u.EscapedPath(), base+path) {
		return "", "", false
	}
	fields, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", "", false
	}
	want := url.Values{versionField: query[versionField]}
	if fields.Has(filterField) { // the guide doesn't say whether it stands there again, and the relay sends it anyway
		want[filterField] = query[filterField]
	}
	for _, name := range skipFields {
		if fields.Has(name) {
			field, token = name, fields.Get(name)
		}
	}
	want.Set(field, token)
	next := maps.Clone(query)
	next.Set(field, token)
	return field, token, pageRE.MatchString(token) && len(next.Encode()) <= microsoft.MaxQuery && fields.Encode() == want.Encode()
}
