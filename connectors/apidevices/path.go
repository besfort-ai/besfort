// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package apidevices

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	longestPath = 500
	wholeWords  = "get|show|read|list|all|full|whole|complete|entire|current|active|running|startup|saved|dump|raw|text|json|xml|view|everything"
)

var (
	pathForm  = regexp.MustCompile(`^(?:/[A-Za-z0-9._~:@$,;=+-]*)+$`)
	queryForm = regexp.MustCompile(`^(?:[A-Za-z0-9._~:@$,;=+*()/?&\[\]-]|%[0-9A-Fa-f]{2})*$`)
	letterRE  = regexp.MustCompile(`[A-Za-z]+`)
	// wholeRE and moreRE are for the last part of a path, in small letters and without anything else.
	wholeRE = regexp.MustCompile(`^(` + wholeWords + `)*((config|configs|configuration|conf|cfg)(` + wholeWords + `)*|techsupport)$`)
	moreRE  = regexp.MustCompile(`^(` + wholeWords + `)+$`)
	// fileRE matches names of files that a device hands out (configurations, backups, keys, archives, binaries, logs).
	fileRE = regexp.MustCompile(`(?i)\.(cfg|conf|config|ini|env|bak|backup|bkp|sav|old|key|pem|p12|pfx|jks|kdbx?|crt|cer|der|ovpn|wg|ppk|pub|tar|tgz|gz|bz2|xz|zip|7z|rar|bin|img|iso|rom|fw|pkg|deb|rpm|exe|dll|so|sh|bat|ps1|py|pl|rb|sql|sqlite|db|dump|dmp|pcap|cap|log|csv|pdf|docx?|xlsx?)$`)
	// otherRE is the address of something else.
	otherRE = regexp.MustCompile(`(?i)[a-z]:/|[?&;][^=&;]*(url|uri|callback|redirect|webhook)[^=&;]*=`)
	// notOther are words that only have the letters of one of these names in them.
	notOther = regexp.MustCompile(`(?i)security|during|hourly`)

	// inOne are whole-configuration names written together or with separators between their words.
	inOne = []string{
		"runningconfig", "startupconfig", "fullconfig", "allconfig", "wholeconfig", "completeconfig",
		"entireconfig", "activeconfig", "currentconfig", "savedconfig", "getconfig", "showconfig",
		"dumpconfig", "rawconfig", "configdump", "configall", "configfull", "techsupport",
	}

	// handsOut are collections whose single entries can hand out a saved configuration or file.
	handsOut = map[string]bool{
		"backups": true, "snapshots": true, "archives": true, "exports": true, "dumps": true,
		"bundles": true, "configs": true, "configurations": true, "files": true, "downloads": true,
	}

	// aboutList are words behind a handsOut collection that ask about the collection itself, not one saved entry.
	aboutList = map[string]bool{
		"status": true, "state": true, "summary": true, "count": true, "stat": true, "stats": true,
		"schedule": true, "schedules": true, "policy": true, "policies": true, "settings": true,
		"job": true, "jobs": true, "history": true, "log": true, "logs": true, "info": true, "list": true,
	}

	// listParams are query parameter names that only shape a list rather than picking one saved entry.
	listParams = map[string]bool{
		"limit": true, "offset": true, "page": true, "per_page": true, "perpage": true,
		"pagesize": true, "page_size": true, "size": true, "count": true, "top": true, "$top": true,
		"skip": true, "$skip": true, "sort": true, "order": true, "orderby": true, "order_by": true,
		"dir": true, "direction": true, "format": true, "start": true, "from": true, "to": true,
		"since": true, "until": true, "fields": true, "status": true, "state": true, "type": true,
		"kind": true, "filter": true, "search": true, "q": true,
	}

	// These only say in which form the answer comes, and from which entry on.
	form = regexp.MustCompile(`([?&])format=(json|JSON)(&|$)`)
	from = regexp.MustCompile(`([?&])start=[0-9-]+(&|$)`)
)

// parse checks what the assistant wants to read. The answer is a path with its query, and nothing that leads to another host.
func parse(text string) (*url.URL, error) {
	path, query, _ := strings.Cut(text, "?")
	switch {
	case len(text) > longestPath:
		return nil, fmt.Errorf("path is longer than %d characters", longestPath)
	case !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//"):
		return nil, errors.New("path must begin with one slash, such as /api/v1/status, without the address of the device")
	case !pathForm.MatchString(path) || !queryForm.MatchString(query):
		return nil, errors.New("path has a character that the relay doesn't send. Percent signs work only behind the question mark")
	case slices.ContainsFunc(strings.Split(path, "/"), func(part string) bool {
		pieces := strings.Split(part, ";")
		return slices.Contains(pieces, ".") || slices.Contains(pieces, "..")
	}):
		return nil, errors.New("path must not have . or .. as one of its parts")
	}
	plain, err := url.QueryUnescape(query)
	if err != nil || strings.ContainsFunc(plain, func(r rune) bool { return r == '%' || r > '~' || unicode.IsControl(r) }) {
		return nil, errors.New("path has something behind the question mark that the relay doesn't send")
	}
	if strings.Contains(plain, "//") || strings.Contains(plain, "..") || otherRE.MatchString(notOther.ReplaceAllString(path+"?"+plain, "x")) {
		return nil, errors.New("path has another address or another place in it. The relay reads only this device, and sent nothing")
	}
	if why := handed(path, plain); why != "" {
		return nil, errors.New(why)
	}
	if word, why := does(path, plain); word != "" {
		return nil, fmt.Errorf("path has %q in it (%s). The relay only reads, so it sent nothing", word, why)
	}
	return &url.URL{Path: path, RawQuery: query}, nil
}

// queryPairs splits an unescaped query string into name/value pairs.
func queryPairs(plain string) [][2]string {
	if plain == "" {
		return nil
	}
	var pairs [][2]string
	for _, item := range strings.FieldsFunc(plain, func(r rune) bool { return r == '&' || r == ';' }) {
		name, val, _ := strings.Cut(item, "=")
		pairs = append(pairs, [2]string{name, val})
	}
	return pairs
}

// onlyLetters keeps ASCII letters in small letters.
func onlyLetters(text string) string {
	return strings.Map(func(r rune) rune {
		if r = unicode.ToLower(r); r >= 'a' && r <= 'z' {
			return r
		}
		return -1
	}, text)
}

// hasFile reports whether any slash- or semicolon-separated piece of text ends with a file extension in fileRE.
func hasFile(text string) bool {
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == '/' }) {
		for _, piece := range strings.Split(part, ";") {
			if fileRE.MatchString(piece) {
				return true
			}
		}
	}
	return false
}

// hasInOne reports whether text (or any slash-separated part of it) contains a whole-configuration name.
func hasInOne(text string) bool {
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == '/' }) {
		low := onlyLetters(part)
		for _, w := range inOne {
			if strings.Contains(low, w) {
				return true
			}
		}
	}
	return false
}

// handed reports why a path or its query hands out a file, a whole configuration, or a saved copy of one.
func handed(path, plain string) string {
	const (
		msgWhole = "path asks for a file or the whole configuration, and that can hold keys. The relay sent nothing. Ask for a part of it"
		msgSaved = "path asks for a saved configuration or file, and that can hold keys. The relay sent nothing. Ask for the list or status instead"
	)
	if hasFile(path) || whole(path) || hasInOne(path) {
		return msgWhole
	}
	pairs := queryPairs(plain)
	for _, p := range pairs {
		name, val := p[0], p[1]
		if hasFile(val) || hasInOne(name) || hasInOne(val) || (val != "" && whole(val)) {
			return msgWhole
		}
		if val != "" && picksSavedEntry(val, nil) {
			return msgSaved
		}
	}
	if picksSavedEntry(path, pairs) {
		return msgSaved
	}
	return ""
}

// picksSavedEntry reports whether a slash-separated path (and optional query pairs on that path) selects
// one saved configuration or file entry from a handsOut collection.
func picksSavedEntry(path string, pairs [][2]string) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	for i, part := range parts {
		if !hasHandsOut(part) {
			continue
		}
		// Case 1: an ID, number, or non-metadata value is attached in the same segment (e.g. backups-12, backups:12, backups;id=12).
		if attachedInSegment(part) {
			return true
		}
		// Case 2: a following path segment picks an entry (e.g. /backups/12) rather than metadata about the list.
		if i+1 < len(parts) {
			nextWords := inOrder(parts[i+1])
			if len(nextWords) == 0 || !slices.ContainsFunc(nextWords, func(w string) bool { return aboutList[w] }) {
				return true
			}
			continue
		}
		// Case 3: the path ends at the collection and a query parameter picks an entry (e.g. /backups?id=12).
		for _, p := range pairs {
			name := strings.ToLower(p[0])
			if name != "" && !listParams[name] {
				return true
			}
		}
	}
	return false
}

// hasHandsOut reports whether a path segment names a handsOut collection.
func hasHandsOut(part string) bool {
	return slices.ContainsFunc(inOrder(part), func(w string) bool { return handsOut[w] })
}

// attachedInSegment reports whether a segment containing a handsOut word also has an entry ID, number, or
// non-metadata value attached after it in the same segment (such as backups-12, backups:12, backups12, backups;id=12).
func attachedInSegment(part string) bool {
	low := strings.ToLower(part)
	for _, w := range inOrder(part) {
		if !handsOut[w] {
			continue
		}
		idx := strings.Index(low, w)
		if idx < 0 {
			continue
		}
		rest := part[idx+len(w):]
		if rest == "" {
			continue
		}
		// Anything left after the collection word in the same segment must be only metadata words (e.g. -status).
		restWords := inOrder(rest)
		hasDigit := strings.ContainsFunc(rest, func(r rune) bool { return r >= '0' && r <= '9' })
		if hasDigit || len(restWords) == 0 {
			return true
		}
		if slices.ContainsFunc(restWords, func(rw string) bool { return !aboutList[rw] }) {
			return true
		}
	}
	return false
}

// whole says whether the last part of a path means the whole configuration, such as /config.json or /config/all. /config/ports
// is only a piece of it.
func whole(path string) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	// Whatever stands behind such a sign, or behind the first dot, only says more about the word before it.
	pieces := func(part string) (all []string) {
		for _, piece := range strings.FieldsFunc(part, func(r rune) bool { return strings.ContainsRune(";,@+:=~$", r) }) {
			name, _, _ := strings.Cut(strings.TrimLeft(piece, "."), ".")
			all = append(all, onlyLetters(name))
		}
		return all
	}
	for i := len(parts) - 1; i >= 0; i-- {
		words := pieces(parts[i])
		if fileRE.MatchString(parts[i]) || slices.ContainsFunc(words, wholeRE.MatchString) {
			return true
		}
		if len(words) > 0 && parts[i][0] != ';' && !slices.ContainsFunc(words, func(w string) bool { return w == "" || moreRE.MatchString(w) }) {
			return false // a piece of something
		}
	}
	return false
}

// does returns the first word and reason that say a request does more than read, or empty strings.
func does(path, plain string) (string, string) {
	cleaned := "?" + plain
	cleaned = from.ReplaceAllString(form.ReplaceAllString(cleaned, "$1$3"), "$1$2")
	cleaned = strings.TrimPrefix(cleaned, "?")

	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	for i, part := range parts {
		var next string
		if i+1 < len(parts) {
			if nw := inOrder(parts[i+1]); len(nw) > 0 {
				next = nw[0]
			}
		}
		if w, why := checkPiece(part, next); w != "" {
			return w, why
		}
	}
	for _, p := range queryPairs(cleaned) {
		if w, why := checkPiece(p[0], ""); w != "" {
			return w, why
		}
		for _, sub := range strings.FieldsFunc(p[1], func(r rune) bool { return r == '/' }) {
			if w, why := checkPiece(sub, ""); w != "" {
				return w, why
			}
		}
	}
	return "", ""
}

// checkPiece checks one path segment or query name/value for action words.
func checkPiece(piece, next string) (string, string) {
	ws := inOrder(piece)
	if w, why := actionIn(ws, next); w != "" {
		return w, why
	}
	if w, why := capsAction(piece); w != "" {
		return w, why
	}
	// If the piece wasn't already excused as a reading phrase, also catch split compound actions like power-down.
	hasBefore := len(ws) > 0 && (before[ws[0]] || (len(ws) > 1 && reading[ws[0]] && before[ws[1]]))
	hasAfter := len(ws) > 1 && after[ws[len(ws)-1]] || after[next]
	if !hasBefore && !hasAfter {
		joined := onlyLetters(piece)
		for _, w := range inOneAction {
			if strings.Contains(joined, w) {
				return w, whyWord[w]
			}
		}
	}
	return "", ""
}
