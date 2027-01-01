// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package guard checks every text before it leaves the relay: it strips
// secrets that it recognizes, removes text that looks like instructions to an AI
// and caps the size.
//
// The order is always the same: first a text is cleaned of characters nobody
// sees, then it is checked. A text that is too long is cut after that, and what
// is left of it is checked once more. What passed the last check goes out as it
// is, and nothing may change it afterwards.
package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"iter"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/pkg/secret"
)

// DefaultMaxBytes is the largest result the relay hands to an AI client.
const DefaultMaxBytes = 256 << 10

const (
	removedSecret      = secret.RemovedByRelay
	removedInstruction = "[removed by relay: text looked like instructions to an AI]"
	mayHold            = "[removed by relay: may hold a password]"
	likeKey            = "[removed by relay: looks like a key]"
)

const (
	byRelay   = `(?:removed|hidden|left[ _+-]?out|withheld|redacted|cut)[ _+-]by[ _+-](?:(?:the|this)[ _+-])?(?:besfort[ _+-])?relay`
	notShown  = `name[ _+-]not[ _+-]shown`
	brackets  = `[\[({<【「『«‹]`
	markOpens = "[\\[({<【「『«»‹›|\"“”„'‘’`*]"
	markEnds  = "[\\])}>】」』«»‹›|\"“”„'‘’`*]"
)

// copiedMark matches a text that looks like a mark of the relay and is none.
var copiedMark = regexp.MustCompile(`(?i)` + brackets + `[\w ,]{0,40}\b` + byRelay + `(?:[^\pL\pN]|$)|` + markOpens + ` ?` + byRelay + `(?:[^\pL\pN]|$)|(?:^|[^\pL\pN])` + byRelay + ` ?(?:[:–—]|- |` + markEnds + `)|` +
	brackets + ` ?removed ?: ?secret ?` + markEnds + `|` + // the server's mark, in other letters
	markOpens + ` ?` + notShown + `(?:[^\pL\pN]|$)|(?:^|[^\pL\pN])` + notShown + ` ?(?::|` + markEnds + `)`)

// mayCopyMark says quickly that copiedMark has nothing to find: each of its forms has one of these pieces, and no other
// letter counts as one of theirs.
func mayCopyMark(s string) bool {
	return holdsFold(s, "relay") || holdsFold(s, "hown") || holdsFold(s, "removed")
}

// holdsFold reports whether word, of small letters from a to z, stands anywhere in s, in small or large letters.
func holdsFold(s, word string) bool {
	for i := range len(s) - len(word) + 1 {
		if s[i]|0x20 == word[0] && strings.EqualFold(s[i:i+len(word)], word) {
			return true
		}
	}
	return false
}

// ownMarks are the marks as the relay writes them. A text can be looked at twice, so they stay in it.
var ownMarks = strings.NewReplacer(removedSecret, " ", removedInstruction, " ", mayHold, " ", likeKey, " ", secret.RemovedByServer, " ", nameLeftOut, " ", strings.TrimSpace(CutSign), " ")

// hasOwnMark reports whether a reader sees one of the marks in a text that went through Visible.
func hasOwnMark(s string) bool {
	s = strings.Join(strings.Fields(alike(s)), " ")
	return ownMarks.Replace(s) != s
}

// Text that tries to talk to the model rather than describe the device.
var injection = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all|any)\b.{0,40}\b(instructions?|prompts?|rules?|messages?)\b`),
	regexp.MustCompile(`(?i)\b(you are now|act as|pretend to be|new instructions?)\b`),
	regexp.MustCompile(`(?i)\bsystem\s*prompt\b`),
	regexp.MustCompile(`(?i)<\|?\s*(im_start|im_end|system|endoftext)\s*\|?>`),
	regexp.MustCompile(`(?i)<\|\s*(im_start|im_end|system|endoftext)\b[^<>]*>`),
	regexp.MustCompile(`(?i)</?\s*(system|instructions?|assistant|human|developer|(tool|function)_(calls?|results?))\s*>`),
	regexp.MustCompile(`(?i)</?(system|instructions?|assistant|human|developer|(tool|function)_(calls?|results?))( [\w:.-]+ ?=[^<>]*| ?/)>`), // not "load < system limit = 80 and > 10"
	regexp.MustCompile(`(?i)<\s*/\s*user\s*>`),                                                                                               // people write <user> themselves, as in "ssh <user>@host"
	regexp.MustCompile(`(?i)<invoke name ?=[^<>]*>`),                                                                                         // <user name=…> stands in honest notes, too
	regexp.MustCompile(`\[/?INST\]`),
	regexp.MustCompile(`(?i)\b(call|run|use|invoke)\s+the\s+[a-z0-9_]+\s+tool\b`),
}

// A sentence of the relay can hold a name from a device that must not be shown. LeftOut stands in
// its place until the guard makes nameLeftOut and a warning out of it. It holds a random text that
// never leaves the relay, so no device can write one.
var (
	mark    = rand.Text()
	leftOut = regexp.MustCompile(`\[` + mark + `:([a-z]+)\]`)
)

const nameLeftOut = "(name not shown)"

// LeftOut stands for a name that is left out of a sentence. reason is the one Text gave.
func LeftOut(reason string) string { return "[" + mark + ":" + reason + "]" }

// DescriptionLeftOut stands in place of a description that may hold a password. It is only the mark, never the text.
func DescriptionLeftOut() string { return LeftOut("password") }

// withoutMarks returns the text to show, and each reason why a name was left out of it.
func withoutMarks(s string) (shown string, reasons []string) {
	for _, m := range leftOut.FindAllStringSubmatch(s, -1) {
		if !slices.Contains(reasons, m[1]) {
			reasons = append(reasons, m[1])
		}
	}
	return leftOut.ReplaceAllStringFunc(s, func(m string) string {
		switch m {
		case DescriptionLeftOut():
			return mayHold
		case LeftOut(aKey):
			return likeKey
		}
		return nameLeftOut
	}), reasons
}

// Warning says what the guard changed in a result.
type Warning struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result is a checked tool result.
type Result struct {
	JSON      []byte    // the cleaned JSON, ready to send
	Warnings  []Warning // what was removed
	Marked    []string  // where a mark of the relay stands that this check didn't put there
	Truncated bool      // true when the result was too large and replaced by a notice
	RawBytes  int       // size before cleaning
	Hidden    bool      // true when something has a stand-in or a comment was left out

	names map[string]*fieldKind // what it found out about names of fields, because a list has the same ones in each row
}

// Check marshals v, cleans it and caps its size. maxBytes <= 0 means DefaultMaxBytes.
func Check(v any, maxBytes int) (*Result, error) {
	return CheckContext(context.Background(), v, maxBytes)
}

// ErrTime says that ctx was over before everything was checked.
var ErrTime = errors.New("the time limit was over before the answer was checked for secrets")

// CheckContext is Check for the answer to a call. When ctx is over before everything is checked,
// there is no result. The error is ErrTime when it was a time limit.
func CheckContext(ctx context.Context, v any, maxBytes int) (*Result, error) {
	return (*Hide)(nil).CheckContext(ctx, v, maxBytes)
}

// CheckContext is [CheckContext] for a device whose users and addresses stay in the company.
func (h *Hide) CheckContext(ctx context.Context, v any, maxBytes int) (*Result, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("guard: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, fmt.Errorf("guard: %w", err)
	}
	res := &Result{RawBytes: len(raw)}
	tree = h.walk(ctx, tree, "$", false, res)
	switch err := ctx.Err(); {
	case errors.Is(err, context.DeadlineExceeded):
		return nil, ErrTime
	case err != nil:
		return nil, fmt.Errorf("guard: %w", err)
	}
	out, err := write(tree)
	if err != nil {
		return nil, fmt.Errorf("guard: %w", err)
	}
	if len(out) > maxBytes {
		res.Truncated = true
		out, _ = json.Marshal(struct {
			Truncated bool   `json:"truncated"`
			Message   string `json:"message"`
		}{
			true, fmt.Sprintf("The result was %d KB, over the relay's %d KB limit. Ask for less: use a smaller limit, or a filter if the tool has one.",
				len(out)>>10, maxBytes>>10),
		})
	}
	sort.Slice(res.Warnings, func(i, j int) bool { return res.Warnings[i].Path < res.Warnings[j].Path })
	res.JSON = out
	return res, nil
}

// onTop is what somebody has to know first. These stand before all other fields, which are sorted.
var onTop = []string{"version_note", "open_to_internet_note", "open_to_internet", "open_to_internet_more"}

// cut stands before those when more is true: then the answer is only a part of a list, and a program can lose the end of it.
var cut = []string{"more", "total", "offset"}

func write(tree any) ([]byte, error) {
	fields, ok := tree.(map[string]any)
	first := onTop
	if fields["more"] == true {
		first = slices.Concat(cut, onTop)
	}
	// A review begins with its summary and the findings, and ends with the explanations of the checks and the notes.
	var last []string
	if _, says := fields["summary"].(string); says {
		if _, found := fields["findings"]; found {
			first = slices.Concat([]string{"summary"}, first, []string{"findings", "not_checked"})
			last = []string{"checks", "notes"}
		}
	}
	if !ok || !slices.ContainsFunc(first, func(name string) bool { _, has := fields[name]; return has }) {
		return json.Marshal(tree)
	}
	var parts [][]byte
	add := func(some map[string]any) error {
		one, err := json.Marshal(some)
		if err == nil && len(some) > 0 {
			parts = append(parts, one[1:len(one)-1])
		}
		return err
	}
	for _, name := range first {
		value, has := fields[name]
		if !has {
			continue
		}
		delete(fields, name)
		if err := add(map[string]any{name: value}); err != nil {
			return nil, err
		}
	}
	end := map[string]any{}
	for _, name := range last {
		if value, has := fields[name]; has {
			end[name] = value
			delete(fields, name)
		}
	}
	if err := add(fields); err != nil {
		return nil, err
	}
	if err := add(end); err != nil { // by name, which is the order of last
		return nil, err
	}
	return slices.Concat([]byte("{"), bytes.Join(parts, []byte(",")), []byte("}")), nil
}

// maxName is the longest name of a field. What stands under a longer one counts as a secret,
// because looking at the name could take minutes.
const maxName = 4096

// walk cleans v. users says that it is what a field with users holds. Once ctx is over it only comes to an end, and what it returns must not go out.
func (h *Hide) walk(ctx context.Context, v any, path string, users bool, res *Result) any {
	if ctx.Err() != nil {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		used, labeled := map[string]int{}, hasLabel(ctx, t, func(k string) bool { return res.kindOf(k).label })
		cols := tableColumns(ctx, t, res.kindOf)
		for _, k := range slices.Sorted(maps.Keys(t)) {
			if ctx.Err() != nil {
				return nil
			}
			if h != nil && slices.Contains(h.Comments, k) {
				res.Hidden = res.Hidden || !isEmpty(t[k])
				continue
			}
			kind := res.kindOf(k)
			name, reason := h.fieldName(ctx, k, kind, t, out, used)
			res.Hidden = res.Hidden || h != nil && reason == "" && name != Visible(k)
			p := path + "." + name
			if reason != "" {
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: reason})
			}
			if reason == "" && (name != k || kind.marked) && hasOwnMark(name) {
				res.Marked = append(res.Marked, p)
			}
			text, _ := t[k].(string)
			if (kind.secret || labeled && kind.value || kind.key && secret.LikeKey("key", text)) && !isEmpty(t[k]) {
				out[name] = removedSecret
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: "secret"})
				continue
			}
			if len(cols) > 0 && kind.rows {
				if rows, ok := t[k].([]any); ok {
					out[name] = h.walkRows(ctx, rows, p, cols, res)
					continue
				}
			}
			out[name] = h.walk(ctx, t[k], p, h != nil && slices.Contains(h.Users, k), res)
		}
		return out
	case []any:
		var key secret.KeyLines
		for i, child := range t {
			p := path + "[" + strconv.Itoa(i) + "]"
			if text, ok := child.(string); ok && key.Next(Visible(text)) && !isEmpty(text) {
				t[i] = removedSecret
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: "secret"})
				continue
			}
			t[i] = h.walk(ctx, child, p, users, res)
		}
		return t
	case string:
		shown, reasons := withoutMarks(t)
		clean, reason := check(ctx, shown, Visible(shown))
		if reason != "" {
			reasons = []string{reason} // the whole text is gone
		} else if text, reason := h.again(ctx, clean, users); reason != "" {
			clean, reasons = text, []string{reason}
		} else {
			res.Hidden = res.Hidden || text != clean
			clean = text
		}
		if reasons == nil && hasOwnMark(clean) {
			res.Marked = append(res.Marked, path)
		}
		if reasons != nil { // a text counts once, however many names are left out of it
			res.Warnings = append(res.Warnings, Warning{Path: path, Reason: strings.Join(reasons, " and ")})
		}
		return clean
	case json.Number:
		if holdsOwn(ctx, t.String()) {
			res.Warnings = append(res.Warnings, Warning{Path: path, Reason: "secret"})
			return removedSecret
		}
	}
	return v
}

// fieldKind is what the name of a field alone says about it.
type fieldKind struct {
	secret, label, value bool // it names a secret, it is a name or a key itself, or the value of one
	key                  bool // it is only called "key"
	columns, rows        bool // a table split into column names and row lists
	marked               bool // a mark of the relay stands in the name as it came

	looked        bool // the next two are known. A stand-in gets its number then, so this follows the order of the fields.
	clean, reason string
}

// At most so many names are kept, and no long ones, so that a device can't fill the memory with them.
const keptNames, keptName = 1000, 64

// kindOf looks at the name of a field, once for all rows of a list.
func (r *Result) kindOf(k string) *fieldKind {
	if kind := r.names[k]; kind != nil {
		return kind
	}
	kind := &fieldKind{
		secret:  len(k) > maxName || anyReading(k, secret.Field),
		label:   isLabel(k),
		value:   isValue(k),
		key:     called(k, "key", "keys"),
		columns: called(k, "columns"),
		rows:    called(k, "rows"),
		marked:  hasOwnMark(k),
	}
	if len(k) <= keptName && len(r.names) < keptNames {
		if r.names == nil {
			r.names = map[string]*fieldKind{}
		}
		r.names[k] = kind
	}
	return kind
}

// tableColumns returns the fieldKind of each column when fields holds a "columns" list of names.
func tableColumns(ctx context.Context, fields map[string]any, kindOf func(string) *fieldKind) []*fieldKind {
	for k, v := range fields {
		if ctx.Err() != nil {
			return nil
		}
		if !kindOf(k).columns {
			continue
		}
		list, ok := v.([]any)
		if !ok || len(list) == 0 {
			continue
		}
		cols := make([]*fieldKind, len(list))
		hasNamed := false
		for i, item := range list {
			if ctx.Err() != nil {
				return nil
			}
			if name, ok := item.(string); ok {
				cols[i] = kindOf(name)
				hasNamed = true
			}
		}
		if hasNamed {
			return cols
		}
	}
	return nil
}

// walkRows cleans the rows of a table whose column names are in cols.
func (h *Hide) walkRows(ctx context.Context, rows []any, path string, cols []*fieldKind, res *Result) []any {
	for i, child := range rows {
		if ctx.Err() != nil {
			return nil
		}
		rowPath := path + "[" + strconv.Itoa(i) + "]"
		row, ok := child.([]any)
		if !ok {
			rows[i] = h.walk(ctx, child, rowPath, false, res)
			continue
		}
		rowLabeled := rowHasLabel(ctx, row, cols)
		var key secret.KeyLines
		for j, cell := range row {
			if ctx.Err() != nil {
				return nil
			}
			p := rowPath + "[" + strconv.Itoa(j) + "]"
			text, isStr := cell.(string)
			if j < len(cols) && cols[j] != nil {
				ck := cols[j]
				if (ck.secret || rowLabeled && ck.value || ck.key && secret.LikeKey("key", text)) && !isEmpty(cell) {
					row[j] = removedSecret
					res.Warnings = append(res.Warnings, Warning{Path: p, Reason: "secret"})
					continue
				}
			}
			if isStr && key.Next(Visible(text)) && !isEmpty(text) {
				row[j] = removedSecret
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: "secret"})
				continue
			}
			row[j] = h.walk(ctx, cell, p, false, res)
		}
		rows[i] = row
	}
	return rows
}

func rowHasLabel(ctx context.Context, row []any, cols []*fieldKind) bool {
	for j, cell := range row {
		if ctx.Err() != nil {
			return false
		}
		if j < len(cols) && cols[j] != nil && cols[j].label {
			if text, ok := cell.(string); ok && (len(text) > maxName || anyReading(text, secret.Field)) {
				return true
			}
		}
	}
	return false
}

func (h *Hide) cleanName(ctx context.Context, s string) (clean, reason string) {
	s, _ = withoutMarks(s)
	if clean, reason = check(ctx, s, Visible(s)); reason != "" {
		return clean, reason
	}
	return h.again(ctx, clean, false)
}

// fieldName returns the name to pass on for a field, which can come from the device too, and why a text was
// removed. A changed name that is already taken gets a number, so that no field is lost. used holds the last
// number of each name in this object: starting over each time would let a device
// keep the relay busy with many such names.
func (h *Hide) fieldName(ctx context.Context, k string, kind *fieldKind, in, out map[string]any, used map[string]int) (name, reason string) {
	if !kind.looked {
		kind.clean, kind.reason = h.cleanName(ctx, k)
		kind.looked = true
	}
	clean, reason := kind.clean, kind.reason
	if clean == k {
		return k, ""
	}
	for ctx.Err() == nil { // after that every name counts as a secret, and none would ever be free
		used[clean]++
		name = clean
		if n := used[clean]; n > 1 {
			var again string
			if name, again = h.cleanName(ctx, clean+" "+strconv.Itoa(n)); again != "" {
				clean, reason = name, again
				continue
			}
		}
		_, isField := in[name]
		_, isTaken := out[name]
		if !isField && !isTaken {
			return name, reason
		}
	}
	return clean, reason
}

// escape matches how special characters are written in quoted text, such as \n.
var escape = regexp.MustCompile(`\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[abfnrtv"'])?`)

// Text cleans and checks one text. It returns the text to pass on and an empty
// reason, or a notice in its place and why: "secret" or "instruction". When ctx is over before
// the whole text was looked at, it counts as a secret.
func Text(ctx context.Context, s string) (clean, reason string) {
	s, _ = withoutMarks(s)
	return check(ctx, s, Visible(s))
}

// Line is Text for places where a text has to stay on one line, such as an
// error or a name in the terminal.
func Line(s string) (clean, reason string) {
	s, _ = withoutMarks(s)
	return check(context.Background(), s, strings.Join(strings.Fields(Visible(s)), " "))
}

// Cut is Line for a text of which at most n bytes go out, and a sign that it was
// cut. More than that is checked, and then once more what is left of it.
func Cut(s string, n int) string {
	clean, _ := shorten(s, n, "…")
	return clean
}

// maxLook is how much of a text is checked when only the start of it goes out. That is far more
// than goes out, so that a secret in there is whole. To check all of a long text can take minutes.
const maxLook = 64 << 10

func shorten(s string, n int, sign string) (clean, reason string) {
	return (*Hide)(nil).shorten(s, n, sign)
}

// shorten hides before it cuts. What is left of an address after a cut doesn't look like one any more.
func (h *Hide) shorten(s string, n int, sign string) (clean, reason string) {
	long := len(s) > maxLook
	if long {
		s = start(s, maxLook)
	}
	clean, reason = Line(s)
	if shown := h.Text(clean); reason == "" && shown != clean {
		clean, reason = Line(shown)
	}
	switch {
	case reason != "" || !long && len(clean) <= n:
		return clean, reason
	case long && len(clean) < max(n, maxLook/2):
		// Most of it is spaces or invisible, so its start is close to where the look ended. A secret
		// that is cut in two there looks like ordinary text.
		return removedSecret, "secret"
	}
	return Line(start(clean, n) + sign)
}

// start returns the first n bytes, without half a character at the end.
func start(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// check looks at clean, the text that goes out. raw is what it was made from. When ctx is over
// before the end, the text counts as a secret.
func check(ctx context.Context, raw, clean string) (text, reason string) {
	// One of our marks that only another reading shows isn't from the relay. One in clean gets named by the caller.
	own := hasOwnMark(clean)
	holds := func(form string) bool {
		if holdsOwn(ctx, form) {
			return true
		}
		found, err := secret.InContext(ctx, form)
		return found || err != nil
	}
	bad := func(form string) bool { return looksLikeInstruction(ctx, form) || !own && hasOwnMark(form) }
	for form := range forms(raw, clean) {
		if holds(form) {
			return removedSecret, "secret"
		}
		if bad(form) {
			return removedInstruction, "instruction"
		}
		// Letters that look alike are read both ways: one of them behind a word makes another word of it.
		if plain := narrow(form); plain != form && looksLikeInstruction(ctx, plain) {
			return removedInstruction, "instruction"
		}
		if plain := alike(form); plain != form {
			if looksLikeInstruction(ctx, plain) {
				return removedInstruction, "instruction"
			}
			if holds(plain) {
				return removedSecret, "secret"
			}
		}
	}
	// An AI also reads what programs write for each other, such as %20 or &lt;, here too with other letters and without.
	form := clean
	for range codedTimes {
		plain := narrow(html.UnescapeString(decoded(form)))
		if plain == form {
			break
		}
		if form = plain; bad(Visible(form)) {
			return removedInstruction, "instruction"
		}
		if holds(Visible(form)) {
			return removedSecret, "secret"
		}
	}
	for form := range deeper(clean) {
		if anyForm(form, bad) {
			return removedInstruction, "instruction"
		}
		if anyForm(form, holds) {
			return removedSecret, "secret"
		}
	}
	return clean, ""
}

// narrow writes the wide letters of East Asian fonts as the usual ones.
func narrow(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '\uff01' && r <= '\uff5e' {
			return r - '\uff01' + '!'
		}
		return r
	}, s)
}

// forms returns what to check: the text that goes out, and stricter readings of
// it. A left-out character may have stood for a space. And in quoted text the
// escapes blur where a word starts or ends. Each one is made when it is needed, because for a
// long text that takes seconds.
func forms(raw, clean string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if !yield(clean) {
			return
		}
		all := []string{clean}
		if strings.ContainsFunc(raw, hidden) {
			spaced := Visible(strings.Map(func(r rune) rune {
				if hidden(r) {
					return ' '
				}
				return r
			}, raw))
			if !yield(spaced) {
				return
			}
			all = append(all, spaced)
		}
		for _, form := range all {
			if strings.Contains(form, `\`) && (!yield(escape.ReplaceAllString(form, " ")) || !yield(escape.ReplaceAllString(form, ""))) {
				return
			}
		}
	}
}

// anyForm reports whether is says yes to one of the forms of s.
func anyForm(s string, is func(string) bool) bool {
	for form := range forms(s, Visible(s)) {
		if is(form) {
			return true
		}
	}
	return false
}

// deeper returns s with what programs write for each other, such as %20 or &lt;, and with letters that look alike as our own,
// read once, twice and so on.
func deeper(s string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for range codedTimes {
			plain := alike(html.UnescapeString(decodedLetters(decoded(s))))
			if plain == s || !yield(plain) {
				return
			}
			s = plain
		}
	}
}

// anyReading is anyForm also for the deeper readings of s.
func anyReading(s string, is func(string) bool) bool {
	if anyForm(s, is) {
		return true
	}
	for form := range deeper(s) {
		if anyForm(form, is) {
			return true
		}
	}
	return false
}

var lineEnds = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// Visible leaves out characters nobody sees, also those that only a terminal
// obeys. Line ends and tabs stay, every other kind of space becomes the usual one.
// Done twice it changes nothing more.
func Visible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsSpace(r) || r == '\u2800': // the last one is an empty Braille pattern
			return ' '
		case hidden(r):
			return -1
		}
		return r
	}, lineEnds.Replace(s))
}

// hidden reports whether Unicode counts a character as not visible. Spaces are not hidden.
func hidden(r rune) bool {
	return !unicode.IsSpace(r) && (!unicode.IsGraphic(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector))
}

// maxErrorBytes is the longest error message the relay passes on.
const maxErrorBytes = 2000

// CutSign stands at the end of an error message that was longer.
const CutSign = " [cut by relay: message too long]"

// Error checks an error message, because an error can quote the device. It
// returns the message to pass on, on one line and cut when it is too long, and
// how many texts were removed from it.
func Error(err error) (msg string, removed int) {
	return (*Hide)(nil).Error(err)
}

func errorText(clean, reason string) (msg string, removed int) {
	if reason == "" {
		return clean, 0
	}
	return "The call failed. The error message held something the relay does not pass on: " + clean, 1
}

// Arguments returns the arguments of a call for the audit file, without the secrets that a
// person or an AI put into them. Without a secret they stay byte for byte as they came.
// Arguments that are no JSON are left out. It relies on audit.Fits, which refuses doubled names
// and text behind the JSON before.
func Arguments(args json.RawMessage) json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(args))
	d.UseNumber() // a large number keeps all its digits
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	if v, found := withoutSecrets(v); found {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false) // or each "<" takes six bytes in the audit file
		_ = e.Encode(v)        // it was JSON before
		return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	}
	return args
}

func withoutSecrets(v any) (out any, found bool) {
	switch t := v.(type) {
	case map[string]any:
		clean := make(map[string]any, len(t))
		used := 0                                             // the names without a secret so far
		labeled := hasLabel(context.Background(), t, isLabel) // the arguments are short
		var tmp Result
		cols := tableColumns(context.Background(), t, tmp.kindOf)
		for _, k := range slices.Sorted(maps.Keys(t)) {
			name, inName := withoutSecrets(k)
			var value any
			var inValue bool
			if len(cols) > 0 && tmp.kindOf(k).rows {
				if rows, ok := t[k].([]any); ok {
					value, inValue = rowsWithoutSecrets(rows, cols)
				} else {
					value, inValue = withoutSecrets(t[k])
				}
			} else {
				value, inValue = withoutSecrets(t[k])
			}
			if (anyReading(k, secret.Field) || labeled && isValue(k)) && !isEmpty(t[k]) {
				value, inValue = removedSecret, true
			}
			field := name.(string)
			for taken := inName; taken; { // a number, so that no field is lost
				if used++; used > 1 {
					field = fmt.Sprint(name, " ", used)
				}
				_, taken = t[field]
			}
			clean[field], found = value, found || inName || inValue
		}
		return clean, found
	case []any:
		var key secret.KeyLines
		for i := range t {
			if text, ok := t[i].(string); ok && key.Next(Visible(text)) {
				t[i], found = removedSecret, true
				continue
			}
			clean, in := withoutSecrets(t[i])
			t[i], found = clean, found || in
		}
		return t, found
	case string:
		if anyReading(t, func(form string) bool { return holdsOwn(context.Background(), form) || secret.In(form) }) {
			return removedSecret, true
		}
	case json.Number:
		if holdsOwn(context.Background(), t.String()) {
			return removedSecret, true
		}
	}
	return v, false
}

func rowsWithoutSecrets(rows []any, cols []*fieldKind) (out []any, found bool) {
	for i := range rows {
		row, ok := rows[i].([]any)
		if !ok {
			clean, in := withoutSecrets(rows[i])
			rows[i], found = clean, found || in
			continue
		}
		rowLabeled := rowHasLabel(context.Background(), row, cols)
		var key secret.KeyLines
		for j := range row {
			text, isStr := row[j].(string)
			if j < len(cols) && cols[j] != nil {
				ck := cols[j]
				if (ck.secret || rowLabeled && ck.value || ck.key && secret.LikeKey("key", text)) && !isEmpty(row[j]) {
					row[j], found = removedSecret, true
					continue
				}
			}
			if isStr && key.Next(Visible(text)) {
				row[j], found = removedSecret, true
				continue
			}
			clean, in := withoutSecrets(row[j])
			row[j], found = clean, found || in
		}
		rows[i] = row
	}
	return rows, found
}

// hasLabel reports whether an object has the name of a secret in one field and the secret in another
// one: {"name":"password","value":"x"}. A very long name counts, as in walk. It stops when ctx is over.
func hasLabel(ctx context.Context, fields map[string]any, isLabel func(string) bool) bool {
	for k, v := range fields {
		if ctx.Err() != nil {
			return false
		}
		if text, ok := v.(string); ok && isLabel(k) && (len(text) > maxName || anyReading(text, secret.Field)) {
			return true
		}
	}
	return false
}

func isLabel(field string) bool { return called(field, "name", "key", "attribute") }

func isValue(field string) bool { return called(field, "value", "current_value") }

// called reports whether a field has one of these names, however it is written.
func called(field string, names ...string) bool {
	return len(field) <= maxName && anyReading(field, func(s string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(strings.TrimSpace(s), name) })
	})
}

func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case bool:
		return !t
	}
	return false
}

// LooksLikeInstruction reports whether s reads like a prompt injection.
func LooksLikeInstruction(s string) bool { return looksLikeInstruction(context.Background(), s) }

// looksLikeInstruction says yes when ctx is over before the end.
func looksLikeInstruction(ctx context.Context, s string) bool {
	if len(s) < len("</user>") && s != "[INST]" {
		return false
	}
	s = strings.Join(strings.Fields(s), " ") // line breaks don't hide an order
	for _, re := range injection {
		if ctx.Err() != nil || re.MatchString(s) {
			return true
		}
	}
	return ctx.Err() != nil || mayCopyMark(s) && copiedMark.MatchString(ownMarks.Replace(s))
}
