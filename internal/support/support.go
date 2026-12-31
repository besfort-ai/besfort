// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package support takes everything out of an error that belongs to one network, so that a person can
// show it to others who help. A word stays only when it is one of the relay's own messages.
package support

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/guard"
)

//go:generate go run ../../scripts/words

// The words of all texts in the relay's code. When a new message is missing here, its words are left out:
// the file is less useful then, but gives nothing away.
//
//go:embed words.txt
var ownWords string

var known = func() map[string]bool {
	m := map[string]bool{}
	for _, word := range strings.Fields(ownWords + system) {
		m[word] = true
	}
	return m
}()

// system are the words that Go and the systems use in an error of a connection or a file,
// and those of the config that no text in the code has.
const system = `
active_directory aes128 aes256 allow_unencrypted_snmp_v2c sha1 sha224 sha256 sha384 sha512 snmpv2c snmpv3
aborted actively attempt attempted authority awaiting bad because being broken canceled certificate closed common connected connect
connectex connection context cryptobyte current deadline denied dial directory did directory eof error established
exceeded exist existing expired failed failure file find first forcibly handshake header headers host
i/o internal invalid is issuer legacy looks lookup machine made malformed message misbehaving missing name network no
not operation party peer period permission permitted pipe process properly protocol read record refused relies remote
reset respond response route server signed journalctl socketuser sockpathowner systemctl launchctl socket space specified system target tcp temporary time timeout tls unable
pin_sha256 stat mkdir unexpected unknown unreachable unrecognized unsupported value verify version wsarecv wsasend x509
yet
`

// Left stands for everything that is left out.
const Left = "[...]"

// Cleaner knows what stands in the settings.
type Cleaner struct {
	settings []setting
	quoted   map[string]bool
}

type setting struct{ value, name string }

// Call gives a value from the settings a name for others, such as "device 1".
func (c *Cleaner) Call(name string, values ...string) {
	for _, v := range values {
		v = strings.Join(strings.Fields(guard.Visible(v)), " ") // as guard.Error writes it
		if strings.ContainsFunc(v, part) {                      // "/" alone says nothing
			c.settings = append(c.settings, setting{v, name})
		}
	}
	// A long one can hold a short one, such as an address its host.
	slices.SortStableFunc(c.settings, func(a, b setting) int { return len(b.value) - len(a.value) })
}

// Quote names words that may stay between quotation marks, such as the names of the settings.
func (c *Cleaner) Quote(words ...string) {
	if c.quoted == nil {
		c.quoted = map[string]bool{}
	}
	for _, w := range words {
		c.quoted[w] = true
	}
}

// Clean returns the text without anything that could belong to the network.
func (c *Cleaner) Clean(text string) string {
	text, _ = guard.Error(fmt.Errorf("%s", text)) // secrets go first, as everywhere
	parts := strings.Split(text, guard.CutSign)
	for i, part := range parts {
		parts[i] = c.clean(part, i < len(parts)-1)
	}
	return strings.Join(parts, guard.CutSign)
}

// clean does it for a text without the sign of a cut. The end of one that was cut goes: there can stand the half
// of a name or of an address.
func (c *Cleaner) clean(text string, wasCut bool) string {
	if wasCut {
		for n := len(guard.CutSign) - 1; n > 0; n-- { // a text that was cut twice
			text = strings.TrimSuffix(text, guard.CutSign[:n])
		}
		text = text[:len(text)-c.half(text)]
	}
	text, names := c.withoutSettings(text)
	if wasCut {
		text = text[:strings.LastIndexAny(text, " \t\n")+1]
	}
	text = withoutPath(text)
	var out strings.Builder
	for text != "" {
		at := quotes.FindStringIndex(text)
		if at == nil {
			at = []int{len(text), len(text)}
		}
		out.WriteString(c.words(text[:at[0]], false))
		out.WriteString(c.words(text[at[0]:at[1]], true))
		text = text[at[1]:]
	}
	text = place.ReplaceAllStringFunc(out.String(), func(p string) string {
		r, _ := utf8.DecodeRuneInString(p)
		return names[r-firstPlace]
	})
	return again.ReplaceAllString(text, Left)
}

// half returns how many bytes at the end are the beginning of a value from the settings.
func (c *Cleaner) half(text string) int {
	longest := 0
	for _, s := range c.settings {
		for n := min(len(s.value), len(text)); n > longest; n-- {
			if strings.EqualFold(text[len(text)-n:], s.value[:n]) {
				longest = n
			}
		}
	}
	return longest
}

// withoutPath leaves out a path that stands in no setting. It can hold spaces, so it goes up to the last colon,
// behind which an error of Go says what is wrong.
func withoutPath(text string) string {
	for _, at := range file.FindAllStringIndex(text, -1) {
		path, rest := text[at[1]:], ""
		if i := strings.LastIndex(path, ": "); i >= 0 {
			path, rest = path[:i], path[i:]
		}
		if strings.ContainsAny(noPath.ReplaceAllString(path, ""), `/\`) {
			return text[:at[1]] + Left + rest
		}
	}
	return text
}

// withoutSettings puts one sign in the place of each value from the settings, and returns what each sign stands for.
// This comes before all else, because a value can hold spaces and quotation marks.
func (c *Cleaner) withoutSettings(text string) (string, []string) {
	var names []string
	next := firstPlace
	for _, s := range c.settings {
		for from := 0; ; {
			at := find(text[from:], s.value)
			if at < 0 {
				break
			}
			at += from
			end := at + len(s.value)
			before, after := lastWord.FindString(text[:at]), firstWord.FindString(text[end:])
			name := s.name + after
			end += len(after)
			// What touches the setting makes it a part of something else, such as one number of an address.
			if before != "" || !harmless(after) {
				name = Left
				at -= len(before)
			}
			sign := string(next)
			next++
			names = append(names, name)
			text = text[:at] + sign + text[end:]
			from = at + len(sign)
		}
	}
	return text, names
}

// words replaces every word that isn't known. Inside quotation marks stands what somebody typed or made, so only
// a few words may stay there.
func (c *Cleaner) words(text string, inQuotes bool) string {
	return word.ReplaceAllStringFunc(text, func(w string) string {
		core := strings.Trim(w, ".,:!?`")
		low := strings.ToLower(core)
		if core == "" || inQuotes && (c.quoted[low] || known[low] && isPath(low)) || !inQuotes && (known[low] || low == `\` || number.MatchString(core)) {
			return w
		}
		return strings.Replace(w, core, Left, 1)
	})
}

// again is one gap behind the other.
var again = regexp.MustCompile(`\[\.\.\.\](?:[\s"'.,:;/]*\[\.\.\.\])+`)

// harmless says whether this can stand right behind a setting: a port, a path of FortiOS, the end of a sentence.
func harmless(after string) bool {
	rest := strings.TrimRight(port.ReplaceAllString(after, ""), ".,:!?`")
	return rest == "" || known[rest] // only a path begins with a sign
}

func isPath(word string) bool { return strings.HasPrefix(word, "/api/v2/") }

// find returns where value stands in text on its own and not as a part of a longer word, or -1.
// A value that begins with a sign, such as a path, can stand right behind a letter.
func find(text, value string) int {
	first, _ := utf8.DecodeRuneInString(value)
	last, _ := utf8.DecodeLastRuneInString(value)
	starts, ends := part(first), part(last)
	for from := 0; from+len(value) <= len(text); from++ {
		end := from + len(value)
		if !strings.EqualFold(text[from:end], value) {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(text[:from])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (!starts || !part(before)) && (!ends || !part(after)) {
			return from
		}
	}
	return -1
}

func part(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// These signs stand for the settings while a text is cleaned. No language uses them.
const (
	firstPlace = '\U000F0000'
	lastPlace  = '\U000FFFFD'
)

const noWord = "\\s\"'(),;<>\\[\\]{}|=“”„‘’\U000F0000-\U000FFFFD"

var (
	place     = regexp.MustCompile("[\U000F0000-\U000FFFFD]")
	word      = regexp.MustCompile("[^" + noWord + "]+")
	firstWord = regexp.MustCompile("^[^" + noWord + "]+")
	lastWord  = regexp.MustCompile("[^" + noWord + "]+$")
	// Without its second half, a quotation mark counts up to the end.
	quotes = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*(?:"|\\?$)|“[^”\n]*(?:”|$)|‘[^’\n]*(?:’|$)`)
	// file is how an error of Go begins that names a file.
	file = regexp.MustCompile(`(?i)\b(?:open|openat|create|createfile|getfileattributesex|stat|lstat|fstat|mkdir|mkdirat|read|readlink|write|rename|link|symlink|remove|unlink|unlinkat|chmod|chdir|truncate|sync|seek|lock|exec) `)
	// noPath are the slashes that say nothing.
	noPath = regexp.MustCompile(`/api/v2/[a-z0-9/._-]+|https?://|\bi/o\b`)
	port   = regexp.MustCompile(`^:[0-9]{1,5}\b`)
	number = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9])?(ms|s|%|KB|MB)?$`)
	normal = regexp.MustCompile(`^(/api/v2/[a-z0-9/._-]+|https?://|SHA-256|IPv[46]|[a-z][a-z0-9]?[a-z/_'-]*:?)$`)
)

// Words returns the words of a text that say nothing about a network: no address, no name with a dot.
func Words(text string) []string {
	var words []string
	for _, w := range word.FindAllString(text, -1) {
		if w = strings.ToLower(strings.Trim(w, ".,:!?`")); normal.MatchString(w) {
			words = append(words, w)
		}
	}
	return words
}
