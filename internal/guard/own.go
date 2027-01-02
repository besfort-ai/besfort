// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// The relay knows the keys it uses, so it can look for them itself, whatever the field is called and
// however ordinary the text looks. Long keys are looked for in pieces of letters and digits, large
// and small ones as the same, so quotes, spaces and signs in between change nothing. Shorter keys
// of at least 8 characters that are not one character repeated are looked for as a whole.
const (
	minWholeKey = 8  // characters, for a shorter key looked for as a whole
	shortestKey = 16 // letters and digits, for pieces of a longer key
	pieceOfKey  = 20 // so much of a longer one is enough, because a field can cut it
)

// LongestKey is how much of a key or a token is looked for. Of a longer one only the start counts, or it would take much
// memory. So a connector that gets its token from a device doesn't take a longer one.
const LongestKey = 8 << 10

type ownEntry struct {
	pieces []string
	whole  []string
}

var own struct {
	mu      sync.RWMutex
	pieces  map[string]int // and how many keys have it
	lengths []int          // of the pieces
	whole   map[string]int // shorter keys looked for as a whole, lowercased
	tokens  map[string][2]ownEntry
}

// Watchable reports whether key is long and varied enough to look for safely.
func Watchable(key string) bool {
	key = key[:min(len(key), LongestKey)]
	if utf8.RuneCountInString(key) < minWholeKey {
		return false
	}
	var first rune
	for i, r := range key {
		r = unicode.ToLower(r)
		if i == 0 {
			first = r
		} else if r != first {
			return true
		}
	}
	return false
}

// Own tells the guard about a key that the relay itself uses. From then on a text that holds it is
// removed. It reports whether the key is long and varied enough to look for (at least 8 characters,
// and not only one character repeated).
func Own(key string) bool {
	if !Watchable(key) {
		return false
	}
	entry := entryOf(key)
	own.mu.Lock()
	defer own.mu.Unlock()
	add(entry)
	return true
}

// OwnToken is Own for a key that a device gives out anew again and again, such as the token of a sign-in. The guard
// keeps the last two of each device, because the one before can still be good for some minutes.
func OwnToken(device, token string) {
	var entry ownEntry
	if Watchable(token) {
		entry = entryOf(token)
	}
	own.mu.Lock()
	defer own.mu.Unlock()
	add(entry)
	if own.tokens == nil {
		own.tokens = map[string][2]ownEntry{}
	}
	last := own.tokens[device]
	for _, piece := range last[0].pieces {
		if own.pieces[piece]--; own.pieces[piece] <= 0 {
			delete(own.pieces, piece)
		}
	}
	for _, w := range last[0].whole {
		if own.whole[w]--; own.whole[w] <= 0 {
			delete(own.whole, w)
		}
	}
	own.tokens[device] = [2]ownEntry{last[1], entry}
}

// add needs the lock.
func add(entry ownEntry) {
	if len(entry.pieces) > 0 && own.pieces == nil {
		own.pieces = map[string]int{}
	}
	for _, piece := range entry.pieces {
		own.pieces[piece]++
		if !slices.Contains(own.lengths, len(piece)) {
			own.lengths = append(own.lengths, len(piece))
		}
	}
	if len(entry.whole) > 0 && own.whole == nil {
		own.whole = map[string]int{}
	}
	for _, w := range entry.whole {
		own.whole[w]++
	}
}

func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	b := make([]byte, 0, len(units)*2)
	for _, u := range units {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// entryOf returns what the guard looks for to find this key.
func entryOf(key string) (entry ownEntry) {
	key = key[:min(len(key), LongestKey)]
	raw := []byte(key)
	wide := utf16LE(key)
	written := []string{key, hex.EncodeToString(raw), hex.EncodeToString(wide)}
	// In base64, a key looks different after 0, 1 or 2 bytes in front of it. The signs at both ends
	// depend on the neighbors too, so they are left out.
	for _, data := range [][]byte{raw, wide} {
		for before := range 3 {
			b := append(make([]byte, before), data...)
			text := base64.RawStdEncoding.EncodeToString(b)
			written = append(written, text[(before*8+5)/6:len(b)*8/6])
		}
	}
	if len(lettersAndDigits(key)) < shortestKey {
		addWhole := func(s string) {
			s = strings.ToLower(s)
			if len(s) >= minWholeKey && !slices.Contains(entry.whole, s) {
				entry.whole = append(entry.whole, s)
			}
		}
		addWhole(key)
		// Base64 of a short key (0, 1, 2 leading bytes) may be under shortestKey letters/digits.
		for before := range 3 {
			b := append(make([]byte, before), raw...)
			text := base64.RawStdEncoding.EncodeToString(b)
			addWhole(text[(before*8+5)/6 : len(b)*8/6])
		}
	}
	for _, text := range written {
		text = lettersAndDigits(text)
		if len(text) < shortestKey {
			continue
		}
		length := min(len(text), pieceOfKey)
		for i := range len(text) - length + 1 {
			entry.pieces = append(entry.pieces, text[i:i+length])
		}
	}
	return entry
}

// coded is one sign as programs write it for each other: %41, \x41, \u0041, 0x41. codedWeb is the same for web
// pages: &#65; and &#x41;.
var (
	coded    = regexp.MustCompile(`(?:%|0[xX]|\\x|\\u00|\\U000000)([0-9a-fA-F]{2})`)
	codedWeb = regexp.MustCompile(`&#[xX]?0{0,6}[0-9a-fA-F]{2,3};`)
)

// holdsOwn reports whether one of the relay's own keys is in s, also in wide letters or in others that look like
// ours. When ctx is over before the end, it says yes.
func holdsOwn(ctx context.Context, s string) bool {
	own.mu.RLock()
	defer own.mu.RUnlock()
	if len(own.pieces) == 0 && len(own.whole) == 0 {
		return false
	}
	found := func(text string) bool {
		return ownPieceIn(lettersAndDigits(text)) || ownWholeIn(text)
	}
	for range codedTimes {
		if ctx.Err() != nil || found(s) {
			return true
		}
		// Both ways: letters of another alphabet between wide ones are only signs in between, or they are a part of the key.
		for _, read := range []func(string) string{narrow, alike} {
			if plain := read(s); plain != s && found(plain) {
				return true
			}
		}
		plain := decoded(s)
		if strings.Contains(plain, "&#") {
			plain = codedWeb.ReplaceAllStringFunc(plain, html.UnescapeString)
		}
		if plain == s {
			return false
		}
		s = plain
	}
	return false
}

func ownWholeIn(s string) bool {
	if len(own.whole) == 0 {
		return false
	}
	lower := strings.ToLower(s)
	for w := range own.whole {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// codedTimes is how often a text is decoded, because coded twice is possible too.
const codedTimes = 3

// decoded returns s with the signs that programs write for each other read once.
func decoded(s string) string {
	if !strings.ContainsAny(s, `%\`) && !strings.Contains(s, "0x") && !strings.Contains(s, "0X") {
		return s
	}
	return coded.ReplaceAllStringFunc(s, func(sign string) string {
		n, _ := strconv.ParseUint(sign[len(sign)-2:], 16, 8)
		return string([]byte{byte(n)})
	})
}

func ownPieceIn(s string) bool {
	for _, length := range own.lengths {
		for i := 0; i+length <= len(s); i++ {
			if _, found := own.pieces[s[i:i+length]]; found {
				return true
			}
		}
	}
	return false
}

func lettersAndDigits(s string) string {
	b := make([]byte, 0, len(s))
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			b = append(b, c)
		case c >= 'A' && c <= 'Z':
			b = append(b, c+'a'-'A')
		}
	}
	return string(b)
}
