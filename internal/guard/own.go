// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The relay knows the keys it uses, so it can look for them itself, whatever the field is called and
// however ordinary the text looks. Only letters and digits count, large and small ones as the same.
// So quotes, spaces and signs in between change nothing.
const (
	shortestKey = 16 // letters and digits. A shorter one could be a part of normal text, so it isn't looked for.
	pieceOfKey  = 20 // so much of a longer one is enough, because a field can cut it
)

// LongestKey is how much of a key or a token is looked for. Of a longer one only the start counts, or it would take much
// memory. So a connector that gets its token from a device doesn't take a longer one.
const LongestKey = 8 << 10

var own struct {
	mu      sync.RWMutex
	pieces  map[string]int // and how many keys have it
	lengths []int          // of the pieces
	tokens  map[string][2][]string
}

// Own tells the guard about a key that the relay itself uses. From then on a text that holds it is
// removed. A key with fewer than 16 letters and digits is not looked for.
func Own(key string) {
	pieces := piecesOf(key)
	own.mu.Lock()
	defer own.mu.Unlock()
	add(pieces)
}

// OwnToken is Own for a key that a device gives out anew again and again, such as the token of a sign-in. The guard
// keeps the last two of each device, because the one before can still be good for some minutes.
func OwnToken(device, token string) {
	pieces := piecesOf(token)
	own.mu.Lock()
	defer own.mu.Unlock()
	add(pieces)
	if own.tokens == nil {
		own.tokens = map[string][2][]string{}
	}
	last := own.tokens[device]
	for _, piece := range last[0] {
		if own.pieces[piece]--; own.pieces[piece] <= 0 {
			delete(own.pieces, piece)
		}
	}
	own.tokens[device] = [2][]string{last[1], pieces}
}

// add needs the lock.
func add(pieces []string) {
	if own.pieces == nil {
		own.pieces = map[string]int{}
	}
	for _, piece := range pieces {
		own.pieces[piece]++
		if !slices.Contains(own.lengths, len(piece)) {
			own.lengths = append(own.lengths, len(piece))
		}
	}
}

// piecesOf returns what the guard looks for to find this key.
func piecesOf(key string) (pieces []string) {
	key = key[:min(len(key), LongestKey)]
	if len(lettersAndDigits(key)) < shortestKey {
		return nil
	}
	written := []string{key, hex.EncodeToString([]byte(key))}
	// In base64, a key looks different after 0, 1 or 2 bytes in front of it. The signs at both ends
	// depend on the neighbors too, so they are left out.
	for before := range 3 {
		b := append(make([]byte, before), key...)
		text := base64.RawStdEncoding.EncodeToString(b)
		written = append(written, text[(before*8+5)/6:len(b)*8/6])
	}
	for _, text := range written {
		text = lettersAndDigits(text)
		if len(text) < shortestKey {
			continue
		}
		length := min(len(text), pieceOfKey)
		for i := range len(text) - length + 1 {
			pieces = append(pieces, text[i:i+length])
		}
	}
	return pieces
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
	if len(own.pieces) == 0 {
		return false
	}
	for range codedTimes {
		if ctx.Err() != nil || ownPieceIn(lettersAndDigits(s)) {
			return true
		}
		// Both ways: letters of another alphabet between wide ones are only signs in between, or they are a part of the key.
		for _, read := range []func(string) string{narrow, alike} {
			if plain := read(s); plain != s && ownPieceIn(lettersAndDigits(plain)) {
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
