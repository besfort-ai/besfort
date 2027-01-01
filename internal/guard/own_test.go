// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// ownKey looks like ordinary words, so only the list of the relay's own keys can find it.
const ownKey = "Green/House+Window=Garden Table"

func forgetOwn(t *testing.T) {
	t.Helper()
	forget := func() {
		own.mu.Lock()
		defer own.mu.Unlock()
		own.pieces, own.lengths, own.whole, own.tokens = nil, nil, nil, nil
	}
	forget()
	t.Cleanup(forget)
}

func TestOwnKeyNeverPasses(t *testing.T) {
	forgetOwn(t)
	each := func(sign string) string {
		var b strings.Builder
		for _, c := range []byte(ownKey) {
			fmt.Fprintf(&b, sign, c)
		}
		return b.String()
	}
	forms := map[string]string{
		"as it is":           ownKey,
		"in a sentence":      "the device said " + ownKey + ", and more",
		"in quotes":          fmt.Sprintf("%q", ownKey),
		"other case":         strings.ToUpper(ownKey),
		"the first part":     ownKey[:25],
		"the last part":      ownKey[6:],
		"over two lines":     ownKey[:12] + "\n" + ownKey[12:],
		"with unseen signs":  strings.Join(strings.Split(ownKey, ""), "\u200b"),
		"percent signs":      url.QueryEscape(ownKey),
		"percent, twice":     url.QueryEscape(url.QueryEscape(ownKey)),
		"all percent signs":  each("%%%02X"),
		"escaped":            each(`\x%02x`),
		"escaped as in JSON": each(`\u%04x`),
		"hex":                hex.EncodeToString([]byte(ownKey)),
		"hex with colons":    each("%02X:"),
		"hex as a list":      each("0x%02x, "),
		"hex in capitals":    each("0X%02X, "),
		"for a web page":     each("&#%d;"),
		"the same in hex":    each("&#x%02X;"),
		"base64 for the web": base64.URLEncoding.EncodeToString([]byte(ownKey)),
		"UTF-16LE hex":       hex.EncodeToString(utf16LE(ownKey)),
		"UTF-16LE base64":    base64.StdEncoding.EncodeToString(utf16LE(ownKey)),
	}
	for before := range 4 {
		forms[fmt.Sprintf("base64 behind %d signs", before)] = base64.StdEncoding.EncodeToString([]byte("abc:"[:before] + ownKey + " and more"))
		forms[fmt.Sprintf("UTF-16LE base64 behind %d signs", before)] = base64.StdEncoding.EncodeToString(append([]byte("abc:"[:before]), utf16LE(ownKey+" and more")...))
	}
	neverPasses(t, forms)
}

// An AI reads a key in letters that only look like ours as well as the key itself.
func TestOwnKeyInOtherLettersNeverPasses(t *testing.T) {
	forgetOwn(t)
	wide := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r > ' ' && r <= '~' {
				return r - '!' + '\uff01'
			}
			return r
		}, s)
	}
	bold := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'A' && r <= 'Z':
				return r - 'A' + 0x1d400
			case r >= 'a' && r <= 'z':
				return r - 'a' + 0x1d41a
			}
			return r
		}, s)
	}
	each := func(sign, s string) string {
		var b strings.Builder
		for _, r := range s {
			fmt.Fprintf(&b, sign, r)
		}
		return b.String()
	}
	cyrillic := strings.NewReplacer("a", "\u0430", "e", "\u0435", "o", "\u043e", "H", "\u041d", "T", "\u0422").Replace(ownKey)
	greek := strings.NewReplacer("a", "\u03b1", "o", "\u03bf", "i", "\u03b9", "H", "\u0397", "T", "\u03a4").Replace(ownKey)
	armenian := strings.NewReplacer("o", "\u0585", "O", "\u0555", "h", "\u0570", "n", "\u0578", "u", "\u057d").Replace(ownKey)
	smallCaps := strings.NewReplacer("a", "ᴀ", "e", "ᴇ", "n", "ɴ", "o", "ᴏ", "r", "ʀ", "s", "ꜱ").Replace(ownKey)
	combining := strings.NewReplacer("e", "e\u0301", "o", "o\u0303", "a", "a\u0308").Replace(ownKey)
	neverPasses(t, map[string]string{
		"wide":                            wide(ownKey),
		"wide in a sentence":              "the device said " + wide(ownKey) + ", and more",
		"wide in part":                    ownKey[:9] + wide(ownKey[9:]),
		"wide capitals":                   wide(strings.ToUpper(ownKey)),
		"wide with unseen signs":          strings.Join(strings.Split(wide(ownKey), ""), "\u200b"),
		"wide with line ends as text":     wide(ownKey[:12]) + `\n` + wide(ownKey[12:]),
		"wide with other letters between": strings.Join(strings.Split(wide(ownKey), ""), "\u0430"),
		"wide in percent signs":           url.QueryEscape(wide(ownKey)),
		"wide in percent signs, twice":    url.QueryEscape(url.QueryEscape(wide(ownKey))),
		"wide percent signs":              wide(each("%%%02X", ownKey)),
		"wide as in JSON":                 each(`\u%04x`, wide(ownKey)),
		"wide for a web page":             each("&#%d;", wide(ownKey)),
		"wide hex":                        wide(hex.EncodeToString([]byte(ownKey))),
		"wide base64":                     wide(base64.StdEncoding.EncodeToString([]byte(ownKey))),
		"mathematical":                    bold(ownKey),
		"Cyrillic":                        cyrillic,
		"Cyrillic in percent signs":       url.QueryEscape(cyrillic),
		"Cyrillic as in JSON":             each(`\u%04x`, cyrillic),
		"Cyrillic with line ends as text": strings.ReplaceAll(cyrillic, " ", `\n`),
		"Cyrillic and wide":               wide(cyrillic),
		"Greek":                           greek,
		"Greek for a web page":            each("&#x%X;", greek),
		"Armenian":                        armenian,
		"small capitals":                  smallCaps,
		"combining marks":                 combining,
	})
}

// neverPasses checks that no way out of the guard lets one of these texts pass once it knows ownKey.
func neverPasses(t *testing.T, forms map[string]string) {
	t.Helper()
	missed := 0
	for name, text := range forms {
		if _, reason := Text(t.Context(), text); reason != "" {
			t.Logf("%s: gone without the list too", name)
		} else {
			missed++
		}
	}
	if missed == 0 {
		t.Error("the list isn't needed for any of these, so this test shows nothing")
	}
	Own(ownKey)
	for name, text := range forms {
		t.Run(name, func(t *testing.T) {
			if clean, _ := Text(t.Context(), text); clean != removedSecret {
				t.Errorf("a text: %q", clean)
			}
			if clean := Cut(text, 200); clean != removedSecret {
				t.Errorf("a short text: %q", clean)
			}
			if msg, removed := Error(errors.New(text)); removed != 1 || !strings.HasSuffix(msg, removedSecret) {
				t.Errorf("an error: %q", msg)
			}
			res, err := Check(map[string]any{"list": []string{text}, "name " + text: 1}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Warnings) != 2 || !strings.Contains(string(res.JSON), `"list":["`+removedSecret+`"]`) || holdsOwn(t.Context(), string(res.JSON)) {
				t.Errorf("an answer: %s %v", res.JSON, res.Warnings)
			}
			args, err := json.Marshal(map[string]any{"device": text})
			if err != nil {
				t.Fatal(err)
			}
			if got := Arguments(args); string(got) != `{"device":"`+removedSecret+`"}` {
				t.Errorf("arguments: %s", got)
			}
		})
	}
}

func TestOwnKeyLeavesOtherTextAlone(t *testing.T) {
	forgetOwn(t)
	texts := []string{"Green House", "Window and Garden Table", "a green house with a window", "fw1-key", "aaaaaaaaaa", "fw1", "%zz 100% \\x",
		"\uff27\uff52\uff45\uff45\uff4e \uff28\uff4f\uff55\uff53\uff45", "\u041e\u043a\u043d\u043e \u0432 \u0441\u0430\u0434"}
	if Own("fw1-key") {
		t.Error("a 7-character key should not be watched")
	}
	if Own("aaaaaaaaaa") {
		t.Error("a repeated single character should not be watched")
	}
	if Own("") {
		t.Error("an empty key should not be watched")
	}
	if !Own(ownKey) {
		t.Error("long key should be watched")
	}
	for _, text := range texts {
		if clean, reason := Text(t.Context(), text); clean != text || reason != "" {
			t.Errorf("%q became %q", text, clean)
		}
	}
}

func TestShortOwnKeyMatchedAsWhole(t *testing.T) {
	forgetOwn(t)
	short := "lab-token" // 9 chars, under 16 letters and digits
	if !Own(short) {
		t.Fatal("9-character varied key should be watched")
	}
	for name, text := range map[string]string{
		"as it is":        "device said " + short + " here",
		"other case":      "device said " + strings.ToUpper(short) + " here",
		"hex":             hex.EncodeToString([]byte(short)),
		"base64":          base64.StdEncoding.EncodeToString([]byte(short)),
		"UTF-16LE hex":    hex.EncodeToString(utf16LE(short)),
		"UTF-16LE base64": base64.StdEncoding.EncodeToString(utf16LE(short)),
	} {
		if clean, reason := Text(t.Context(), text); clean != removedSecret || reason != "secret" {
			t.Errorf("%s: got %q (%q)", name, clean, reason)
		}
	}
	// Substrings of the short key do not trigger false positives.
	for _, safe := range []string{"lab", "token", "lab-tok", "ab-token"} {
		if clean, reason := Text(t.Context(), safe); clean != safe || reason != "" {
			t.Errorf("safe text %q became %q", safe, clean)
		}
	}
}

func TestOwnKeyOfDigits(t *testing.T) {
	forgetOwn(t)
	const digits = "4711081547110815"
	Own(digits)
	res, err := Check(map[string]any{"count": json.Number(digits), "other": 4711}, 0)
	if err != nil || string(res.JSON) != `{"count":"`+removedSecret+`","other":4711}` || len(res.Warnings) != 1 {
		t.Errorf("%s %v", res.JSON, err)
	}
	if got := Arguments([]byte(`{"limit":` + digits + `}`)); string(got) != `{"limit":"`+removedSecret+`"}` {
		t.Errorf("%s", got)
	}
}

// Once the time of a call is over, nothing counts as checked.
func TestOwnKeyWithoutTime(t *testing.T) {
	forgetOwn(t)
	Own(ownKey)
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if holdsOwn(t.Context(), "Window") || !holdsOwn(ctx, "Window") {
		t.Error("a text counts as checked although the time was over")
	}
}

// A file by mistake in place of a key doesn't fill the memory.
func TestVeryLongKey(t *testing.T) {
	forgetOwn(t)
	var b strings.Builder
	for n := range 20_000 {
		fmt.Fprintf(&b, "Garden%dWindow", n)
	}
	long := b.String()
	Own(long)
	if !holdsOwn(t.Context(), long[:100]) || len(own.pieces) > 24*LongestKey {
		t.Errorf("%d pieces", len(own.pieces))
	}
}

// Every part of the longest token is looked for, also its end, and in base64 too.
func TestLongestToken(t *testing.T) {
	forgetOwn(t)
	var b strings.Builder
	for n := 1_000; b.Len() < LongestKey; n++ { // words, so that nothing but this list can find them
		fmt.Fprintf(&b, "Garden%dWindow", n)
	}
	token := b.String()[:LongestKey]
	OwnToken("a", token)
	for at := 0; at+40 <= len(token); at += 20 {
		part := token[at : at+40]
		for _, text := range []string{part, base64.StdEncoding.EncodeToString([]byte(part)), hex.EncodeToString([]byte(part))} {
			if shown, reason := Text(t.Context(), "The server says "+text+"."); shown != removedSecret || reason == "" {
				t.Fatalf("a part from place %d passed: %q", at, shown)
			}
		}
	}
}

// Of the tokens that a device gives out one after the other, the last two are looked for. The others are gone, so that a
// relay that runs for months doesn't collect them.
func TestOwnToken(t *testing.T) {
	forgetOwn(t)
	token := func(device string, n int) string {
		return fmt.Sprintf("Garden%sWindow%dTable", device, 1_000_000_000*n)
	}
	Own(ownKey)
	most := 0
	for n := 1; n <= 9; n++ {
		OwnToken("a", token("a", n))
		OwnToken("b", token("b", n))
		for _, device := range []string{"a", "b"} {
			for m := 1; m <= n; m++ {
				shown, reason := Text(t.Context(), "The server says "+token(device, m)+".")
				if hidden := m > n-2; hidden != (shown == removedSecret) || hidden != (reason != "") {
					t.Errorf("token %d of %s after %d: %q", m, device, n, shown)
				}
			}
		}
		if n == 3 {
			most = len(own.pieces)
		}
	}
	if len(own.pieces) > most {
		t.Errorf("%d pieces after 9 tokens, %d after 3", len(own.pieces), most)
	}
	// A key that is also a token stays, however many tokens come after it.
	OwnToken("c", ownKey)
	for n := range 3 {
		OwnToken("c", token("c", n+1))
	}
	if !holdsOwn(t.Context(), ownKey) {
		t.Error("the key of the relay is gone with the token")
	}
	// The same token again takes the place of the one before, and is still looked for.
	for range 3 {
		OwnToken("a", token("a", 1))
	}
	if !holdsOwn(t.Context(), token("a", 1)) {
		t.Error("a token that the server gave twice is gone")
	}
}
