// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"golang.org/x/text/unicode/norm"
)

// alikeLetters are letters of other alphabets that look like one of ours, small capitals, and single ones
// of the mathematical fonts that stand elsewhere in Unicode. Each of the first row stands for the one below it.
var alikeLetters = func() map[rune]rune {
	m := map[rune]rune{}
	for _, pair := range [][2]string{
		{"аеорсухіѕјһԁԛԝӏѵАВЕКМНОРСТУХІЅЈԌ", "aeopcyxisjhdqwlvABEKMHOPCTYXISJG"},
		{"οαινυρΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "oaivupABEZHIKMNOPTYX"},
		{"օՕհոսՏց", "oOhnuSg"},
		{"ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡʏᴢ", "abcdefghijklmnopqrstuvwyz"},
		{"ıɩɑɡℎℊℓℯℴℬℰℱℋℐℒℳℛℭℌℑℜℨℂℍℕℙℚℝℤ", "iiaghgleoBEFHILMRCHIRZCHNPQRZ"},
		{"ⅰⅴⅹⅼⅽⅾⅿⅠⅤⅩⅬⅭⅮⅯ", "ivxlcdmIVXLCDM"},
		{"﹤﹥﹕﹛﹜﹝﹞﹙﹚﹦﹏", "<>:{}[]()=_"},
	} {
		from, to := []rune(pair[0]), []rune(pair[1])
		if len(from) != len(to) {
			panic("a letter without its partner")
		}
		for i, r := range from {
			m[r] = to[i]
		}
	}
	return m
}()

// isASCII reports whether s holds only ASCII bytes.
func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// alike writes letters that look like our own as these: decomposed with NFKD and without combining
// marks, the wide ones of East Asian fonts, the ones in mathematical fonts and in circles, small
// capitals, and those of other alphabets. An AI reads them all alike. This is only for looking for
// something in a text. What goes out keeps its letters. A word in another alphabet that looks like
// "OTP" as a whole counts as one, too: then a line too much stays in the relay.
func alike(s string) string {
	if isASCII(s) {
		return s
	}
	letter := func(n rune) rune { // 26 capitals and then 26 small ones
		if n %= 52; n < 26 {
			return 'A' + n
		}
		return 'a' + n - 26
	}
	// Map parenthesized letters (⒜..⒵) before NFKD, which would otherwise turn them into "(a)".."(z)".
	s = strings.Map(func(r rune) rune {
		if r >= 0x249c && r <= 0x24b5 {
			return 'a' + r - 0x249c
		}
		return r
	}, s)
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x80:
			return r
		case unicode.Is(unicode.Mn, r):
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xff01 + '!'
		case r >= 0x1d400 && r <= 0x1d6a3:
			return letter(r - 0x1d400)
		case r >= 0x1d7ce && r <= 0x1d7ff:
			return '0' + (r-0x1d7ce)%10
		case r >= 0x24b6 && r <= 0x24e9:
			return letter(r - 0x24b6)
		case r >= 0x1f130 && r <= 0x1f149:
			return 'A' + r - 0x1f130
		case r >= 0x1f150 && r <= 0x1f169:
			return 'A' + r - 0x1f150
		case r >= 0x1f170 && r <= 0x1f189:
			return 'A' + r - 0x1f170
		}
		if to, is := alikeLetters[r]; is {
			return to
		}
		return r
	}, norm.NFKD.String(s))
}

// codedLetters are letters beyond the first 256 as JSON writes them. Some of them take two such signs.
var codedLetters = regexp.MustCompile(`(?:\\u[0-9a-fA-F]{4})+`)

// decodedLetters returns s with these letters read once.
func decodedLetters(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	return codedLetters.ReplaceAllStringFunc(s, func(signs string) string {
		var units []uint16
		for sign := range strings.SplitSeq(signs[2:], `\u`) {
			n, _ := strconv.ParseUint(sign, 16, 16)
			units = append(units, uint16(n))
		}
		return string(utf16.Decode(units)) // half of a pair becomes the sign for that
	})
}
