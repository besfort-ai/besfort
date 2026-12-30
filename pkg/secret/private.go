// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret

import (
	"regexp"
	"slices"
	"strings"
)

const (
	// keyBlock is the first line of a private key: PEM, OpenSSH, PGP, SSH2, and every key of OpenVPN, which has no public ones.
	keyBlock = `-{4,} ?BEGIN\s+(?:(?:[\w.]+(?:\s+|-))*(?:PRIVATE|SECRET)\s+KEY(?:\s+BLOCK)?|OpenVPN\s+(?:[\w.]+(?:\s+|-))*KEY(?:\s+[\w.]+)*)\s*-{4,}`
	// keyPuTTY is the first line of a file of PuTTY, or of the private part in it.
	keyPuTTY = `PuTTY-User-Key-File-[0-9]+\s*:|Private-Lines\s*:\s*[0-9]`
)

// privateKeys are the forms of a private key. Nobody can tell what else belongs to a key that was cut, so everything behind
// its first line goes. A key of WireGuard has no first line and looks like a public one, so only the name in front tells what it is.
var privateKeys = []form{
	{[]string{"--begin", "-- begin"}, true, like(`(?is)()(`+keyBlock+`.*)`, nil)},
	{[]string{"putty-user-key-file-", "private-lines"}, true, like(`(?is)()((?:`+keyPuTTY+`).*)`, nil)},
	{[]string{"private", "shared"}, true, like(`(?i)((?:private|pre-?shared)[ _-]?key["'\\]*\s*[:=]\s*["'\\]*)([a-z0-9+/]{8,}=*)`, longKey)}, // WireGuard
}

// PrivateKey reports whether a private key in one of these forms stands in a text, also one that was cut. A certificate
// and a public key are none.
func PrivateKey(text string) bool {
	lower := strings.ToLower(text)
	return slices.ContainsFunc(privateKeys, func(f form) bool { return f.possible(text, lower) && len(f.find(text)) > 0 })
}

var (
	firstLine = regexp.MustCompile(`(?i)(?:` + keyBlock + `|` + keyPuTTY + `)`)
	lastLine  = regexp.MustCompile(`(?i)-{4,} ?END\s|Private-(?:MAC|Hash)\s*:`)
)

// KeyLines goes through a list that can have the lines of a private key in several entries. The zero value is ready for a list.
type KeyLines struct{ inside bool }

// Next reports whether the next entry belongs to a private key that goes over several entries. When the last line of the key is
// missing, that is the rest of the list. A key that is whole in one entry doesn't count: PrivateKey finds it.
func (k *KeyLines) Next(text string) bool {
	before := k.inside
	if begins := firstLine.FindAllStringIndex(text, -1); begins != nil {
		k.inside, text = true, text[begins[len(begins)-1][1]:]
	}
	k.inside = k.inside && !lastLine.MatchString(text)
	return before || k.inside
}
