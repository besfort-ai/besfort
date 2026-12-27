// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var aboutPassword = regexp.MustCompile(`(?i)\bpass\b|passw|passcode|passphrase|pwd|\bpw\b|\bpw[_\d]|_pw\b|\bpin\b|\bsecret\b|credential|login\s*[:=]|` +
	`kennwort|geheim\b|zugangsdaten|mot de passe|\bmdp\b|contrase(ñ|n)a|\bsenha\b|\bparola\b|wachtwoord|(ö|o)senord|adgangskode|salasana|has(ł|l)o\b|\bheslo\b|jelsz(ó|o)|пароль`)

// Description leaves out a description that may hold a password. Admins often write one there,
// and everybody in the directory can read it. Better one text too many than one password. It
// doesn't find all of them.
func Description(s string) string {
	clean := Visible(s)
	words := strings.Fields(clean)
	alone := len(words) == 1 && strings.ContainsFunc(clean, func(r rune) bool { return unicode.IsDigit(r) || strings.ContainsRune(special, r) })
	if alone || aboutPassword.MatchString(clean) || slices.ContainsFunc(words, looksLikePassword) {
		return DescriptionLeftOut()
	}
	return s
}

// TellsPassword is for a finding, so a room or a phone number must not be enough: only words around a
// password, and words such as Winter2026! or x7Kp9wQz.
func TellsPassword(s string) bool {
	clean := Visible(s)
	return aboutPassword.MatchString(clean) || slices.ContainsFunc(strings.Fields(clean), func(word string) bool {
		has := func(is func(rune) bool) bool { return strings.ContainsFunc(word, is) }
		lower, upper := has(unicode.IsLower), has(unicode.IsUpper)
		return looksLikePassword(word) && (lower && upper || strings.ContainsAny(word, special))
	})
}

const special = "!@#$%^&*?+=~§€"

// looksLikePassword finds words such as Winter2026!, x7Kp9wQz or summer26.
func looksLikePassword(word string) bool {
	return len(word) >= 6 && strings.ContainsFunc(word, unicode.IsDigit) && strings.ContainsFunc(word, unicode.IsLetter)
}
