// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	oneText = regexp.MustCompile(`^[A-Za-z0-9+/_-]+=*$`)
	hexText = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	base32  = regexp.MustCompile(`^(?:[A-Z2-7]{32,}|[a-z2-7]{32,})=*$`)
	anyUUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

	// Names of what everybody may know and what looks like a key: numbers of things, versions, and checksums.
	idName    = regexp.MustCompile(`^(?:[ug]?u?ids?|oids?|[as]kid|serials?|serialnumbers?|sn|revisions?|rev|commits?|builds?|versions?|firmware|etags?|fingerprints?|thumbprints?|checksums?|digests?|md5(?:sum)?|sha(?:1|224|256|384|512)?(?:sum)?)$`)
	certName  = regexp.MustCompile(`^(?:cert|certs|certificates?|crt|ca|x509|x5c|chain|public|pub|pubkey|publickey)$`)
	signsIn   = regexp.MustCompile(`^(?:sessions?|sess|sid|login|logon|auth|authentication|private|admins?|users?|hmac|cmac)$`)
	aloneKey  = regexp.MustCompile(`^keys?$`)
	serialNum = regexp.MustCompile(`serialn(?:umber|um|o)$`)
)

// LikeKey reports whether a value looks like a key: one long text, as only a machine makes it. It is for answers of a device that the
// relay doesn't know. name is the name of its field: what is called an ID, a serial number, a version, a checksum or a certificate is
// no key, and in a field that is only called "key" a shorter one counts, too.
func LikeKey(name, value string) bool {
	value = strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(value))
	all := words(name)
	alone := len(all) == 1 && aloneKey.MatchString(all[0])
	hexLong, long := 32, 24
	if alone {
		hexLong, long = 16, 16
	}
	if len(value) < min(hexLong, long) || !oneText.MatchString(value) || anyUUID.MatchString(value) || isPublic(all) {
		return false
	}
	if hexText.MatchString(value) {
		return len(value) >= hexLong && jumps(value) >= 0.1
	}
	if len(value) < long {
		return false
	}
	if base32.MatchString(value) && jumps(value) > 0 {
		return true
	}
	// These signs also stand between words, so each piece is looked at by itself.
	pieces := strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune("-_+/=", r) })
	longest := 0
	for _, p := range pieces {
		longest = max(longest, len(p))
	}
	if strings.ToLower(value) == value || strings.ToUpper(value) == value {
		return longest >= long && jumps(pieces...)*float64(longest) >= 3
	}
	if strings.HasSuffix(value, "=") && len(value)%4 == 0 { // nothing but base64 ends like this
		return true
	}
	return longest >= 10 && jumps(pieces...) >= 0.35 || longest >= 32 && jumps(pieces...) >= 0.2
}

func isPublic(all []string) bool {
	if slices.ContainsFunc(all, signsIn.MatchString) {
		return false
	}
	return len(all) > 0 && idName.MatchString(all[len(all)-1]) || slices.ContainsFunc(all, certName.MatchString) || serialNum.MatchString(strings.Join(all, ""))
}

// jumps is how often the kind of letter changes from one to the next: small, capital or digit. In words it seldom does. Without a
// digit and a letter it is 0.
func jumps(pieces ...string) float64 {
	changed, pairs, digit, letter := 0, 0, false, false
	for _, p := range pieces {
		last := 0
		for i, r := range p {
			is := 1
			switch {
			case unicode.IsDigit(r):
				digit = true
			case unicode.IsUpper(r):
				is, letter = 2, true
			default:
				is, letter = 3, true
			}
			if i > 0 {
				pairs++
				if is != last {
					changed++
				}
			}
			last = is
		}
	}
	if !digit || !letter || pairs == 0 {
		return 0
	}
	return float64(changed) / float64(pairs)
}
