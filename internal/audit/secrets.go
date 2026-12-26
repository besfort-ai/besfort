package audit

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/besfort-ai/relay/pkg/secret"
)

const (
	removed = secret.RemovedByServer
	// maxArgs is the largest set of arguments a record holds, in bytes.
	maxArgs = 4096
)

// The rules here are stricter than those of the relay, which must leave what a device says readable:
// a record may lose a harmless value, but never keep a secret. After them come the relay's rules, for
// what only the relay knows.

// secretKeys are parts of names whose values are secrets. Names are compared in lower case
// without separators, so "adminPassword", "admin-password" and "ADMIN_PASSWORD" are the same.
var secretKeys = []string{
	"passw", "passphrase", "passcode", "kennwort", "secret", "token",
	"credential", "community", "authorization", "cookie", "keymaterial",
	"apikey", "privatekey", "privkey", "sharedkey", "authkey", "accesskey", "encryptionkey",
}

var (
	// secretWord is one word of a name. The first group also ends longer words, as in "dbpass".
	secretWord = regexp.MustCompile(`^(?:.*(?:pass|passe|pwd|pw|psk)|pin|otp|totp|jwt|creds?)[0-9]*$`)
	harmless   = regexp.MustCompile(`(?:com|by|sur|over|under|tres)pass$|(?:primary|foreign|public|sort|group|partition|cache|hot|mon|tur)key$`)
	separators = regexp.MustCompile(`[^\pL\pN]+`)
	camelCase  = regexp.MustCompile(`([\p{Ll}\pN])(\p{Lu})`)
	valueKey   = regexp.MustCompile(`(?i)^(?:val|content|data|text)`)
	nameInText = regexp.MustCompile(`[\pL\pN_.-]+`)
)

func isSecretKey(k string) bool {
	words := separators.Split(strings.ToLower(camelCase.ReplaceAllString(k, "$1 $2")), -1)
	for _, w := range words {
		if secretWord.MatchString(w) && !harmless.MatchString(w) {
			return true
		}
	}
	joined := strings.Join(words, "")
	// Any other kind of key counts, as in "consumer_key", but not "key" on its own.
	if strings.HasSuffix(joined, "key") && joined != "key" && !harmless.MatchString(joined) {
		return true
	}
	return slices.ContainsFunc(secretKeys, func(s string) bool { return strings.Contains(joined, s) })
}

// secretName returns where the first name of a secret ends in a text, or -1.
func secretName(s string) int {
	before := ""
	for _, at := range nameInText.FindAllStringIndex(s, -1) {
		name := s[at[0]:at[1]]
		// "api key" is one name in two words, and "set key x" is how firewalls write it.
		if isSecretKey(name) || isSecretKey(before+name) {
			return at[1]
		}
		before = name + " "
	}
	return -1
}

// endsInSecretName says whether the secret itself may be in the next value.
func endsInSecretName(s string) bool {
	if end := secretName(s); end >= 0 && !nameInText.MatchString(s[end:]) {
		return true
	}
	names := nameInText.FindAllString(s, -1)
	return len(names) > 0 && secret.Field(names[len(names)-1])
}

// Secrets that show by their form. The part in $1 stays.
var secretForms = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(\b(?:bearer|basic)\s+)[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(://[^\s/:@]*:)\S+@`),     // https://user:x@host
	regexp.MustCompile(`([\w.+-]+:)[^\s/]\S*@`),   // user:x@host
	regexp.MustCompile(`(-u\s*["']?[^\s:]+:)\S+`), // curl -u user:x
	regexp.MustCompile(`()\bENC [A-Za-z0-9+/=]{8,}`),
	regexp.MustCompile(`()\b(?:gh[opsu]_|github_pat_|glpat-|sk-|xox[a-z]-|AKIA)[A-Za-z0-9_-]{16,}`),
	regexp.MustCompile(`()\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`), // a signed token (JWT)
	regexp.MustCompile(`(?s)()-----BEGIN [A-Z ]*PRIVATE KEY-----.*`),
}

// hideSecrets takes the secrets out of a text. It also reads the text the way people see it, because a character that
// nobody sees can stand in the middle of a name like "password". A text without a secret stays as it is.
func hideSecrets(s string) string {
	seen := visible(s)
	hidden, asSeen := hideAsWritten(s), hideAsWritten(seen)
	switch {
	case asSeen == seen:
		return hidden
	case hidden != s && visible(hidden) != asSeen: // each way finds something else
		return removed
	}
	return asSeen
}

// visible leaves out the characters that nobody sees, as the relay does before it looks for secrets. Every kind of
// space becomes the usual one, line ends and tabs stay.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
		case unicode.IsSpace(r) || r == '\u2800': // the last one is an empty Braille pattern
			return ' '
		case !unicode.IsGraphic(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
			return -1
		}
		return r
	}, strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s))
}

// hideAsWritten takes the secrets out of a text. After a name like "password" everything
// goes, because nobody can tell where a secret ends.
func hideAsWritten(s string) string {
	rest := ""
	if end := secretName(s); end >= 0 && end < len(s) {
		_, size := utf8.DecodeRuneInString(s[end:])
		if end+size < len(s) {
			rest = removed
		}
		s = s[:end+size]
	}
	for _, re := range secretForms {
		s = re.ReplaceAllString(s, "${1}"+removed)
	}
	return secret.Hide(s, removed) + rest
}

// WithoutSecrets takes the secrets out of a text that somebody else chose. After a name like
// "password" everything goes.
func WithoutSecrets(s string) string { return hideSecrets(s) }

// cleanArgs returns args as canonical JSON without secrets. Arguments that are too large or
// not JSON are replaced by a note, because a record without them would hide that.
func cleanArgs(args json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(args)) == 0 {
		return nil
	}
	note := func(why string) json.RawMessage {
		return json.RawMessage(strconv.Quote(fmt.Sprintf("[not stored: %s, %d bytes]", why, len(args))))
	}
	if len(args) > maxArgs {
		return note("too large")
	}
	// Canonicalize refuses doubled names and broken text.
	v := jsontext.Value(bytes.Clone(args))
	if err := v.Canonicalize(jsontext.CanonicalizeRawInts(false)); err != nil {
		return note("not valid JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return note("not valid JSON")
	}
	b, err := json.Marshal(hide(tree))
	if err != nil {
		return note("not valid JSON")
	}
	v = b
	if err := v.Canonicalize(); err != nil {
		return note("not valid JSON")
	}
	return v
}

func hide(v any) any {
	switch t := v.(type) {
	case map[string]any:
		// {"name": "password", "value": "x"}
		named := false
		for _, child := range t {
			s, _ := child.(string)
			named = named || endsInSecretName(s) || endsInSecretName(visible(s))
		}
		out := make(map[string]any, len(t))
		for _, k := range slices.Sorted(maps.Keys(t)) {
			child := t[k]
			for _, name := range []string{k, visible(k)} {
				if isSecretKey(name) || secret.Field(name) || named && valueKey.MatchString(name) {
					child = removed
				}
			}
			k = hideSecrets(k)
			for _, taken := out[k]; taken; _, taken = out[k] {
				k += "'"
			}
			out[k] = hide(child)
		}
		return out
	case []any:
		// ["--password", "x"]
		next := false
		for i, child := range t {
			s, _ := child.(string)
			if next {
				child = removed
			}
			next = endsInSecretName(s) || endsInSecretName(visible(s))
			t[i] = hide(child)
		}
	case string:
		return hideSecrets(t)
	case json.Number:
		// Canonical JSON rounds large whole numbers. As text they stay exact.
		if s := t.String(); len(s) > 15 && !strings.ContainsAny(s, ".eE") {
			return s
		}
	}
	return v
}
