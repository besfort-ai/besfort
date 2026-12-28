// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package secret tells what a secret looks like: by the name of its field, by its form, and in
// a text that names it, such as "password=...". Other programs, such as the Besfort server, can
// use the same rules.
package secret

import (
	"cmp"
	"context"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Placeholders stand where a secret was. They are no secrets themselves.
const (
	RemovedByRelay  = "[removed by relay: secret]"
	RemovedByServer = "[removed: secret]"
)

// Names are compared as words in lower case, so "adminPassword", "admin-password" and
// "ADMIN_PASSWORD" are the same.
var (
	fortiToken  = regexp.MustCompile(`(?i)forti[ _-]?token(\pL*)`) // a product, however it is written. It has a serial number
	fortiTokens = regexp.MustCompile(`(?i)forti[ _-]?tokens`)
	manyOf      = regexp.MustCompile(`(\p{Lu}{2})s(\P{Ll}|$)`) // "PSKs" is "PSK"
	camelCase   = regexp.MustCompile(`([\p{Ll}\pN])(\p{Lu})|(\p{Lu})(\p{Lu}\p{Ll})`)
	// word is one word of a name. The first group also ends longer words, as in "dbpass".
	word = regexp.MustCompile(`^(?:.*(?:pass|passe|pwd|pw|psk)|pin|puk|otp|totp|jwt|creds?|seeds?|nthash|lmhash|keytabs?|prv|history[01]|phash|.*otppin)[0-9]*$`)
	// password is what a name of a password holds. Nothing else is called like this.
	password = []string{"passw", "passphrase", "passcode", "kennwort", "secret", "psk", "pwd"}
	// others can hold a secret, but the words are also used for other things.
	others = []string{"token", "credential", "community", "authorization", "cookie", "keymaterial",
		"apikey", "privatekey", "privkey", "sharedkey", "authkey", "accesskey", "encryptionkey", "activationcode", "keystring", "gitlabsession",
		"sharedaccesssignature", "connectionstring", "keydata", "authstring", "authdata"}
	// Words and names that only sound like it.
	otherWord = regexp.MustCompile(`(?:com|by|sur|over|under|tres|im)passe?$|^secretar(?:y|ies|iat)$|^passwor(?:dless|t(?:richtlinien?|regeln?|länge|alter))$|^fortitoken$`)
	otherKey  = regexp.MustCompile(`^m?keys?$`) // counts behind another word, as in "consumer_key"
	noKey     = regexp.MustCompile(`^(?:mon|tur|don|hoc|joc|whis|hot)keys?$`)
	otherName = regexp.MustCompile(`(?:primary|foreign|public|sort|group|partition|cache)keys?[0-9]*$|^qoriginkeys?$|(?:publickey|certificate|cert|tls|ssl)pins?$|pin(?:sha[0-9]+|spki)$|^loadcredential(?:encrypted)?$`)
	// about is what a name says when it is about passwords and holds none, as in "pwd_min_length".
	about = regexp.MustCompile(`^(?:policy|policies|min|minimum|max|maximum|len|length|age|days|must|required|complex|complexity|stored|reversibly|expires?|expired|expiry|expiration|never|last|changed|renewal|count|at|attr|attribute|domain|status|enabled|disabled|allowed)$`)
	// In "password_last_set" these are about a password too, but "password_set" can hold a new one.
	aboutLater = regexp.MustCompile(`^(?:set|change)$`)
	codes      = regexp.MustCompile(`^codes?$`)
	codeOf     = regexp.MustCompile(`^(?:recovery|backup|auth|verification)$`) // "status code" is none
	pinsOf     = regexp.MustCompile(`key$`)                                    // "gpio pins" are none
	keyOfKeys  = regexp.MustCompile(`^(?:cache|group|sort)key`)                // as in "signing_key_cache_key"
	wifi       = regexp.MustCompile(`(?:wpa[23]?|wep)$`)
	ends       = regexp.MustCompile(`(?:keyhmac|tlsauth|crlprivate|[hc]mac(?:sha|aes)|md5cfg)$`)
	oldHash    = regexp.MustCompile(`(?:^| )(?:nt|lm|ntlm) hash(?:es)?$`) // of a password, as Windows keeps it
)

// signs of an address that are written with a number.
var signs = strings.NewReplacer("%3A", ":", "%3a", ":", "%253A", ":", "%253a", ":", "%2F", "/", "%2f", "/", "%252F", "/", "%252f", "/", "%40", "@", "%2540", "@", "&#58;", ":")

var placeholders = strings.NewReplacer(RemovedByRelay, " ", RemovedByServer, " ")

// words are the words of a name, in lower case. A placeholder in it says nothing about the field.
func words(name string) []string {
	return split(fortiToken.ReplaceAllString(placeholders.Replace(name), " fortitoken $1"))
}

// readings are the words of a name in every way to read it. The "s" in "fortitokenspin" can belong
// to either side.
func readings(name string) [][]string {
	all := [][]string{words(name)}
	if fortiTokens.MatchString(name) {
		all = append(all, split(fortiTokens.ReplaceAllString(placeholders.Replace(name), " fortitoken ")))
	}
	return all
}

func split(name string) []string {
	if strings.ContainsFunc(name, unicode.IsUpper) { // saves time in long texts
		name = camelCase.ReplaceAllString(manyOf.ReplaceAllString(name, "$1 $2"), "$1$3 $2$4")
	}
	return strings.FieldsFunc(strings.ToLower(name), isSeparator)
}

func isSeparator(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }

// Field reports whether a field with this name holds a secret. A word for a secret wins over the
// rest of the name, and in doubt the answer is yes.
func Field(name string) bool { return slices.ContainsFunc(readings(name), isSecret) }

// isSecret is Field for one way to read a name.
func isSecret(all []string) bool {
	joined := strings.Join(all, "")
	for len(all) > 1 && strings.Trim(all[len(all)-1], "0123456789") == "" { // "password_2"
		all = all[:len(all)-1]
	}
	many := len(all)
	if many == 0 || many > 1 && about.MatchString(all[many-1]) || many > 2 && aboutLater.MatchString(all[many-1]) && about.MatchString(all[many-2]) {
		return false
	}
	if at := otherName.FindStringIndex(joined); at != nil {
		rest, end, before := joined[:at[0]], 0, 0 // as "psk" in "psk_group_key"
		for _, w := range all {
			if end += len(w); end > at[0] {
				break
			}
			before++
		}
		return holds(rest, password) || holds(rest, others) || wifi.MatchString(rest) || slices.ContainsFunc(all[:before], func(w string) bool {
			return word.MatchString(w) && !otherWord.MatchString(w)
		}) || keyOfKeys.MatchString(joined[at[0]:]) && isSecret(all[:before])
	}
	last := strings.TrimRight(all[many-1], "0123456789") // "wep_key1"
	if codes.MatchString(last) && (slices.Contains(all, "fortitoken") || many > 1 && codeOf.MatchString(all[many-2])) || last == "pins" && many > 1 && pinsOf.MatchString(all[many-2]) || oldHash.MatchString(strings.Join(all, " ")) || ends.MatchString(strings.TrimRight(strings.Join(all, ""), "0123456789")) {
		return true
	}
	all = slices.DeleteFunc(all, otherWord.MatchString)
	if slices.ContainsFunc(all, word.MatchString) {
		return true
	}
	joined = strings.Join(all, "")
	// Any other kind of key counts, as in "consumer_key", but not "key" on its own.
	key := strings.HasSuffix(last, "key") || strings.HasSuffix(last, "keys")
	return key && !noKey.MatchString(last) && (many > 1 || !otherKey.MatchString(last)) || holds(joined, password) || holds(joined, others)
}

func holds(s string, parts []string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(s, p) })
}

// form is one way a secret looks.
type form struct {
	// One of these stands in every text with this form. fold ignores the case. Looking for them
	// first is much faster.
	has  []string
	fold bool
	find func(text string) [][2]int // where the secrets are
}

// like finds the second group of a pattern, if ok says so. The first group is what stands before.
func like(pattern string, ok func(secret string) bool) func(string) [][2]int {
	re := regexp.MustCompile(pattern)
	return func(text string) (found [][2]int) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if ok == nil || ok(text[m[4]:m[5]]) {
				found = append(found, [2]int{m[4], m[5]})
			}
		}
		return found
	}
}

const start = `((?:^|[^A-Za-z0-9]|%[0-9A-Fa-f]{2}))` // a word begins, also in an address

// inBase64 is "-----BEGIN" in base64, for each of the three places where it can begin.
var inBase64 = []string{"LS0tLS1CRUdJTi", "LS0tQkVHSU4g", "LS0tLUJFR0lO"}

var forms = []form{
	{[]string{"ENC"}, false, like(start+`(ENC[\s:="']+[A-Za-z0-9+/=]{16,})`, nil)},                              // FortiOS encrypted secret
	{[]string{"ENC"}, false, like(`^(\s*)(ENC[\s:="']+[A-Za-z0-9+/=]{8,})`, nil)},                               // the same alone, where a shorter one counts
	{[]string{"-----BEGIN"}, false, like(`(?s)()(-----BEGIN\s[A-Z\s]*PRIVATE\s+KEY(?:\s+BLOCK)?-----.*)`, nil)}, // PEM private key
	{inBase64, false, like(`()([A-Za-z0-9+/_-]*(?:`+strings.Join(inBase64, "|")+`)[A-Za-z0-9+/=_\s-]*)`, nil)},  // PEM in base64
	{[]string{"bearer"}, true, like(`(?i)`+start+`(bearer\s+[a-z0-9._~+/=-]{20,})`, nil)},                       // bearer token
	{[]string{"bearer"}, true, like(`(?i)^(\s*)(bearer\s+[a-z0-9._~+/=-]{16,}\s*)$`, nil)},                      // the same alone
	{[]string{"bearer"}, true, like(`(?i)`+start+`(bearer\s+[a-z0-9._~+/=-]{8,})`, func(s string) bool { return random(s[len("bearer"):], 16) })},
	{[]string{"token"}, true, like(`(?i)`+start+`(token\s+[a-z0-9_]{20,})`, func(s string) bool { return strings.ContainsFunc(s, unicode.IsDigit) })},                                                                // the same, as GitHub writes it
	{[]string{"basic"}, true, like(`(?i)`+start+`(basic\s+[a-z0-9+/=_-]{4,})`, basic)},                                                                                                                               // name and password of a web request
	{[]string{"gh", "github_pat_", "gl", "xox", "xapp-"}, false, like(start+`((?:gh[a-z]_|github_pat_|gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct|jsrt|hcat)-|xox[a-z]-|xapp-)[A-Za-z0-9_-]{16,})`, nil)}, // GitHub, GitLab, Slack
	{[]string{"GR1348941"}, false, like(start+`(GR1348941[A-Za-z0-9_-]{16,})`, nil)},                                                                                                                                 // GitLab, for older runners
	{[]string{"xoxd-"}, false, like(start+`(xoxd-(?:[A-Za-z0-9_+/=-]|%(?:25)*(?:2[BbFf]|3[Dd])){16,})`, nil)},                                                                                                        // Slack's cookie, often written as in an address
	{[]string{"sig="}, true, like(`(?i)([?&;\s]sig=)((?:[a-z0-9_+/=-]|%(?:25)*(?:2[bf]|3d)){20,})`, nil)},                                                                                                            // a signed address of Azure
	{[]string{"AKIA", "ASIA"}, false, like(start+`((?:AKIA|ASIA)[A-Z0-9]{16}[A-Za-z0-9_-]*)`, nil)},                                                                                                                  // AWS
	{[]string{"k_live_", "k_test_", "whsec_"}, false, like(start+`((?:[sr]k_(?:live|test)|whsec)_[A-Za-z0-9+/=]{16,})`, nil)},                                                                                        // Stripe
	{[]string{"AIza", "GOCSPX-", "ya29."}, false, like(start+`((?:AIza|GOCSPX-|ya29\.)[A-Za-z0-9_-]{20,})`, nil)},                                                                                                    // Google
	{[]string{"npm_"}, false, like(start+`(npm_[A-Za-z0-9]{30,})`, nil)},
	{[]string{"SG."}, false, like(start+`(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})`, nil)},                                   // SendGrid
	{[]string{"sk-"}, false, like(start+`(sk-[A-Za-z0-9_-]{16,})`, func(s string) bool { return random(s[3:], 16) })},           // OpenAI, Anthropic and others
	{[]string{"eyJ"}, false, like(start+`(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){1,3})`, nil)},                // a signed or encrypted token (JWT)
	{[]string{"token"}, true, like(`(?i)(forti[ _-]?token(?:[ _-]?codes?)?["']?[\s:=]+["']?)([0-9]{6,8})(?:$|[^0-9a-z])`, nil)}, // a code that a FortiToken shows
	{[]string{"://"}, false, inAddress},                                               // https://user:password@host
	{[]string{"key="}, true, like(`(?i)([?&;]key=)([a-z0-9_~+/=.%-]{12,})`, longKey)}, // https://host/path?key=...
	{[]string{"@"}, false, withoutScheme},                                             // user:password@host
	{[]string{"hook"}, true, like(`(?i)([a-z0-9-]\.[a-z0-9.:-]+/(?:[^\s"'<>?#]*/)?[^\s"'<>?#/]*hook[a-z0-9_-]*/|//[^\s"'<>?#/]*hook[a-z0-9.:-]*/)([^\s"'<>?#]{16,})`, longPart)},
	{[]string{"/bot"}, false, like(`(/bot)([0-9]{6,}(?::|%3[Aa])[A-Za-z0-9_-]{30,})`, nil)},                                                        // Telegram
	{[]string{"pass", "pwd", "pw", "kennwort", "psk", "shared", "contrase", "secret", "api", "access", "community"}, true, like(sentence, madeUp)}, // "the password is ..."
	{[]string{"pass", "pwd", "pw", "kennwort", "psk", "shared", "contrase", "secret", "api", "access", "community"}, true, like(withWord, madeUp)}, // "sign in with password ..."
}

const (
	ofSentence = `(?:pass(?:words?|wort|code|phrase|wd)|pwd|pw|kennwort|psk|(?:pre-?)?shared\s+key|mot\s+de\s+passe|contrase(?:ñ|n)a|secret|(?:api|access)(?:\s+|-)?key|community(?:\s+string)?)`
	// A few words may stand between, as in "the password for the switch in room 4 is ...".
	sentence = `(?i)((?:^|[^\pL\pN_-])` + ofSentence + `(?:\s+(?:for|of|to|on|at|in|für|von|vom|am|auf|im|pour|de|du|para)(?:\s+[^\s.,;:!?]+){1,5}?)?` +
		`\s+(?:is|are|was|has been|will be|ist|sind|war|wurde|lautet|est|es)(?:\s+(?:now|currently|still|always|again|jetzt|noch|immer|nun))?` +
		`(?:\s+(?:changed|set|reset|geändert)\s+(?:to|auf))?\s*[:=]?\s*["'(]?)([^\s"'<>]{6,})`
	withWord = `(?i)((?:^|[^\pL\pN_-])(?:with|use|using|and|mit|und|avec|et|con|default|temporary|new|old|admin|root|login)\s+(?:(?:the|dem|le|la)\s+)?` + ofSentence + `\s+["'(]?)([^\s"'<>]{6,})`
)

var (
	// Also with more behind it, as in "AES-256-GCM", "WPA2-Enterprise" and "802.1X-based".
	method = regexp.MustCompile(`(?i)^(?:(?:aes|3?des|sha|md|rsa|hmac|pbkdf|bcrypt|scrypt|wpa|wep|utf|base|ntlmv?|argon|type|ike|ikev|tls|ssl)[-_]?[0-9]{0,3}(?:crypt)?|802\.1x|[0-9]-?fa(?:ctor)?)` +
		`(?:[-_/](?:gcm|cbc|ctr|ccmp?|hmac|rsa|psk|sae|eap|tls|enterprise|personal|only|based|protected|hash(?:ed)?|encrypted|encryption|mixed|transition|128|192|256|384|512|(?:sha|wpa)[0-9]{1,3}))*$`)
	howLong = regexp.MustCompile(`(?i)^[0-9]+\+?-?(?:(?:to-?)?[0-9]+-?)?(?:characters?|chars?|digits?|letters?|bits?|bytes?|days?|weeks?|months?|years?|yrs?|hours?|minutes?|stellig|zeichen|tage?|wochen?|jahre?)$`)
	aDay    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:$|T)`)
	place   = regexp.MustCompile(`(?i)^(?:https?://|[~.]*/)|^\$\{[a-z0-9_.]+\}?$|^(?:AS)?[0-9]+L?:[0-9]+$`) // where it is kept, a variable, or a community of BGP
)

// madeUp reports whether a word of a sentence looks like a password: letters together with a digit or a sign in it, and
// not how passwords are kept, how long they are, or a day.
func madeUp(w string) bool {
	w = strings.TrimRight(w, ".,;:!?)]}")
	return len(w) >= 6 && strings.ContainsFunc(w, unicode.IsLetter) && (strings.ContainsFunc(w, unicode.IsDigit) || strings.ContainsAny(w, "!#$%^&*@")) &&
		!method.MatchString(w) && !howLong.MatchString(w) && !aDay.MatchString(w) && !place.MatchString(w)
}

var allForms = everyForm()

func everyForm() []form {
	all := append(slices.Clone(forms), form{[]string{"value"}, true, valueFirst})
	for _, f := range lines {
		f.find = inStrings(f.find)
		all = append(all, f)
	}
	return all
}

var (
	// Also in brackets or quotes, as in "https://<admin>:password@host".
	userName = regexp.MustCompile(`^(?:[^\s/?#:"'<>,\[\]]*|<[^\s<>:]*>|\[[^\s\[\]:]*\]|"[^\s":]*"|'[^\s':]*'):`)
	// Digits right before the "@" are a password, not a port.
	port = regexp.MustCompile(`^[0-9]{1,5}[/?#,;"'<>()\[\]{}&|\\]`)
)

// inAddress finds passwords in addresses. A password can hold "/" and "@", so the last "@" before
// a space or the next address ends it.
func inAddress(text string) (found [][2]int) {
	const slashes = "://"
	for at := strings.Index(text, slashes); at >= 0; {
		at += len(slashes)
		end, next := len(text), -1
		if n := strings.Index(text[at:], slashes); n >= 0 {
			end, next = at+n, at+n
		}
		if n := strings.IndexFunc(text[at:end], unicode.IsSpace); n >= 0 {
			end = at + n
		}
		if user := len(userName.FindString(text[at:end])); user > 0 {
			if last := strings.LastIndexByte(text[at+user:end], '@'); last > 0 && (user == 1 || !port.MatchString(text[at+user:at+user+last])) { // "://:1/x@" has no computer before a port
				found = append(found, [2]int{at + user, at + user + last})
			}
		}
		at = next
	}
	return found
}

// computer is the name of one, as it stands behind the "@" of an address: with a point, a port or a path.
const computer = `(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|[A-Za-z0-9-]+(?::[0-9]|/)|\[[0-9A-Fa-f:]+\]|localhost)`

// longKey reports whether a value in an address is made by a machine: one piece of letters and digits, or what random says.
func longKey(s string) bool {
	return random(s, 20) || !strings.ContainsFunc(s, isSeparator) && strings.ContainsFunc(s, unicode.IsDigit) && strings.ContainsFunc(s, unicode.IsLetter)
}

// longPart is longKey for a path. One long part is enough.
func longPart(s string) bool {
	return slices.ContainsFunc(strings.Split(s, "/"), func(part string) bool { return len(part) >= 16 && longKey(part) })
}

var (
	nameAndMore = regexp.MustCompile(`(?:^|[\s"'<>()\[\],;=])([A-Za-z][A-Za-z0-9._-]*):([^\s"'<>@:/]{6,})@` + computer)
	// ofPeople stands before an address of a person, and not before a password.
	ofPeople = regexp.MustCompile(`(?i)^(?:(?:e[-_.]?)?mail(?:to|s)?|contact|kontakt|sips?|tel|phone|xmpp|cc|bcc|from|to)$`)
)

// withoutScheme finds the password in "user:password@host". "rule:net10-24@site.example.org" has none: without a sign
// that names don't have, it takes letters of both kinds and a digit, or a port behind the computer.
func withoutScheme(text string) (found [][2]int) {
	for _, m := range nameAndMore.FindAllStringSubmatchIndex(text, -1) {
		word := text[m[4]:m[5]]
		has := func(kind func(rune) bool) bool { return strings.ContainsFunc(word, kind) }
		port := text[m[1]-1] >= '0' && text[m[1]-1] <= '9' && strings.Contains(text[m[5]:m[1]], ":") || hasPort.MatchString(text[m[1]:])
		if !ofPeople.MatchString(text[m[2]:m[3]]) && (strings.ContainsAny(word, "!#$%^&*+=?") ||
			has(unicode.IsDigit) && (has(unicode.IsUpper) && has(unicode.IsLower) || port && has(unicode.IsLetter))) {
			found = append(found, [2]int{m[4], m[5]})
		}
	}
	return found
}

// possible is a quick look whether the form can be in the text. lower is the text in lower case.
func (f form) possible(text, lower string) bool {
	if f.fold {
		text = lower
	}
	return slices.ContainsFunc(f.has, func(h string) bool { return strings.Contains(text, h) })
}

// random reports whether a text looks made by a machine: one long piece, or digits next to
// letters of both kinds. "sk-bratislava-office-1" is a name.
func random(s string, long int) bool {
	var digit, upper, lower bool
	piece := 0 // its length
	for _, r := range s {
		if isSeparator(r) {
			piece = 0
			continue
		}
		if piece += utf8.RuneLen(r); piece >= long {
			return true
		}
		digit, upper, lower = digit || unicode.IsDigit(r), upper || unicode.IsUpper(r), lower || unicode.IsLower(r)
	}
	return digit && upper && lower
}

// basic reports whether this is a name and a password, and not a word that can be read as one.
func basic(s string) bool {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(strings.TrimSpace(s[len("basic"):]), "="))
	b, err := base64.RawStdEncoding.DecodeString(s)
	name, _, both := strings.Cut(string(b), ":")
	return err == nil && both && name != "" && utf8.Valid(b) && !strings.ContainsFunc(string(b), func(r rune) bool { return !unicode.IsPrint(r) })
}

// Parts of the patterns below.
const (
	encoded = `%(?:25)*2[27]|&(?:quot|apos|#3[49]|#[xX]2[27]);` // quotes as in an address or in HTML
	mark    = `(?:` + encoded + `|\\*["'])`
	quote   = `(?:` + mark + `|\\*)`
	blank   = `(?:\s|%(?:25)*20)*`
	// What stands in front of a value. A blank written as in an address belongs to it only when a quote
	// written the same way follows. Otherwise it is a part of the value and makes it unusual.
	open      = `(?:` + blank + `%(?:25)*2[27]|\s*` + quote + `)`
	colonSign = `(?::|%(?:25)*3[aA]|&(?:#58|#[xX]3[aA]|colon);)`
	// "user[password]", "password[]" and "password[0]"
	brackets = `(?:\\*["']?(?:\]|%(?:25)*5[dD]|\[[0-9]{0,3}\]|%(?:25)*5[bB][0-9]{0,3}%(?:25)*5[dD])){0,8}`
	// What stands between two fields, also a comment.
	pause = `[\s,;]*(?:#[^\n]*\n[\s,;]*)*`
	// What can stand in a tag before the value.
	inside = `\s*(?:<(?:[\pL\pN_.-]+:)?(?:[Vv]alue|string)(?:\s[^<>]*)?>\s*)?(?:<!\[CDATA\[\s*)?`
)

var (
	nameInText = regexp.MustCompile(`[\pL\pN_.-]+`)
	// "api key" and "community string" are one name in two words. "room key" is not.
	firstWord = regexp.MustCompile(`(?i)^(?:api|private|(?:pre-?)?shared|secret|encryption|auth|authentication|access|signing|master|client|snmp|community|key|wi-?fi|wlan|wireless|wpa[23]?(?:-psk)?|wep)$`)
	// These two words name a code that lets somebody in. "status code" does not.
	codeWords = regexp.MustCompile(`(?i)^(?:activation|recovery|backup|verification) codes?$|^(?:nt|lm|ntlm) hash(?:es)?$`)
	capitals  = regexp.MustCompile(`^[A-Z0-9-]{6,}$`)
	inMark    = regexp.MustCompile(mark + `$`)
	// These two words together are never anything else.
	sureWords  = regexp.MustCompile(`(?i)^(?:(?:(?:pre-?)?shared|wi-?fi|wlan|wireless|wpa[23]?(?:-psk)?|wep) keys?|snmp community)$`)
	secondWord = regexp.MustCompile(`(?i)^(?:keys?|materials?|string)(?:[_-]?(?:value|data|string|text|hex|material)s?)?$`) // also "api keyValue", but not "encryption key_length"
	// What stands between a name and its value. The quotes can be escaped, as in JSON inside a text.
	// The name can stand in brackets, as in "user[password]=", and signs can be written as in an address: "%3D".
	equals = regexp.MustCompile(`^` + brackets + `(?:` + quote + `(?:\s|\+|%(?:25)*20)*(?:=|%(?:25)*3[dD]|&(?:#61|#[xX]3[dD]|equals);)|%(?:25)*2[27]%(?:25)*3[aA])` + open)
	// The same with a colon. Behind a quote that is written as in an address it counts like "=" above.
	colon         = regexp.MustCompile(`^` + brackets + quote + `\s*` + colonSign + open)
	writtenQuote  = regexp.MustCompile(`(?:` + encoded + `)$`)
	letter        = regexp.MustCompile(`[\pL\pN]`)
	quoteFirst    = regexp.MustCompile("^(?:[\"'\\\\]|&(?:quot|apos|#3[49]|#[xX]2[27]);)")
	writtenBlanks = regexp.MustCompile(`^(?:%(?:25)*20)+`)
	// What can stand behind the closing quote of a value.
	afterQuote = regexp.MustCompile(`^(?:$|[\s,}\])<]|%(?:25)*(?:2[cC]|7[dD]|5[dD]))`)
	// A sign in front of a name, written as in an address, looks like a part of it: "%3Fpassword".
	inName = regexp.MustCompile(`^(?:25)*[0-9A-Fa-f]{2}`)
	// The start of a tag, and what follows its name, as in "<x:password type=\"plain\">".
	tag     = regexp.MustCompile(`<(?:[\pL\pN_.-]+:)?$`)
	tagEnd  = regexp.MustCompile(`^(?:\s(?:[^<>]*[^<>/])?)?>` + inside)
	nothing = regexp.MustCompile(`^<(?:/|[^<>]*/>|[^<>]*>\s*</)`) // the end of the tag, or an empty one in it
	// The name can also be the value of an attribute or a field, and its value stands in the next
	// one or in the tag: <add key="password" value="x"/>, <item name="password">x</item>.
	entry      = regexp.MustCompile(`(?i)(?:^|[^\pL\pN])(?:name|key)\\*["']?\s*[=:]\s*\\*["']$`)
	entryValue = regexp.MustCompile(`(?i)^\\*["'](?:[^<>{}]{0,200}?[\s,"'])?value\\*["']?\s*[=:]\s*\\*["']?`)
	// A tag for the name and one for the value: <key>password</key><string>x</string>.
	nameTag  = regexp.MustCompile(`(?i)<(?:key|name)>[^<>]*$`)
	valueTag = regexp.MustCompile(`(?i)^\s*</(?:key|name)>\s*<(?:string|value|data)(?:\s[^<>]*)?>\s*(?:<!\[CDATA\[\s*)?`)
	// The value first: {"value":"x","name":"password"}.
	valueAndName = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.-])value\\*["']?\s*[:=]\s*(?:"((?:[^"\\\n]|\\[^\n])+)"|'((?:[^'\\\n]|\\[^\n])+)'|` +
		// The quotes with one "\\", and in them others with three.
		`\\"((?:[^"\\\n]|(?:\\\\){1,2}[^"\\\n]|\\\\\\"|\\[^"\\\n]|\\\\\\\\)+)\\"|\\'((?:[^'\\\n]|(?:\\\\){1,2}[^'\\\n]|\\\\\\'|\\[^'\\\n]|\\\\\\\\)+)\\'|\\+"((?:[^"\\\n]|\\+[^"\\\n])+)\\+"|\\+'((?:[^'\\\n]|\\+[^'\\\n])+)\\+')` +
		`[^<>{}]{0,200}?[^\pL\pN_.-](?:name|key)\\*["']?\s*[:=]\s*\\*["']([^"'\\<>{}\n]+)\\*["']`)
	// The same with a number that has no quotes: {"value":123456,"name":"password"}.
	numberAndName = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.-])value\\*["']?\s*[:=]\s*([0-9]{4,})` +
		`[,;\s](?:[^<>{}]{0,200}?[^\pL\pN_.-])?(?:name|key)\\*["']?\s*[:=]\s*\\*["']([^"'\\<>{}\n]+)\\*["']`)
	keyword      = regexp.MustCompile(`(?i)(?:name|key)\\*["']?\s*[:=]\s*\\*["']$`) // right before the name
	onPage       = regexp.MustCompile(`(?i)<(?:a|label|legend|button|option|select|div|span|p|h[1-6]|li|t[dh]|strong|form|fieldset)\s[^<>]*$`)
	button       = regexp.MustCompile(`(?i)^[^<>{}]{0,200}?\stype\s*=\s*["']?(?:submit|button|reset|image)\b`)
	buttonBefore = regexp.MustCompile(`(?i)<[^<>]*\stype\s*=\s*["']?(?:submit|button|reset|image)\b[^<>]*$`)
	isButton     = regexp.MustCompile(`(?i)\stype\s*=\s*["']?(?:submit|button|reset|image)\b`)
	// Between a value and its name there are only other fields, when no brackets hold them together. An empty
	// line or a "-" begins the next entry. And a value that has a name in front of it belongs to that one.
	otherFields = regexp.MustCompile(`^\\*["']?` + pause + `(?:\\*["']?[\pL\pN_.-]+\\*["']?\s*[:=]\s*(?:\\*"[^"\n]*"|\\*'[^'\n]*'|\S+|[^\n]*\n)` + pause + `)*\\*["']?$`)
	nextEntry   = regexp.MustCompile(`\n[ \t]*(?:-[ \t]|\r?\n)`)
	ownName     = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.-])(?:name|key)\\*["']?\s*[:=][^\n]*(?:\r?\n[^\n]*)?$`)
	entryTag    = regexp.MustCompile(`^["'](?:[^<>]{0,200}[^<>/])?>` + inside)
	spaces      = regexp.MustCompile(`^\s+`)
	scheme      = regexp.MustCompile(`(?i)^(?:bearer|token|basic|digest|apikey)\s+`)
	// Values that are no secrets.
	harmless    = regexp.MustCompile(`(?i)^(?:yes|no|none|null|true|false|on|off|enabled?|disabled?|required|optional|expired|unknown|not set)?$`)
	numbers     = regexp.MustCompile(`^[0-9]{3,12}(?:$|[^\pL\pN])`)
	routes      = regexp.MustCompile(`^[0-9]{1,5}:[0-9]{1,5}$`) // a community of BGP
	fingerprint = regexp.MustCompile(`(?i)^(?:sha-?[0-9]|[0-9a-f]{2}:)`)
	serial      = regexp.MustCompile(`^FTK[A-Z0-9]{8,16}$`) // of a FortiToken
)

// A colon stands before a value, as in "admin-password: x", and also behind the name of a thing:
// "Policy secret-server: allows web", "https://vault-secrets:8443". So before a colon a name
// counts for sure only when it ends like the name of a field.
var (
	fieldEnd = regexp.MustCompile(`(?:passwor[dt]e?s?|passwds?|passphrases?|passcodes?|kennwort|secrets?|psks?|pwds?)$`)
	// These are the end of a field when another word stands before them.
	fieldEnds = regexp.MustCompile(`(?:tokens?|credentials?|community|authorization|cookies?|keymaterial|keys?)$`)
	fieldWord = regexp.MustCompile(`^(?:pass|pw|creds?)$`)
	which     = regexp.MustCompile(`^(?:[0-9]+|old|new|current|plain|text|cleartext|hash|hashed|enc|encrypted|value|hex|base64|confirm|confirmation|again|repeat|backup|primary|secondary)$`)

	hostStart = regexp.MustCompile(`//(?:[^\s/?#]*@)?$`) // an address up to the name of the computer
	pathStart = regexp.MustCompile(`^["'(]*[~.]*/`)      // a file
	hasPort   = regexp.MustCompile(`^:[0-9]{1,5}(?:$|[^\pL\pN@])`)
	dialed    = regexp.MustCompile(`^(?:tcp|udp)[46]?$|^lookup$`) // as Go's own errors name a computer
	thing     = regexp.MustCompile(`(?i)^(?:policy|rule|interface|zone|fortigate|directory)$`)
)

// endsLikeField reports whether these words are the name of a field, such as "wifi password 2",
// and not of a thing, such as "password manager".
func endsLikeField(parts []string) bool {
	for len(parts) > 1 && which.MatchString(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return false
	}
	last := strings.TrimRight(parts[len(parts)-1], "0123456789")
	return fieldEnd.MatchString(last) || len(parts) > 1 && (fieldEnds.MatchString(last) || fieldWord.MatchString(last))
}

// computerOrFile reports whether the name at s[begin:end], with a colon behind it, is that of a
// computer or a file.
func computerOrFile(s, before string, begin, end int) bool {
	if s[end] == '%' || s[end] == '&' { // the colon is written as in an address: read the rest like that, too
		front := s[max(0, begin-200):begin]
		if strings.HasSuffix(front, "%") {
			sign := len(inName.FindString(s[begin:end]))
			front, begin = front+s[begin:begin+sign], begin+sign
		}
		front, name := signs.Replace(front), s[begin:end]
		s, begin, end = front+name+signs.Replace(s[end:min(len(s), end+20)]), len(front), len(front)+len(name)
	}
	name, rest := s[begin:end], s[end:min(len(s), end+8)]
	run := s[max(0, begin-200):begin]
	run = run[strings.LastIndexFunc(run, unicode.IsSpace)+1:]
	switch {
	case hasPort.MatchString(rest) && (hostStart.MatchString(run) || run == "" && dialed.MatchString(before)):
		return true
	case strings.HasPrefix(rest, ": ") && (pathStart.MatchString(run) || run == "" && before == "lookup"):
		return true
	}
	return host(name)
}

// named returns where a secret begins that stands behind its name: "psksecret=x",
// "adminPassword: x", "<password>x", or "set password x" as firewalls write it. -1 means there
// is none, or that ctx is over.
func named(ctx context.Context, s string) int {
	before, from := "", 0
	for ctx.Err() == nil {
		at := nameInText.FindStringIndex(s[from:])
		if at == nil {
			break
		}
		begin, end := from+at[0], from+at[1]
		if value := valueOf(s, before, from, begin, end); value >= 0 {
			return value
		}
		before, from = s[begin:end], end
	}
	return -1
}

// valueOf returns where the secret begins that belongs to the name s[begin:end], or -1. before is
// the word before the name and ends at from.
func valueOf(s, before string, from, begin, end int) int {
	name, rest := s[begin:end], s[end:]
	escaped := begin > 0 && s[begin-1] == '%'
	if escaped && inName.FindString(name) == name {
		return -1 // only the sign itself. Looking behind each one takes hours when a text is full of them
	}
	if strings.HasPrefix(rest, "]") && (strings.HasSuffix(s[:end+1], RemovedByRelay) || strings.HasSuffix(s[:end+1], RemovedByServer)) {
		return -1 // the last word of a placeholder
	}
	follows := strings.TrimSpace(s[from:begin]) == "" // on the word before
	set := follows && strings.EqualFold(before, "set")
	// Most words have no value behind them, and looking at a name takes a while.
	const near = 100
	next := strings.TrimLeftFunc(rest[:min(len(rest), near)], func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`"'\`, r) })
	inTag := tag.MatchString(s[max(0, begin-60):begin]) && tagEnd.MatchString(rest)
	inEntry := begin > 0 && (s[begin-1] == '"' || s[begin-1] == '\'') && entry.MatchString(s[max(0, begin-20):begin])
	inEntry = inEntry || strings.HasPrefix(next, "<") && nameTag.MatchString(s[max(0, begin-60):begin]) && valueTag.MatchString(rest)
	if !set && !inTag && (next == "" && len(rest) <= near || next != "" && !strings.ContainsRune("=:]%[&+", rune(next[0]))) && !inEntry {
		return -1
	}
	gap, behindColon := equals.FindString(rest), ""
	isEqual, isSet := gap != "", false
	if !isEqual {
		behindColon = colon.FindString(rest)
	}
	entryGap := ""
	if inEntry {
		if entryGap = entryValue.FindString(rest); entryGap == "" {
			entryGap = cmp.Or(entryTag.FindString(rest), valueTag.FindString(rest))
		}
		// On a web page such a name also stands on what people read and click.
		if entryGap != "" && (onPage.MatchString(s[max(0, begin-60):begin]) || button.MatchString(rest) || buttonBefore.MatchString(s[max(0, begin-60):begin]) || len(words(name)) > 1 && !slices.ContainsFunc(readings(name), endsLikeField)) {
			entryGap = ""
		}
	}
	if !isEqual && !set && !inTag && behindColon == "" && entryGap == "" {
		return -1
	}
	if escaped && !Field(name) && Field(inName.ReplaceAllString(name, "")) {
		name = inName.ReplaceAllString(name, "")
	}
	// sure says that nothing but a secret stands behind this name. The other names are also
	// ordinary words: "Community: Guests".
	parts := words(name)
	sure, quoted := holds(strings.Join(parts, ""), password) || len(parts) > 1, quoteFirst.MatchString(rest)
	if behindColon != "" && (rest[0] == ':' || rest[0] == '%' || strings.HasPrefix(rest, "&#")) {
		if computerOrFile(s, before, begin, end) {
			return -1
		}
		sure = slices.ContainsFunc(readings(name), endsLikeField) && (len(parts) == 1 || !follows || !thing.MatchString(before))
	}
	if !Field(name) {
		if !follows || !codeWords.MatchString(before+" "+name) && (!firstWord.MatchString(before) || !secondWord.MatchString(name)) {
			return -1
		}
		sure = false
	}
	sure = sure || follows && sureWords.MatchString(before+" "+name)
	switch {
	case isEqual:
		sure = true
	case behindColon != "":
		quoted = quoted || inMark.MatchString(behindColon)
		gap, sure = behindColon, sure || quoted
	case entryGap != "":
		gap, sure = entryGap, true
	case inTag:
		gap, sure = tagEnd.FindString(rest), true
	case set:
		gap, isSet = spaces.FindString(rest), true
	}
	if gap == "" {
		return -1
	}
	// A quote that is written as in HTML or in an address stands around data, and not in a sentence.
	writtenAs := writtenQuote.FindString(gap)
	written := writtenAs != ""
	sure = sure || written
	value := rest[len(gap):]
	if value == "" || value[0] == '<' && strings.HasSuffix(strings.TrimSpace(gap), ">") && (!inTag || nothing.MatchString(value)) || strings.HasPrefix(value, "]]>") || strings.HasPrefix(value, RemovedByRelay) || strings.HasPrefix(value, RemovedByServer) {
		return -1
	}
	const enough = 300 // no ordinary word is that long
	line, _, _ := strings.Cut(value[:min(len(value), enough)], "\n")
	word := firstOf(line)
	pin := len(parts) > 0 && parts[len(parts)-1] == "pin"
	// "adminPin=x" holds one, "PIN pad" and "Pin: SHA256:3f9a11" don't.
	isPIN := func() bool {
		return numbers.MatchString(writtenBlanks.ReplaceAllString(word, "")) || len(parts) > 1 && isEqual || (quoted || written) && !fingerprint.MatchString(word) || (len(parts) > 1 || isEqual) && mixed(word)
	}
	isCode := func() bool {
		return follows && codeWords.MatchString(before+" "+name) && capitals.MatchString(word) && !aboutIt.MatchString(word)
	}
	if written {
		inQuotes, after, closed := strings.Cut(value[:min(len(value), enough)], writtenAs)
		inQuotes = strings.TrimSpace(inQuotes)
		switch nothing := harmless.MatchString(inQuotes); {
		case closed && nothing && afterQuote.MatchString(after):
			return -1
		case !nothing && letter.MatchString(inQuotes): // everything in the quotes is the value, also when they never close
			line, word = inQuotes, inQuotes
		}
	}
	alone := len(strings.TrimSpace(line)) <= len(word)+2 // but for quotes
	switch {
	case harmless.MatchString(word) && (alone || !isSet) || harmless.MatchString(strings.Trim(strings.TrimSpace(line), `"'.,;`)):
		return -1
	case pin && !isPIN(), strings.HasSuffix(strings.ToLower(name), "community") && routes.MatchString(word), serial.MatchString(word) && holds(strings.Join(parts, ""), others[:1]):
		return -1
	case isSet && !quotedValue(line) && (!alone || about.MatchString(strings.ToLower(word))) && !mixed(word):
		return -1
	case !isSet && !sure && !pin && !isCode() && !mixed(firstOf(scheme.ReplaceAllString(line, ""))) && (!alone || len(word) < 20):
		return -1
	}
	return end + len(gap)
}

// valueFirst finds a secret whose name stands behind it in the same object or tag.
func valueFirst(text string) [][2]int {
	return joined(append(inFront(valueAndName, text), inFront(numberAndName, text)...))
}

// inFront finds the values that stand in front of their name.
func inFront(names *regexp.Regexp, text string) (found [][2]int) {
	const near = 200
	// The search goes on right behind each value, because the next entry can begin before the name that this
	// one was compared with.
	for next := 0; ; {
		m := names.FindStringSubmatchIndex(text[next:])
		if m == nil {
			return found
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += next
			}
		}
		var from, to int
		for i := 2; i < len(m)-2; i += 2 {
			if m[i] >= 0 {
				from, to = m[i], m[i+1]
			}
		}
		next = to
		// In a tag, the name of a button is only what people click.
		before, after := text[max(0, m[0]-near):m[0]+1], text[m[1]:min(len(text), m[1]+near)]
		between := text[to:m[len(m)-2]]
		between = between[:keyword.FindStringIndex(between)[0]]
		switch at := opened(before); {
		case at >= 0 && before[at] == '<':
			after, _, _ = strings.Cut(after, ">")
			if isButton.MatchString(before[at:] + " " + between + " " + after) {
				continue
			}
		case at < 0:
			own := before[strings.LastIndexAny(before, "<>{}")+1:]
			if entries := nextEntry.FindAllStringIndex(own, -1); len(entries) > 0 {
				own = own[entries[len(entries)-1][1]:]
			}
			if nextEntry.MatchString(between) || !otherFields.MatchString(between) || ownName.MatchString(own) {
				continue
			}
		}
		name, value := text[m[len(m)-2]:m[len(m)-1]], text[from:to]
		if strings.HasSuffix(strings.ToLower(name), "community") && routes.MatchString(value) {
			continue
		}
		if (len(words(name)) == 1 || slices.ContainsFunc(readings(name), endsLikeField)) && Field(name) && !harmless.MatchString(value) && !strings.HasPrefix(value, RemovedByRelay) && !strings.HasPrefix(value, RemovedByServer) {
			found = append(found, [2]int{from, to})
		}
	}
}

// opened returns where the tag or the object begins that is still open at the end of s, or -1.
func opened(s string) int {
	closed := 0
	for at := len(s) - 1; at >= 0; at-- {
		switch s[at] {
		case '<':
			return at
		case '>':
			return -1
		case '}':
			closed++
		case '{':
			if closed--; closed < 0 {
				return at
			}
		}
	}
	return -1
}

// host reports whether a name with a secret's word in it is the name of a computer or a file, such
// as "secrets.example.com". In "client.secret" the secret stands at the end.
func host(name string) bool {
	name = strings.TrimRight(name, ".")
	last := strings.LastIndexByte(name, '.')
	return last > 0 && !Field(name[last+1:])
}

func quotedValue(s string) bool { return s != "" && (s[0] == '"' || s[0] == '\'') }

// firstOf is the first word of a value, without the quotes and signs around it.
func firstOf(s string) string {
	s = strings.TrimSpace(s)
	if end := strings.IndexFunc(s, unicode.IsSpace); end >= 0 {
		s = s[:end]
	}
	return strings.Trim(s, `"',;)}]\`)
}

// mixed reports whether a word is not an ordinary one: it holds a digit, or a machine made it.
func mixed(w string) bool {
	return len(w) >= 6 && strings.ContainsFunc(w, unicode.IsDigit) || random(w, 20)
}

// In reports whether a text holds a secret.
func In(text string) bool {
	found, _ := InContext(context.Background(), text)
	return found
}

// InContext is In for long texts. When ctx is over before the whole text was looked at, it returns
// its error, and nobody knows whether the text holds a secret.
func InContext(ctx context.Context, text string) (bool, error) {
	if named(ctx, text) >= 0 {
		return true, nil
	}
	lower := strings.ToLower(text)
	for _, f := range allForms {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if f.possible(text, lower) && len(f.find(text)) > 0 {
			return true, nil
		}
	}
	return false, ctx.Err()
}

// Hide puts a placeholder in the place of each secret in a text. After a name like "password="
// everything goes, because nobody can tell where a password ends.
func Hide(text, placeholder string) string {
	rest := ""
	if at := named(context.Background(), text); at >= 0 {
		text, rest = text[:at], placeholder
	}
	// All look at the same text. A placeholder of one would hide from another where a command begins.
	var found [][2]int
	lower := strings.ToLower(text)
	for _, f := range allForms {
		if f.possible(text, lower) {
			found = append(found, f.find(text)...)
		}
	}
	var out strings.Builder
	from := 0
	for _, at := range joined(found) {
		out.WriteString(text[from:at[0]] + placeholder)
		from = at[1]
	}
	return out.String() + text[from:] + rest
}
