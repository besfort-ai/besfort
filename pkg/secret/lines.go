// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Switches and routers write a secret behind its name without a sign between them:
// "username admin secret 5 $1$...". Such a line looks much like a sentence about passwords, and sentences have
// to stay readable. So these rules also look at where the line begins and ends, and at the value itself. A
// prompt, a line number, the sign of a diff, a quote or "no" can stand in front of a command.

const (
	gap = `[ \t]+`
	// What stands between two quotes that both have a "\" before them, also a quote with three.
	escaped = `(?:[^"\\\n]|\\+[^"\\\n]|\\\\\\")+`
	// In quotes it can hold blanks and quotes with a "\" before them, and the last quote can be missing.
	value = `("(?:[^"\\\n]|\\[^\n])+"?|'[^'\n]+'?|\\+"` + escaped + `(?:\\+")?|\S+)`
	// The same, but a quote always ends it and has to be there. Then a "\" at the end of a folder on Windows
	// doesn't take what follows into the quotes.
	strict = `("[^"\n]+"|'[^'\n]+'|\S+)`
	// In these and in the commands below, a space stands for a gap.
	kind = `(?:(?:[0-9]|encrypted) )?` // how the value is stored
	algo = `(?:md5|sha[0-9-]*(?: [0-9]{3})?|hmac-\S+|cmac-\S+)`
	// Where OSPF has its keys.
	ospf  = `(?:ip )?ospf (?:[0-9]+ )?|area \S+ virtual-link \S+ (?:(?:` + times + `|authentication(?: (?:message-digest|null))?) )*`
	times = `(?:hello-interval|dead-interval|retransmit-interval|transmit-delay|ttl-security hops) [0-9]+`
	// What follows the key of a RADIUS server.
	radius = `[a-z-]+ [0-9]+|authentication|accounting|dot1x`
	// What a trap is about.
	traps = `aaa_?server|alarms?|all|bgp|config|config-copy|cpu|critical|debug|eigrp|entity|envmon|errdisable|flash|frame-relay|hsrp|ipsec|isakmp|isis|license|mac-notification|memory|not-info|none|ospf|pim|port-security|snmp|storm-control|stpx|syslog|trap-level|tty|vlan-membership|vtp`
)

var lines = []form{
	// $1$, $5$, $6$, $8$, $9$, $2y$ and others: a hash, or a value that Juniper can turn back.
	{[]string{"$"}, false, like(`()(\$(?:[0-9]{1,2}|2[abxy]|y|gy|apr1|argon2(?:id?|d))\$[^\s"'<>]{5,}[^\s"'<>,;)])`, nil)},
	{[]string{"password", "passwd", "secret", "key", "ascii", "hex"}, true, stored},
	{[]string{"username"}, true, line(`username `+value+` (?:(?:privilege|role|group|view|algorithm-type) \S+ )*(?:password|secret) `+kind, `role|privilege|group|(?:nt-)?encrypted|mschap|pbkdf2`)},
	{[]string{"user"}, true, line(`(?:local-)?user `+value+` (?:(?:group|class) \S+ )?password `+stores, ``)},
	{[]string{"login user"}, true, line(`set system login user `+value+` (?:class \S+ )?authentication (?:encrypted-password|plaintext-password|plain-text-password-value) `, ``)},
	{[]string{"root-authentication"}, true, careful(`set system root-authentication (?:encrypted-password|plain-text-password-value) `, ``)},
	{[]string{"password"}, true, line(`password (?:manager|operator) (?:user-name `+value+` )?`+stores, ``)},
	{[]string{"password"}, true, careful(`(?:super|set authentication) password (?:(?:level|role) \S+ )?`+stores, ``)},
	{[]string{"password"}, true, inPlace(`password simple `)},
	{[]string{"password"}, true, line(`password `+stores, never)},
	{[]string{"snmp-server"}, true, line(`snmp-server community `+kind, `(?i:ro|rw)|view|group|ipv6|use-acl|vrf|operator|manager|[0-9]+`, oneWord)},
	{[]string{"snmp"}, true, line(`(?:set (?:service )?snmp community|snmp-agent community(?: (?:read|write))?) (?:(?:cipher|simple) )?`, `acl|alias|authorization|clients?|group|mib-view|network|user-role|view`)},
	{[]string{"usm-user"}, true, careful(`snmp-agent usm-user [^\n]*?authentication-mode `+algo+` (?:(?:cipher|simple) )?`, `acl|privacy-mode`)},
	{[]string{"usm-user"}, true, careful(`snmp-agent usm-user [^\n]*?privacy-mode \S+ (?:(?:cipher|simple) )?`, `acl`)},
	{[]string{"set service snmp"}, true, careful(`set service snmp v3 user \S+ (?:auth|privacy) (?:plaintext|encrypted)-(?:password|key) `, ``)},
	{[]string{"snmp-server"}, true, line(`snmp-server host \S+ (?:(?:traps|informs|vrf \S+) )*(?:version (?:1|2c|3 (?:no)?auth|3 priv) )?`, `udp-port|`+traps)},
	{[]string{"snmp-server"}, true, line(`snmp-server host [^\n]*?community `+kind, `version|udp-port|`+traps)},
	{[]string{"snmp-server"}, true, line(`snmp-server user [^\n]*?auth `+algo+` `+kind, `priv|access|localizedkey`)},
	{[]string{"snmp-server"}, true, line(`snmp-server user [^\n]*?priv (?:(?:3?des|aes)(?:-?[0-9]+)? (?:[0-9]{3} )?)?`, `access|localizedkey`)},
	{[]string{"isakmp"}, true, line(`(?:crypto )?isakmp key `+kind, `address|hostname`)},
	{[]string{"pre-shared-"}, true, line(`(?:ikev[12] |set (?:vpn|security) [^\n]*?)?(?:(?:local|remote)-authentication )?pre-shared-(?:key|secret) (?:(?:local|remote|ascii-text|hexadecimal) |(?:address|hostname) \S+ (?:\S+ )?key )?`+kind, ``)},
	{[]string{"set vpn"}, true, careful(`set vpn (?:ipsec authentication psk \S+ secret|l2tp [^\n]*?username \S+ password) `, ``)},
	{[]string{"set protocols"}, true, careful(`set protocols [^\n]*?authentication-key `, ``)},
	{[]string{"set system"}, true, careful(`set system (?:radius-server|tacplus-server|login (?:radius|tacacs) server) \S+ (?:port [0-9]+ )?(?:secret|key) `, ``)},
	{[]string{"radius-server", "tacacs-server"}, true, line(`(?:radius|tacacs)-server (?:(?:host \S+(?: [0-9]\S*)?|[a-z-]+ [0-9]+|single-connection|non-standard) )*key `+kind, radius)},
	{[]string{"radius-server", "tacacs-server"}, true, careful(`(?:radius|tacacs)-server (?:(?:host \S+(?: [0-9]\S*)?|[a-z-]+ [0-9]+|single-connection|non-standard) )*key `+stores, radius)},
	{[]string{"-key"}, true, line(`(?:`+ospf+`|ntp )?(?:message-digest|authentication)-key [0-9]+ `+algo+` `+kind, `[0-9]+|`+times)},
	{[]string{"-key"}, true, line(`(?:`+ospf+`)authentication-key `+kind, times)},
	{[]string{"isis", "-password"}, true, line(`(?:isis |area-|domain-)password `+kind, `level-[12]|authenticate`)},
	{[]string{"isis"}, true, line(`isis authentication key `+kind, `level-[12]`)},
	{[]string{"glbp"}, true, careful(`glbp [0-9]+ authentication (?:text |md5 key-string )?`+kind, `timeout [0-9]+`)},
	{[]string{"nhrp", "vrrp", "standby"}, true, line(`(?:ip nhrp|(?:vrrp|standby) [0-9]+) authentication (?:text |md5 key-string )?`+kind, `timeout [0-9]+`)},
	{[]string{"standby"}, true, inPlace(`standby authentication (?:text |md5 key-string )?`+kind, `timeout [0-9]+`)},
	{[]string{"key-string"}, true, line(`key-string `+kind, ``)},
	{[]string{"neighbor", "ppp"}, true, line(`(?:neighbor \S+|ppp (?:chap|pap)(?: sent-username \S+)?) password `+kind, ``)},
	{[]string{"enable"}, true, line(`enable (?:password|secret) (?:level [0-9]+ )?`+kind, never)},
	{[]string{"enable"}, true, line(`enable (?:algorithm-type \S+ secret|(?:password|secret) (?:level [0-9]+(?: [0-9])?|[0-9])) `, ``)},
	{[]string{"encrypted"}, true, like(`(?i)((?:^|[^\pL\pN_.-])(?:password|passwd)[ \t]+)(\S+)[ \t]+encrypted`, func(s string) bool { return random(s, 16) })},
	{[]string{"password"}, false, ofLine},
	{[]string{"curl"}, true, curlUser},
	// A command: "--password x". The word behind it can also be about it.
	{[]string{"--"}, false, option},
	{[]string{"pin"}, true, like(`(?i)((?:token|admin)`+gap+`pin`+gap+`)([0-9]{4,12})(?:$|[^0-9a-z])`, nil)},
}

const (
	// never is for commands that look the same in a sentence, such as "enable password rotation".
	never = "\n"
	// oneWord is any single word at the end of a line, such as the name of an access list.
	oneWord = `\S+[ \t]*(?:$|[\r\n])`
	// stores is how other makers say that a password follows, and how it is stored.
	stores = `(?:(?:irreversible-)?cipher|simple|hash|plaintext|ciphertext|sha1|sha256|bcrypt) `
)

// A sentence about a user or a secret goes on with one of these words, in English and in German. The
// first are never the name of a user.
const little = `an?|and|are|as|at|by|can|for|from|has|if|in|is|must|not|of|on|only|or|plus|should|that|the|to|was|were|when|which|will|with|without` +
	`|aus|nicht|oder|und`

var (
	noUser  = regexp.MustCompile(`(?i)^(?:` + little + `)$`)
	aboutIt = regexp.MustCompile(`(?i)^(?:` + little + `|community|configuration|configured|does|exchange|failed|failure|key|lifetime|mismatch|missing|names?|policy|port|protected|protection|required|rotation|settings?|strings?|traps|unreachable|version|wrong` +
		`|changed|down|expired|forgotten|incorrect|invalid|lost|offline|rejected|refused|removed|reset|rotated|unknown|updated|used` +
		`|abgelaufen|entfernt|erreichbar|falsch|fehlt|fehlerhaft|geändert|gesperrt|unbekannt|ungültig|vergessen)$`)
	aboutMore = regexp.MustCompile(`(?i)^(?:algorithm|check|detected|disabled|enabled|enough|errors?|format|length|method|now|rollover|strength|suite|type)$`)
)

var (
	// The signs ":" and "=" as in an address can stand before a placeholder.
	placed = regexp.MustCompile(`^["']?(?:%(?:25)*3[AaDd])?["']?$`)
)

// valueAt cuts a value to what belongs to it, and reports whether it is still there.
func valueAt(text string, from, to int) (string, bool) {
	for _, p := range []string{RemovedByRelay, RemovedByServer} {
		if at := strings.Index(text[from:min(len(text), to+len(p))], p); at >= 0 && placed.MatchString(text[from:from+at]) {
			return "", false
		}
	}
	v := text[from:to]
	if !quotedValue(strings.TrimLeft(v, `\`)) {
		v = strings.TrimRight(v, `"',;)}]`)
	}
	return v, v != ""
}

func unusual(v string) bool { return quotedValue(strings.TrimLeft(v, `\`)) || mixed(firstOf(v)) }

// address reports whether a value is the address of a computer, a network or a network card.
func address(v string) bool {
	ip, err := netip.ParseAddr(networkSize.ReplaceAllString(v, ""))
	return err == nil && ip.Zone() == "" || cardAddress.MatchString(v)
}

var (
	networkSize = regexp.MustCompile(`/[0-9]{1,3}$`)
	cardAddress = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$`)
)

// front is what can stand before a command in its line: a number, a quote, the sign of a diff, a prompt
// such as "sw1(config)#", and words that belong to every command. The line can also be a text in quotes.
var front = regexp.MustCompile(`(?i)(^|[\r\n"'])[ \t]*(?:[0-9]{1,6}(?:[:|]|\.?[ \t])[ \t]*)?(?:[+<>-][ \t]*)?(?:(?:[\pL\pN_.@:/()~-]{1,80}(?: \([\pL\pN_./:-]{1,40}\))?[#>$]|\[\*?[\pL\pN_.@:/()~-]{1,80}\])[ \t]*)?(?:(?:no|do|default)[ \t]+)*$`)

// startsLine reports whether a command begins here, and not a sentence. quote is the one that the line is in.
func startsLine(text string, at int) (quote string, ok bool) {
	const deep = 120
	before := text[max(0, at-deep):at]
	if at > deep {
		before = "\x00" + before // so that "^" is not the place where it was cut
	}
	m := front.FindStringSubmatch(before)
	if m == nil {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
}

// oneCase reports whether a command begins in lower case or is all in capital letters. A sentence begins
// with one capital letter, or with a short name such as "RADIUS-Server".
func oneCase(command string) bool {
	word := command[:strings.IndexAny(command, " \t")]
	return !strings.ContainsFunc(word, unicode.IsUpper) || !strings.ContainsFunc(command, unicode.IsLower)
}

// inQuotes returns how long a value is up to where the text ends that its line is in, as in
// ["enable secret x","ip routing"]. A password can hold such signs, too. So another entry or the end has to
// follow, and not more "\" may stand before the quote than before the first one.
func inQuotes(text string, from, to int, quote string, slashes int) int {
	if quotedValue(text[from:to]) {
		return to
	}
	for at := from; at < to; at++ {
		if text[at:at+1] != quote {
			continue
		}
		if n := slashesBefore(text[from:at]); n <= slashes && textEnds.MatchString(text[at+1:min(len(text), at+40)]) {
			return at - n
		}
	}
	// An even number of "\" is a "\" of the password.
	if n := slashesBefore(text[from:to]); n%2 == 1 && (strings.HasPrefix(text[to:], `"`) || strings.HasPrefix(text[to:], "'")) {
		return to - n
	}
	return to
}

// textEnds is what follows the last quote of a text in a list or an object.
var textEnds = regexp.MustCompile(`^(?:,\s*(?:\\*["'{\[]|(?:-?[0-9]+|true|false|null)\s*[,\]}]|$)|(?:\s*[\]}])+(?:[\s,);"'\\]|[.:](?:\s|$)))`)

func slashesBefore(s string) int { return len(s) - len(strings.TrimRight(s, `\`)) }

// line finds the value behind a command. More are the words that can follow it, and last what else can.
func line(command, more string, last ...string) func(string) [][2]int {
	return find(command, more, func(string) judge { return func(int, string) bool { return true } }, last...)
}

// careful is a line whose value can also be one of the words in aboutMore, and then it is no secret.
func careful(command, more string) func(string) [][2]int {
	return find(command, more, func(string) judge { return func(_ int, v string) bool { return !aboutMore.MatchString(v) } })
}

// inPlace is for a line that can also be the name of a rule. It looks at the settings around the line, and at
// the prompt that a switch shows there.
func inPlace(command string, more ...string) func(string) [][2]int {
	return find(command, strings.Join(more, "|"), func(text string) judge {
		blocks := settings.FindAllStringIndex(text, -1)
		return func(at int, v string) bool {
			for len(blocks) > 0 && blocks[0][1] <= at {
				blocks = blocks[1:]
			}
			const deep = 120
			if aboutMore.MatchString(v) {
				return false
			}
			before := text[max(0, at-deep):at]
			// In quotes, the line belongs to the settings only when they stand in quotes, too, and when it is an
			// entry of a list and not the value of a field.
			if quote, _ := startsLine(text, at); len(blocks) > 0 && blocks[0][0] < at && (quote == "" || strings.HasSuffix(quote, text[blocks[0][0]:blocks[0][0]+1]) && !valueOfField.MatchString(before)) {
				return true
			}
			return deepPrompt.MatchString(before)
		}
	})
}

var (
	settings     = regexp.MustCompile(`(?m)(?:^|["'])[ \t]*(?:interface|user-interface|line|local-user)[ \t][^\n]*\n(?:[ \t]+[^\n]*\n?)+`)
	valueOfField = regexp.MustCompile(`[\pL\pN_:=][ \t]*\\*["'][^"'\n]*$`)
	deepPrompt   = regexp.MustCompile(`(?:\(config-[\pL\pN-]{1,40}\)#|\[\*?[\pL\pN_.@:/()~-]{0,80}-(?:line|luser|ui)[\pL\pN_.@:/()~-]{0,80}\])[ \t]*(?:(?:no|do|default)[ \t]+)*$`)
)

// judge looks at the place of a command and at the value behind it. It is asked from the start of a text to
// its end.
type judge func(at int, value string) bool

// find does the work for these three.
func find(command, more string, judgeFor func(text string) judge, last ...string) func(string) [][2]int {
	re := regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.-]|(?:^|\n)[ \t]*-)(` + strings.ReplaceAll(command, " ", gap) + `)` + value)
	last = append(last, `$`, `[\r\n!]`, `\\*["'][ \t]*(?:$|[\r\n\]}),;])`)
	if more != "" {
		last = append(last, `(?i:`+strings.ReplaceAll(more, " ", gap)+`)(?:\s|$)`)
	}
	end := regexp.MustCompile(`^[ \t]*(?:` + strings.Join(last, "|") + `)`)
	return func(text string) (found [][2]int) {
		all := re.FindAllStringSubmatchIndex(text, -1)
		if all == nil {
			return nil
		}
		fits := judgeFor(text)
		for _, m := range all {
			last := len(m) - 2
			v, there := valueAt(text, m[last], m[last+1])
			if !there {
				continue
			}
			quote, command := startsLine(text, m[2])
			words, user := text[m[2]:m[3]], ""
			if last > 4 && m[4] >= 0 {
				user = text[m[4]:m[5]]
				words = text[m[2]:m[4]] + text[m[5]:m[3]]
			}
			ordinary := command && oneCase(words) && !noUser.MatchString(user)
			whole := m[last] + len(v)
			to := inQuotes(text, m[last], whole, quote, slashesBefore(text[:max(0, strings.LastIndex(text[:m[2]], quote))]))
			// When the part in the quotes is not enough, the quote can belong to the password.
			for _, to := range slices.Compact([]int{to, whole}) {
				v := text[m[last]:to]
				if v == "" || address(v) {
					break
				}
				if unusual(v) || ordinary && (more != never || strings.Trim(v, "0123456789.") == "") && end.MatchString(text[to:]) && !aboutIt.MatchString(v) && fits(m[2], v) {
					found = append(found, [2]int{m[last], to})
					break
				}
				if !fits(m[2], v) || aboutIt.MatchString(v) && !unusual(text[m[last]:whole]) { // a sentence about it, in a list
					break
				}
			}
		}
		return found
	}
}

var (
	lineBlock    = regexp.MustCompile(`(?m)^[ \t]*line[ \t]+(?:vty|con|console|aux|tty)\b[^\n]*\n(?:[ \t]+[^\n]*\n?)+`)
	linePassword = regexp.MustCompile(`(?m)^((?:[ \t]*[\pL\pN_.@:/~-]{1,80} ?(\(config-line\))[#>])?[ \t]*password[ \t]+(?:[0-9][ \t]+)?)` + value + `[ \t\r]*$`)
)

// ofLine finds "password x", which stands alone in its line. It looks at the lines around it,
// and at the prompt that a switch shows there.
func ofLine(text string) (found [][2]int) {
	blocks := lineBlock.FindAllStringIndex(text, -1)
	for _, m := range linePassword.FindAllStringSubmatchIndex(text, -1) {
		for len(blocks) > 0 && blocks[0][1] <= m[0] {
			blocks = blocks[1:]
		}
		below := len(blocks) > 0 && blocks[0][0] < m[0]
		below = below || m[4] >= 0
		if v, ok := valueAt(text, m[6], m[7]); ok && !address(v) && (unusual(v) || below && v != "?" && !aboutIt.MatchString(v)) {
			found = append(found, [2]int{m[6], m[6] + len(v)})
		}
	}
	return found
}

var (
	storedValue = eachValue(`(?i)(?:^|[^\pL\pN_.-])(?:password|passwd|secret|key|ascii|hex)` + gap + `([067])` + gap)
	turnedBack  = regexp.MustCompile(`^[01][0-9](?:[0-9A-Fa-f]{2}){2,}$`)
)

// stored finds a value behind the kind it is stored as: 0 is readable, 6 and 7 can be turned back.
// The hashes have a form of their own.
func stored(text string) (found [][2]int) {
	for _, m := range storedValue(text) {
		v, ok := valueAt(text, m[4], m[5])
		switch text[m[2]] {
		case '0':
			ok = ok && unusual(v) && !address(v)
		case '6':
			ok = ok && random(v, 20)
		case '7':
			ok = ok && turnedBack.MatchString(strings.Trim(v, `"'`))
		}
		if ok {
			found = append(found, [2]int{m[4], m[4] + len(v)})
		}
	}
	return joined(found)
}

// eachValue finds a pattern with a value behind it, once for each way to read quotes.
func eachValue(pattern string) func(string) [][]int {
	wide, short := regexp.MustCompile(pattern+value), regexp.MustCompile(pattern+strict)
	return func(text string) [][]int {
		return append(wide.FindAllStringSubmatchIndex(text, -1), short.FindAllStringSubmatchIndex(text, -1)...)
	}
}

// joined puts places in their order and makes one of those that touch.
func joined(found [][2]int) (one [][2]int) {
	slices.SortFunc(found, func(a, b [2]int) int { return cmp.Or(a[0]-b[0], a[1]-b[1]) })
	for _, at := range found {
		if last := len(one) - 1; last >= 0 && at[0] <= one[last][1] {
			one[last][1] = max(one[last][1], at[1])
		} else {
			one = append(one, at)
		}
	}
	return one
}

// inStrings also looks for lines in a text whose line ends are written as "\n". What a rule finds in the
// text as it is stays found.
func inStrings(find func(string) [][2]int) func(string) [][2]int {
	return func(text string) [][2]int {
		found := find(text)
		if !strings.Contains(text, `\n`) && !strings.Contains(text, `\r`) {
			return found
		}
		return joined(append(found, find(lineEnds.Replace(text))...))
	}
}

// lineEnds keeps every place where it is.
var lineEnds = strings.NewReplacer(`\n`, " \n", `\r`, " \r")

// variable is the name of a variable that a shell puts in, such as "$DB_PASSWORD". One with a digit can be
// a password that begins with "$".
var variable = regexp.MustCompile(`^"?\$(?:[A-Z_]+|\{[A-Z_]+\}?)"?$`)

var options = eachValue(`(?:^|[\s"'(` + "`" + `])--([\pL][\pL\pN_.-]*)` + gap)

// A quote inside a word belongs to the password, as in pass"word.
const inWord = `(?:[^\s"']|["'][^\s"',;)}\]])`

var (
	// A command goes on in the next line behind a "\", or behind a "`" or "^" after a blank.
	curl = regexp.MustCompile("(?i:\\bcurl\\b)(?:[ \\t](?:\\\\+|[`^])[ \\t]*\\r?\\n|\\\\[ \\t]*\\r?\\n[ \\t]|" + nextOption + "|[^\\n])*")
	// The command as a list of arguments, each in quotes, also with one in each line.
	curlList = regexp.MustCompile(`(?i)\bcurl(?:\.exe)?\\*["'](?:[,\[(][ \t]*\r?\n[ \t]*\\*["']|[^\n])*`)
	// Several options of one letter can stand together, as in "-sku". Those that take a value are not in the
	// list, because what follows them belongs to them.
	curlSignIn = regexp.MustCompile(`(?:\s|\n>)` + one + `[ \t]*` + signIn)
	// The option in quotes of its own.
	curlQuoted = regexp.MustCompile(`[\s,\[(]\\*["'](?:-` + letters + `|` + long + `)\\*["'](?:[ \t]*,\s*|=?[ \t]*)` + signIn)
	// The option and what it says, together in quotes.
	curlTogether = regexp.MustCompile(`[\s,\[(](?:"` + one + `[ \t]*[^":\n]*:((?:[^"\\\n]|\\[^\n])+)|\\+"` + one + `[ \t]*[^":\n]*:(` + escaped + `)|\\*'` + one + `[ \t]*[^':\n]*:([^'\n]+))`)
	// The same, with more of the password behind the second quote.
	curlBehind = regexp.MustCompile(`[\s,\[(]["']` + one + `[ \t]*[^\s:"']*:(` + inWord + `+)`)
	// The program and its arguments can stand apart: in two fields, or with other lines of a list between them.
	// Another program with an option "-u" between them means that the arguments are its own.
	curlName = regexp.MustCompile(`(?i)\bcurl\b`)
	// It stands by itself, so not in the name of a server, a user or an image, such as docker-ci:password or docker:password.
	otherProgram = regexp.MustCompile("(?i)(?:^|[\\s\"'`(\\[{,;|&=>/\\\\*])(?:docker(?:-compose)?|podman|ps|sudo)(?:\\.exe)?(?:$|[\\s\"'`)\\]},;|&<\\\\!?*>=]|[.:](?:\\s|$))")
	// A word at the end of an address is none, either.
	webAddress = regexp.MustCompile(`://[^\s"'<>;|]+`)
	// Each argument in a line of its own, as in YAML.
	curlItems = regexp.MustCompile(`\n[ \t]*-[ \t]+["']?(?:-` + letters + `|` + long + `)["']?[ \t]*\r?\n[ \t]*-[ \t]+` + signIn)
	// Where a field with all arguments begins. A field that begins with a word is about another program.
	curlField = regexp.MustCompile(`(?i:\b(?:args|arguments|command|cmd|params|parameters))\\*["']?[ \t]*[:=][ \t]*\\*["']?(?:-|https?:)`)
	// An option in such a field.
	curlInField = regexp.MustCompile(`(?:^|[\s"'=:])` + one + `[ \t]*` + signIn)
)

// argumentsNear is how far behind the name of the program its password can begin, in bytes.
const argumentsNear = 1000

const (
	// Another option at the start of a line, also in a mail that quotes it, or short ones alone in their line.
	nextOption = `\n[ \t]*(?:>[ \t]*)*["']?-(?:[#:0-46afgijklnpqsvBGIJLMNORSVZ]*(?:[\pL]["']?[ \t]|X[A-Z]+["']?(?:[ \t]|\r?(?m:$)))|-[\pL]|` + letters + `|[\pL\pN#:]{1,6}["']?[ \t]*\r?(?m:$))`
	letters    = `[#:0-46afgijklnpqsvBGIJLMNORSVZ]*[uU]`
	long       = `(?i:--user|--proxy-user)`
	one        = `(?:-` + letters + `|` + long + `[= \t])`
	// A name and the password behind it.
	signIn = `(?:` +
		`"[^":\n]*:((?:[^"\\\n]|\\[^\n])+)|\\+"[^":\n]*:(` + escaped + `)|\\*'[^':\n]*:([^'\n]+)|(?:[^\s:"']*|"[^":\n]*"|'[^':\n]*'):((?:"(?:[^"\\\n,;)}\]]|\\[^\n])(?:[^"\\\n]|\\[^\n])*"|'[^'\n,;)}\]][^'\n]*'|\\+"` + escaped + `\\+")` + inWord + `*|` + inWord + `+))`
)

// curlUser finds each password in "curl --user name:password". In quotes it goes up to the last one.
func curlUser(text string) (found [][2]int) {
	add := func(start int, m []int, ok func(at int) bool) {
		for i := 2; i < len(m); i += 2 {
			if m[i] < 0 || !ok(start+m[i]) {
				continue
			}
			if _, is := valueAt(text, start+m[i], start+m[i+1]); is {
				found = append(found, [2]int{start + m[i], start + m[i+1]})
			}
		}
	}
	look := func(command *regexp.Regexp, options ...*regexp.Regexp) {
		for _, c := range command.FindAllStringIndex(text, -1) {
			for _, option := range options {
				for _, m := range option.FindAllStringSubmatchIndex(text[c[0]:c[1]], -1) {
					add(c[0], m, func(int) bool { return true })
				}
			}
		}
	}
	look(curl, curlSignIn, curlQuoted, curlTogether, curlBehind)
	look(curlList, curlQuoted, curlTogether)

	names, others, addresses := curlName.FindAllStringIndex(text, -1), otherProgram.FindAllStringIndex(text, -1), webAddress.FindAllStringIndex(text, -1)
	others = slices.DeleteFunc(others, func(p []int) bool { // both are in order, so each address is looked at once
		for len(addresses) > 0 && addresses[0][1] <= p[0] {
			addresses = addresses[1:]
		}
		return len(addresses) > 0 && addresses[0][0] < p[0]
	})
	before := func(places [][]int, at int) int { // where the last one before a place ends, or -1
		i, _ := slices.BinarySearchFunc(places, at, func(p []int, at int) int { return cmp.Compare(p[1], at) })
		if i == 0 {
			return -1
		}
		return places[i-1][1]
	}
	near := func(at int) bool {
		name := before(names, at)
		return at-name <= argumentsNear && before(others, at) < name
	}
	for _, option := range []*regexp.Regexp{curlQuoted, curlTogether, curlItems} {
		for _, m := range option.FindAllStringSubmatchIndex(text, -1) {
			add(0, m, near)
		}
	}
	// Each line is looked at once, from its first field on. Its other fields stand in the rest of it.
	for from := 0; from < len(text); {
		m := curlField.FindStringIndex(text[from:])
		if m == nil {
			break
		}
		begin, end := from+m[1]-2, len(text) // one before the "-", because an option needs something in front of it
		if i := strings.IndexByte(text[begin+1:], '\n'); i >= 0 {
			end = begin + 1 + i
		}
		for _, m := range curlInField.FindAllStringSubmatchIndex(text[begin:end], -1) {
			add(begin, m, near)
		}
		from = end
	}
	return found
}

// option finds secrets behind the options of a command.
func option(text string) (found [][2]int) {
	for _, m := range options(text) {
		if v, ok := valueAt(text, m[4], m[5]); ok && v[0] != '-' && unusual(v) && !variable.MatchString(v) && Field(text[m[2]:m[3]]) {
			found = append(found, [2]int{m[4], m[4] + len(v)})
		}
	}
	return joined(found)
}
