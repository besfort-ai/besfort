// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package apidevices

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	longestPath = 500
	wholeWords  = "get|show|read|list|all|full|whole|complete|entire|current|active|running|startup|saved|dump|raw|text|json|xml|view|everything"
)

var (
	pathForm  = regexp.MustCompile(`^(?:/[A-Za-z0-9._~:@$,;=+-]*)+$`)
	queryForm = regexp.MustCompile(`^(?:[A-Za-z0-9._~:@$,;=+*()/?&\[\]-]|%[0-9A-Fa-f]{2})*$`)
	letterRE  = regexp.MustCompile(`[A-Za-z]+`)
	// wholeRE and moreRE are for the last part of a path, in small letters and without anything else.
	wholeRE = regexp.MustCompile(`^(` + wholeWords + `)*((config|configs|configuration|conf|cfg)(` + wholeWords + `)*|techsupport)$`)
	moreRE  = regexp.MustCompile(`^(` + wholeWords + `)+$`)
	fileRE  = regexp.MustCompile(`(?i)\.(cfg|conf)$`)
	// otherRE is the address of something else.
	otherRE = regexp.MustCompile(`(?i)[a-z]:/|[?&;][^=&;]*(url|uri|callback|redirect|webhook)[^=&;]*=`)
	// notOther are words that only have the letters of one of these names in them.
	notOther = regexp.MustCompile(`(?i)security|during|hourly`)
	// switchRE is something that is switched, written in one word.
	switchRE = regexp.MustCompile(`^(light|led|relay|port|poe|lamp|plug|outlet|socket|fan|heater|pump|valve|alarm|gpio)on$`)
)

// These words mean that a request does something, or that the answer holds a key or everything at once. No list of words can
// prove that a request only reads: what protects the device is a key that can only read, and the guide says so.
var (
	anywhere = []string{"reboot", "restart", "reset", "shutdown", "poweroff", "poweron", "powercycle", "delete", "remove", "erase", "wipe", "factory", "passw", "passphrase", "secret",
		"credential", "privatekey", "apikey", "download", "backup", "export", "firmwareupgrade", "logout",
		"powerdown", "turnoff", "turnon", "setstate", "switchoff", "switchon", "coldstart", "warmstart", "keygen", "sharedkey", "community", "runningconfig", "startupconfig", "fullconfig"}
	alone = []string{"boot", "reload", "halt", "stop", "start", "kill", "save", "write", "set", "put", "post", "patch", "add", "create", "update", "upgrade", "apply", "commit", "install",
		"uninstall", "enable", "disable", "clear", "flush", "purge", "format", "exec", "execute", "run", "cmd", "command", "action", "restore", "import", "upload", "rollback", "revert", "unlock",
		"token", "tokens", "psk", "login", "signin", "dump", "off", "on", "toggle", "trigger", "send", "test", "del", "rm", "edit", "modify", "change", "rename", "move", "copy", "sync",
		"open", "close", "lock", "activate", "deactivate", "arm", "disarm", "connect", "disconnect", "register", "scan", "rescan", "cancel", "terminate", "wake", "init", "insert", "replace", "renew", "eject",
		"turn", "cmnd", "key", "keys", "psks", "shadow", "otp", "suspend", "resume", "pause", "mount", "unmount", "ack", "block", "unblock", "pair", "unpair", "identify", "blink",
		"beep", "clone", "snapshot", "wakeonlan", "wol", "logon",
		"kick", "deauth", "ban", "bounce", "approve", "grant", "sshkey", "sshkeys", "wpakey", "privkey", "private", "keytab", "pwd", "totp", "jwt", "cred", "creds", "ovpn"}
	// begins are words with another one right behind, such as startvm. Those in harmless are names.
	begins = []string{"set", "start", "stop", "kill", "add", "del", "clear", "run", "create", "update", "upgrade", "write", "save", "apply", "enable", "disable", "unlock", "open", "toggle",
		"trigger", "install", "exec", "send", "change"}
	harmless = regexp.MustCompile(`^(settings?|settled?|setup|sets|setpoints?|start(ed|ing|s|up|time|date|upstatus)|stop(ped|s|bits|time)|killed|addr(s|grps?|ess|esses|essbooks?|essgroups?|essobjects?)?|addons?|added|additions?|additional|delay(s|ed)?|deltas?|deliver(y|ed|ies)|delegat(ed|ions?)|delimiters?|dell|clear(ance|ed|pass)|run(s|ning|time)s?|(cut|hand|back|trade|run|drop)offs?|(creat|updat|enabl|disabl|sav|chang|toggl)(es|ed)|creat(or|ion)|(upgrad)(es|ed)|writ(es|ten|able)|appl(ied|ies)|unlocked|open(ed|s|api|vpn|ings?)|trigger(s|ed)|install(s|ed)|execut(ed|ions?)|sen[dt]s?|sender|savings?|changelogs?)$`)
	// states are words that only sound like one of the others when somebody writes a part of them in capital letters.
	states = []string{"online", "offline"}

	// These only say in which form the answer comes, and from which entry on.
	form = regexp.MustCompile(`([?&])format=(json|JSON)(&|$)`)
	from = regexp.MustCompile(`([?&])start=[0-9-]+(&|$)`)
)

// parse checks what the assistant wants to read. The answer is a path with its query, and nothing that leads to another host.
func parse(text string) (*url.URL, error) {
	path, query, _ := strings.Cut(text, "?")
	switch {
	case len(text) > longestPath:
		return nil, fmt.Errorf("path is longer than %d characters", longestPath)
	case !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//"):
		return nil, errors.New("path must begin with one slash, such as /api/v1/status, without the address of the device")
	case !pathForm.MatchString(path) || !queryForm.MatchString(query):
		return nil, errors.New("path has a character that the relay doesn't send. Percent signs work only behind the question mark")
	case slices.ContainsFunc(strings.Split(path, "/"), func(part string) bool {
		pieces := strings.Split(part, ";")
		return slices.Contains(pieces, ".") || slices.Contains(pieces, "..")
	}):
		return nil, errors.New("path must not have . or .. as one of its parts")
	}
	plain, err := url.QueryUnescape(query)
	if err != nil || strings.ContainsFunc(plain, func(r rune) bool { return r == '%' || r > '~' || unicode.IsControl(r) }) {
		return nil, errors.New("path has something behind the question mark that the relay doesn't send")
	}
	if strings.Contains(plain, "//") || strings.Contains(plain, "..") || otherRE.MatchString(notOther.ReplaceAllString(path+"?"+plain, "x")) {
		return nil, errors.New("path has another address or another place in it. The relay reads only this device, and sent nothing")
	}
	if whole(path) {
		return nil, errors.New("path asks for the whole configuration, and that can hold keys. The relay sent nothing. Ask for a part of it")
	}
	if word := does(path + "?" + plain); word != "" {
		return nil, fmt.Errorf("path has %q in it. The relay only reads, and asks for no keys. It sent nothing", word)
	}
	return &url.URL{Path: path, RawQuery: query}, nil
}

// whole says whether the last part of a path means the whole configuration, such as /config.json or /config/all. /config/ports
// is only a piece of it.
func whole(path string) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	letters := func(text string) string {
		return strings.Map(func(r rune) rune {
			if r = unicode.ToLower(r); r >= 'a' && r <= 'z' {
				return r
			}
			return -1
		}, text)
	}
	// Whatever stands behind such a sign, or behind the first dot, only says more about the word before it.
	pieces := func(part string) (all []string) {
		for _, piece := range strings.FieldsFunc(part, func(r rune) bool { return strings.ContainsRune(";,@+:=~$", r) }) {
			name, _, _ := strings.Cut(strings.TrimLeft(piece, "."), ".")
			all = append(all, letters(name))
		}
		return all
	}
	for i := len(parts) - 1; i >= 0; i-- {
		words := pieces(parts[i])
		if fileRE.MatchString(parts[i]) || slices.ContainsFunc(words, wholeRE.MatchString) {
			return true
		}
		if len(words) > 0 && parts[i][0] != ';' && !slices.ContainsFunc(words, func(w string) bool { return w == "" || moreRE.MatchString(w) }) {
			return false // a piece of something
		}
	}
	return false
}

// does returns the first word that says that a request does more than read, or nothing.
func does(text string) string {
	text = from.ReplaceAllString(form.ReplaceAllString(text, "$1$3"), "$1$2")
	letters := strings.Map(func(r rune) rune {
		if r = unicode.ToLower(r); r >= 'a' && r <= 'z' {
			return r
		}
		if r == '/' || r == '?' || r == '&' || r == '=' {
			return '/' // a word doesn't go over the end of a part
		}
		return -1
	}, text)
	for _, word := range anywhere {
		if strings.Contains(letters, word) {
			return word
		}
	}
	for _, run := range letterRE.FindAllString(text, -1) {
		if slices.Contains(states, strings.ToLower(run)) {
			continue
		}
		for _, word := range words(run) {
			if word = strings.ToLower(word); slices.Contains(alone, word) || switchRE.MatchString(word) {
				return word
			}
			if !harmless.MatchString(word) && (strings.HasSuffix(word, "off") || slices.ContainsFunc(begins, func(b string) bool { return strings.HasPrefix(word, b) })) {
				return word
			}
		}
	}
	return ""
}

// words are the words in letters without anything between them. In VMStop, the last capital letter before a small one
// begins a new word. In STOPnow and VMstop it doesn't, so the capital letters count as a word, too, and the small ones behind them.
func words(run string) (all []string) {
	capital := func(i int) bool { return run[i] < 'a' }
	from := 0
	for i := 1; i < len(run); i++ {
		switch {
		case capital(i) && !capital(i-1), capital(i) && i+1 < len(run) && !capital(i+1):
			all, from = append(all, run[from:i]), i
		case !capital(i) && capital(i-1) && i-from > 1:
			all = append(all, run[from:i])
		}
	}
	all = append(all, run[from:])
	for i := 0; i < len(run); { // each group of capital letters as a whole
		end := i
		for end < len(run) && capital(end) {
			end++
		}
		if end > i {
			all = append(all, run[i:end])
		}
		if end > i+1 {
			small := end
			for small < len(run) && !capital(small) {
				small++
			}
			all = append(all, run[end:small])
		}
		i = end + 1
	}
	return all
}
