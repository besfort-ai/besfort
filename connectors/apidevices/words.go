// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package apidevices

import (
	"regexp"
	"slices"
	"strings"
)

// rule groups words that mean a request does something, with the reason each group is refused.
type rule struct {
	why   string
	words []string
}

// rules list whole words that say a path does something when opened, or isn't clear. No list of words can
// prove that a request only reads: what protects the device is a key that can only read, and the guide says so.
var rules = []rule{
	{
		why:   "restarts, resets or switches power",
		words: []string{"reboot", "restart", "reset", "shutdown", "halt", "boot", "reload", "poweroff", "poweron", "powercycle", "powerdown", "coldstart", "warmstart", "wake", "wakeonlan", "wol", "turnoff", "turnon", "switchoff", "switchon", "toggle", "off", "on", "turn"},
	},
	{
		why:   "deletes, clears or formats something",
		words: []string{"delete", "del", "rm", "remove", "erase", "wipe", "factory", "clear", "flush", "purge", "format", "destroy", "drop", "truncate"},
	},
	{
		why:   "starts, stops or runs something",
		words: []string{"start", "stop", "kill", "run", "exec", "execute", "cmd", "command", "cmnd", "action", "trigger", "invoke", "launch", "suspend", "resume", "pause", "cancel", "terminate", "abort"},
	},
	{
		why:   "changes, saves or applies settings",
		words: []string{"set", "setstate", "put", "post", "patch", "write", "save", "commit", "apply", "add", "create", "edit", "modify", "change", "update", "upgrade", "install", "uninstall", "enable", "disable", "activate", "deactivate", "rename", "move", "copy", "clone", "sync", "insert", "replace", "init", "rollback", "revert", "restore", "recover", "import", "upload", "download", "export", "backup", "snapshot"},
	},
	{
		why:   "opens, locks, signs out or acts on a user or port",
		words: []string{"open", "close", "lock", "unlock", "arm", "disarm", "connect", "disconnect", "mount", "unmount", "eject", "pair", "unpair", "register", "unregister", "login", "logon", "signin", "logout", "signout", "approve", "grant", "revoke", "ban", "unban", "block", "unblock", "kick", "deauth", "bounce", "ack", "acknowledge", "send", "test", "scan", "rescan", "ping", "identify", "blink", "beep"},
	},
	{
		why:   "makes or renews a key",
		words: []string{"keygen", "renew", "rotate", "rekey", "generate", "issue"},
	},
	{
		why:   "says that something is done, or isn't clear",
		words: []string{"force", "do", "perform", "make", "fire", "submit", "push", "call"},
	},
}

// whyWord maps each word in rules to its reason.
var whyWord = func() map[string]string {
	m := map[string]string{}
	for _, r := range rules {
		for _, w := range r.words {
			m[w] = r.why
		}
	}
	return m
}()

// inOneAction are compound action words that stay refused when split by separators, such as power-down or re-boot.
var inOneAction = []string{
	"reboot", "restart", "shutdown", "poweroff", "poweron", "powercycle", "powerdown",
	"turnoff", "turnon", "switchoff", "switchon", "coldstart", "warmstart",
	"factoryreset", "firmwareupgrade", "setstate", "keygen", "logout", "signout", "wakeonlan",
}

// named are words from rules that also name an event or feature when placed with a before or after word,
// such as last-reboot-time, backup-status or test-results. Pure verbs such as set, delete, clear or run are never excused.
var named = map[string]bool{
	"reboot": true, "restart": true, "shutdown": true, "boot": true, "reload": true, "wake": true,
	"backup": true, "snapshot": true, "restore": true, "rollback": true, "sync": true,
	"import": true, "export": true, "upload": true, "download": true,
	"update": true, "upgrade": true, "install": true,
	"login": true, "logon": true, "signin": true, "logout": true, "signout": true,
	"test": true, "scan": true, "ping": true,
	"lock": true, "block": true, "ban": true, "renew": true, "rotate": true,
}

// reading are verbs that only ask for something and may stand in front of a before word.
var reading = map[string]bool{
	"get": true, "show": true, "read": true, "list": true, "view": true, "check": true,
}

// before are words that turn a following named word into a reading name, such as last-reboot-time or pending-reboot.
// They only count when no unknown verb stands in front of them.
var before = map[string]bool{
	"last": true, "latest": true, "recent": true, "previous": true, "prev": true, "next": true,
	"pending": true, "scheduled": true, "planned": true, "auto": true, "automatic": true,
	"daily": true, "weekly": true, "monthly": true, "hourly": true, "current": true, "active": true,
	"total": true, "max": true, "min": true, "avg": true, "failed": true, "successful": true,
	"completed": true, "finished": true, "old": true, "new": true, "upcoming": true, "missed": true, "skipped": true,
}

// after are metadata words that turn a preceding named word into a reading name, such as backup-status or test-results.
var after = map[string]bool{
	"time": true, "date": true, "at": true, "status": true, "history": true,
	"log": true, "logs": true, "count": true, "info": true,
	"schedule": true, "schedules": true,
	"result": true, "results": true,
	"report": true, "reports": true, "summary": true, "available": true, "required": true, "needed": true,
	"pending": true, "age": true, "expiry": true, "expires": true, "expiration": true, "version": true, "versions": true,
	"reason": true, "cause": true,
	"window": true, "interval": true, "period": true, "duration": true, "size": true, "progress": true,
	"percent": true, "detail": true, "details": true, "metric": true, "metrics": true, "stat": true, "stats": true,
}

// switchRE is something that is switched, written in one word.
var switchRE = regexp.MustCompile(`^(light|led|relay|port|poe|lamp|plug|outlet|socket|fan|heater|pump|valve|alarm|gpio)on$`)

// begins are words with another one right behind, such as startvm. Those in harmless are names.
var (
	begins = []string{"set", "start", "stop", "kill", "add", "del", "clear", "run", "create", "update", "upgrade", "write", "save", "apply", "enable", "disable", "unlock", "open", "toggle",
		"trigger", "install", "exec", "send", "change"}
	harmless = regexp.MustCompile(`^(settings?|settled?|setup|sets|setpoints?|start(ed|ing|s|up|time|date|upstatus)|stop(ped|s|bits|time)|killed|addr(s|grps?|ess|esses|essbooks?|essgroups?|essobjects?)?|addons?|added|additions?|additional|delay(s|ed)?|deltas?|deliver(y|ed|ies)|delegat(ed|ions?)|delimiters?|dell|clear(ance|ed|pass)|run(s|ning|time)s?|(cut|hand|back|trade|run|drop)offs?|(creat|updat|enabl|disabl|sav|chang|toggl)(es|ed)|creat(or|ion)|(upgrad)(es|ed)|writ(es|ten|able)|appl(ied|ies)|unlocked|open(ed|s|api|vpn|ings?)|trigger(s|ed)|install(s|ed)|execut(ed|ions?)|sen[dt]s?|sender|savings?|changelogs?|blocklists?|blocked)$`)
	// states are words that only sound like one of the others when somebody writes a part of them in capital letters.
	states = []string{"online", "offline"}
)

// inOrder returns the words of one piece in order, in small letters.
func inOrder(text string) []string {
	var out []string
	for _, run := range letterRE.FindAllString(text, -1) {
		low := strings.ToLower(run)
		if slices.Contains(states, low) {
			out = append(out, low)
			continue
		}
		for _, w := range splitCamel(run) {
			out = append(out, strings.ToLower(w))
		}
	}
	return out
}

// splitCamel splits one run of letters into words in order, such as VMStop -> [VM, Stop].
// When an all-caps group of 2+ letters is followed by lowercase (such as STOPnow or VMstop),
// both the camel split and the caps+tail words are checked via capsAction.
func splitCamel(run string) []string {
	capital := func(i int) bool { return run[i] < 'a' }
	var out []string
	from := 0
	for i := 1; i < len(run); i++ {
		switch {
		case capital(i) && !capital(i-1):
			out, from = append(out, run[from:i]), i
		case capital(i) && i+1 < len(run) && !capital(i+1):
			out, from = append(out, run[from:i]), i
		}
	}
	return append(out, run[from:])
}

// capsAction checks runs that contain an all-caps group followed by lowercase letters,
// such as STOPnow (STOP + now) or VMstop (VM + stop) or DNSflush (DNS + flush).
func capsAction(text string) (string, string) {
	for _, run := range letterRE.FindAllString(text, -1) {
		if slices.Contains(states, strings.ToLower(run)) {
			continue
		}
		capital := func(i int) bool { return run[i] < 'a' }
		for i := 0; i < len(run); {
			end := i
			for end < len(run) && capital(end) {
				end++
			}
			if end > i {
				w := strings.ToLower(run[i:end])
				if why := actionWord(w); why != "" {
					return w, why
				}
			}
			if end > i+1 && end < len(run) {
				small := end
				for small < len(run) && !capital(small) {
					small++
				}
				w := strings.ToLower(run[end:small])
				if why := actionWord(w); why != "" {
					return w, why
				}
			}
			i = end + 1
		}
	}
	return "", ""
}

// actionIn checks one ordered list of words (from one path part or query piece), with next being the first word
// of the following path part when there is one. It returns the refused word and its reason, or empty strings.
func actionIn(ws []string, next string) (string, string) {
	// Only allow a before word to excuse a following named word when nothing unknown stands in front of it.
	onlyBeforeOrReading := func(upto int) bool {
		if upto == 0 {
			return false
		}
		hasBefore := false
		for j := range upto {
			if before[ws[j]] {
				hasBefore = true
				continue
			}
			if reading[ws[j]] {
				continue
			}
			return false
		}
		return hasBefore
	}
	for i, w := range ws {
		why := actionWord(w)
		if why == "" {
			continue
		}
		if named[w] {
			// A word from before excuses a following named word only when no unknown verb stands in front of it.
			if onlyBeforeOrReading(i) {
				continue
			}
			// A word from after excuses a preceding named word when no unknown verb stands in front of it.
			if i == 0 || onlyBeforeOrReading(i) || (i == 1 && reading[ws[0]]) {
				if i+1 < len(ws) && after[ws[i+1]] {
					continue
				}
				if i+1 == len(ws) && after[next] {
					continue
				}
			}
		}
		return w, why
	}
	return "", ""
}

// actionWord returns the reason a single word is refused, or empty when it is not an action word.
func actionWord(w string) string {
	if why := whyWord[w]; why != "" {
		return why
	}
	if switchRE.MatchString(w) {
		return "switches something on"
	}
	if !harmless.MatchString(w) {
		if strings.HasSuffix(w, "off") {
			return "switches something off"
		}
		if slices.ContainsFunc(begins, func(b string) bool { return strings.HasPrefix(w, b) }) {
			return "starts with a word that does something"
		}
	}
	return ""
}
