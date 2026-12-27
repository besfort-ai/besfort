// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

// decode reads the text of a config file. An error names the line and says in plain words what is wrong
// there. It never quotes a value, because somebody may have pasted a key.
func decode(text []byte, c *Config) error {
	text = bytes.TrimPrefix(text, []byte("\ufeff")) // some editors on Windows write it in front
	err := json.Unmarshal(text, c, json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(true))
	if err == nil {
		return nil
	}
	var at int64
	var why string
	if form := (*jsontext.SyntacticError)(nil); errors.As(err, &form) {
		at = form.ByteOffset
		if errors.Is(err, jsontext.ErrDuplicateName) {
			why = nameOf(form.JSONPointer) + " stands here for the second time: keep one, with everything in it"
		} else {
			at, why = badForm(text, at)
		}
	} else if meaning := (*json.SemanticError)(nil); errors.As(err, &meaning) {
		at, why = meaning.ByteOffset, badMeaning(meaning)
		if errors.Is(err, json.ErrUnknownName) && !withColon.Match(text[at:]) { // no setting, and it may be a password
			why = "a colon is missing behind a name"
		}
	}
	if why == "" {
		return errors.New("it is not a config of the relay")
	}
	return fmt.Errorf("line %d: %s", 1+bytes.Count(text[:min(at, int64(len(text)))], []byte("\n")), why)
}

const noQuotes = `a text or a name has no quotation marks: "`

// badForm says what is wrong where the text stops being JSON, and where a person has to look for it.
func badForm(text []byte, at int64) (int64, string) {
	before := bytes.TrimRight(text[:at], " \t\r\n")
	last := int64(max(len(before)-1, 0)) // the sign in front of the mistake
	depth, kind, count := standing(text)
	switch {
	case len(bytes.TrimSpace(text)) == 0:
		return 0, `the file is empty: delete it, then "besfort init" makes a new one`
	case bytes.HasPrefix(text, []byte("\xff\xfe")), bytes.HasPrefix(text, []byte("\xfe\xff")), bytes.IndexByte(text, 0) >= 0:
		return 0, `the file is saved in another encoding: save it as "UTF-8"`
	case at >= int64(len(text)):
		return at, "the end of the file is missing: a bracket or a quotation mark is still open"
	case depth == 0 && count > 0:
		return at, "something stands behind the last bracket: remove it, or put it inside"
	}
	next, size := utf8.DecodeRune(text[at:])
	begins := len(before) == 0 || strings.IndexByte("{[,:", before[len(before)-1]) >= 0 // here a name or a value has to begin
	// Go stops inside of a word that begins like true, false or null.
	word := string(text[len(bytes.TrimRight(text[:at], "abcdefghijklmnopqrstuvwxyz")):at])
	switch {
	case next == utf8.RuneError && size <= 1:
		return at, `a letter is saved in another encoding: save the file as "UTF-8"`
	case next == '\\':
		return at, `in a text, \ has to stand twice, as in "C:\\Besfort\\audit.jsonl"`
	case next == '\n' || next == '\r':
		return at, "a quotation mark is missing at the end of a text"
	case next < ' ':
		return at, "a tab or another invisible sign stands in a text"
	case word != "" && word != "true" && word != "false" && word != "null":
		return at, noQuotes
	case next == '#' || bytes.HasPrefix(text[at:], []byte("//")) || bytes.HasPrefix(text[at:], []byte("/*")):
		return at, "a comment can't stand in this file"
	case strings.ContainsRune("'`´“”„‟‘’‚«»", next):
		return at, `only straight quotation marks count: "`
	case next == '{' && kind == '{' && count > 0 && count%2 == 0 && begins:
		return at, "a } is missing before this {, in front of the comma"
	case next == '{' && kind == '{' && count > 0 && count%2 == 0:
		return at, "a } and a comma are missing before this {"
	case next == '"' && kind == '[' && !begins: // the only list holds { }
		return last, "a ] and a comma are missing at the end"
	case next == ',':
		return at, "a comma is too many, or something is missing in front of it"
	case (next == '}' || next == ']') && begins:
		return at, fmt.Sprintf("something is missing in front of %c", next)
	case next == '}':
		return at, "a ] is missing in front of }"
	case next == ']':
		return at, "a } is missing in front of ]"
	case begins:
		return at, noQuotes
	case kind == '{' && count%2 == 1 && before[len(before)-1] != '"': // such as -fw1
		return at, noQuotes
	case kind == '{' && count%2 == 1:
		return last, "a colon is missing behind a name"
	case next == '"' || next == '{' || next == '[':
		return last, "a comma is missing at the end"
	}
	return at, "a comma or a quotation mark is missing"
}

// standing says how far the text is JSON: how many brackets are open there, which kind the last one is, and
// how many names and values stand behind it.
func standing(text []byte) (depth int, kind jsontext.Kind, count int64) {
	dec := jsontext.NewDecoder(bytes.NewReader(text))
	for {
		if _, err := dec.ReadToken(); err != nil {
			depth = dec.StackDepth()
			kind, count = dec.StackIndex(depth)
			return depth, kind, count
		}
	}
}

// canHide are the kinds of devices with the setting hide_users_and_public_addresses.
const canHide = "azure, entra, fortigate, unifi and veeam"

// badMeaning says why a part of the file is none of a config.
func badMeaning(err *json.SemanticError) string {
	name := nameOf(err.JSONPointer)
	switch {
	case errors.Is(err, json.ErrUnknownName):
		if last := err.JSONPointer.LastToken(); last == "hide_users_and_public_addresses" {
			return last + " doesn't belong here: it goes into the entry of a device, and only for " + canHide
		} else if aName.MatchString(last) {
			return fmt.Sprintf("the relay doesn't know the setting %q in this place", last)
		}
		return "the relay doesn't know this setting"
	case err.GoType == nil:
		return ""
	case err.JSONPointer == "":
		return "the file has to begin with {"
	}
	switch err.GoType.Kind() {
	case reflect.String:
		return name + ` needs a text in quotation marks`
	case reflect.Int:
		return name + " needs a whole number, without quotation marks"
	case reflect.Bool:
		return name + " needs true or false, without quotation marks"
	case reflect.Slice:
		return name + " needs a list in [ ]"
	case reflect.Struct:
		if err.JSONKind == '"' && strings.Trim(err.JSONPointer.LastToken(), "0123456789") == "" {
			return name + " needs settings in { }, or a ] is missing at the end of its list"
		}
		return name + " needs settings in { }"
	}
	return ""
}

// aName is what a setting can be called. A longer word may be a key that somebody pasted.
var aName = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_-]{0,19}|allow_unencrypted_snmp_v2c)$`)

// withColon is the name of a setting with the colon that belongs behind it.
var withColon = regexp.MustCompile(`^"[^"]*"[ \t\r\n]*:`)

const noName = "a setting"

// nameOf returns the setting that p points to, or the one it is in.
func nameOf(p jsontext.Pointer) string {
	name := ""
	for part := range p.Tokens() {
		if strings.Trim(part, "0123456789") != "" {
			name = part
		}
	}
	if !aName.MatchString(name) {
		return noName
	}
	return fmt.Sprintf("%q", name)
}
