// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package anysetting

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

func TestWhatIsHidden(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "passwd": true, "vpnPassphrase": true, "private-key": true, "privkey": true, "psksecret": true, "pre_shared_key": true, "apiKey": true, "api-key": true,
		"key": true, "ssl_key": true, "token": true, "otp_seed": true, "prv": true, "prv_payload": true, "auth_server_shared_secret": true, "community": true, "sae-password": true,
		"http-headers": true, "script": true, "webhook": true, "credentials": true, "secretkey": true, "passcode": true, "keytab": true, "keydata": true, "history0": true, "crl_private": true, "tls_auth": true, "auth_string": true,
		"communityString": true, "readCommunity": true, "preJobScript": true, "postThawScript": true, "scriptText": true, "authHeader": true, "code": true, "voucherCode": true, "voucher_code": true,
		"description2": false, "countryCode": false, "country_code": false, "zipCode": false, "scripted": false, "authorName": false, "pinnedHosts": false,
		"history": false, "log-history": false,
		"name": false, "comment": false, "server": false, "monkey-bar": false, "interface": false, "description": false, "primary": false, "pinned": false, "compass": false, "bypass": false,
	} {
		f := Field{Name: name, Type: "string"}
		if f.Hidden() != want {
			t.Errorf("%s: %v", name, f.Hidden())
		}
		if f.Type = "integer"; f.Hidden() {
			t.Errorf("the number %s is hidden", name)
		}
		if f.Secret = true; !f.Hidden() {
			t.Errorf("%s is a secret for the device, and not hidden", name)
		}
	}
}

// Some values stay in the relay although nothing about the name of their field says why.
func TestValuesThatAreHidden(t *testing.T) {
	long := strings.Repeat("a", 301)
	for text, want := range map[string]string{
		"ENC made-up": Secret, "********": Secret, "https://user:made-up@example.net/x": Secret, "-----BEGIN RSA " + "PRIVATE KEY-----": Secret,
		long: LongText, "set password made-up\nend": LongText, "a line\n": "a line\n", "https://example.net/x": "https://example.net/x", "ENCODED": "ENCODED", "": "",
	} {
		k := Kind{Fields: []Field{{Name: "comment", Type: "string"}, {Name: "list", Type: "string"}, {Name: "decided", Type: "string", Harmless: true}}}
		got := k.Show(map[string]any{"comment": text, "list": []any{text}, "decided": text}, true).Values
		if got["comment"] != want || got["list"].([]any)[0] != want {
			t.Errorf("%.40q: %v", text, got)
		}
		if want == LongText && got["decided"] != text || want == Secret && got["decided"] != Secret {
			t.Errorf("%.40q, decided: %v", text, got["decided"])
		}
	}
}

// A private key is a secret in every field, also in one that somebody decided to show, and in a list of its lines.
func TestPrivateKeysAreHidden(t *testing.T) {
	k := Kind{Fields: []Field{{Name: "comment", Type: "string"}, {Name: "decided", Type: "string", Harmless: true}}}
	for _, key := range secrettest.PrivateKeys(secrettest.Value) {
		for how, inside := range secrettest.Inside {
			text := inside(key.Text)
			for _, v := range []any{text, []any{"office", text}, []string{"office", text}} {
				got := k.Show(map[string]any{"comment": v, "decided": v}, true).Values
				for name, shown := range got {
					if text := fmt.Sprint(shown); strings.Contains(strings.ToLower(text), "canary") || !strings.Contains(text, Secret) {
						t.Errorf("%s, %s, %s: %s", key.Kind, how, name, text)
					}
				}
			}
		}
		lines := strings.Split(strings.TrimSpace(key.Text), "\n")
		of := []any{}
		for _, line := range lines {
			of = append(of, line)
		}
		if text := fmt.Sprint(k.Show(map[string]any{"comment": lines, "decided": of}, true).Values); strings.Contains(text, "canary") {
			t.Errorf("%s, one line in each entry: %s", key.Kind, text)
		}
	}
	for _, text := range secrettest.PublicKeys {
		if got := k.Show(map[string]any{"decided": text}, true).Values["decided"]; got != text {
			t.Errorf("everybody may read this: %q", got)
		}
	}
}

func TestShow(t *testing.T) {
	k := Kind{Name: "made/up", Key: "name", Fields: []Field{
		{Name: "name", Type: "string", Default: "x"},
		{Name: "size", Type: "integer", Default: "5"},
		{Name: "list", Type: "string"},
		{Name: "plain", Type: "string"},
		{Name: "inside", Fields: []Field{{Name: "id", Type: "integer"}, {Name: "password", Type: "string"}}},
	}}
	got := k.Show(map[string]any{
		"name": "x", "size": 5, "list": []any{"a", "b"}, "plain": map[string]any{"what": "ever"},
		"inside": []any{map[string]any{"id": 1, "password": "p", "more": "m"}, "text"}, "new": "n",
	}, false)
	want := Entry{
		Values:   map[string]any{"name": "x", "list": []any{"a", "b"}, "inside": []any{map[string]any{"id": 1, "password": Secret}}},
		Unknown:  []string{"inside", "inside.more", "new", "plain"},
		Defaults: 1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

// What stands in a list with a name like a secret is one, too, also when its own name says nothing.
func TestInsideOfASecret(t *testing.T) {
	inside := []Field{{Name: "id", Type: "integer"}, {Name: "value", Type: "string"}, {Name: "more", Fields: []Field{{Name: "text", Type: "string"}}}}
	v := []any{map[string]any{"id": 1, "value": "made-up", "more": []any{map[string]any{"text": "made-up"}}}}
	for name, hidden := range map[string]bool{"http-headers": true, "icap-headers": true, "headers": true, "community": true, "snmp-community": true, "servers": false} {
		k := Kind{Fields: []Field{{Name: name, Fields: inside}}}
		text := fmt.Sprint(k.Show(map[string]any{name: v}, true).Values)
		if strings.Contains(text, "made-up") == hidden || !strings.Contains(text, "id:1") {
			t.Errorf("%s: %s", name, text)
		}
		for _, a := range k.About() {
			if a.Secret != (hidden && (strings.HasSuffix(a.Name, ".value") || strings.HasSuffix(a.Name, ".text"))) {
				t.Errorf("%s: secret is %v", a.Name, a.Secret)
			}
		}
	}
}

func TestPeople(t *testing.T) {
	k := Kind{Fields: []Field{{Name: "who", Type: "string", People: true}, {Name: "all", People: true, Fields: []Field{{Name: "name", Type: "string"}}}, {Name: "nobody", Type: "string", People: true}}}
	got := k.Show(map[string]any{"who": "Anna", "all": []any{map[string]any{"name": "Anna"}}, "nobody": ""}, true).Values
	if want := (map[string]any{"who": People, "all": People, "nobody": ""}); !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}

type partialSource struct{}

func (partialSource) Name() string                                { return "box" }
func (partialSource) Kinds() []string                             { return []string{"items"} }
func (partialSource) VersionNote(context.Context) (string, error) { return "", nil }
func (partialSource) Describe(context.Context, string) (*Kind, error) {
	return &Kind{Name: "items", Key: "name", Fields: []Field{{Name: "name", Type: "string"}}}, nil
}
func (partialSource) Read(context.Context, *Kind) ([]map[string]any, error) {
	return []map[string]any{{"name": "a"}, {"name": "b"}}, Partial{Of: 5}
}

func TestPartialList(t *testing.T) {
	tools := Tools("test. ", "note", func(context.Context, string) (Source, error) { return partialSource{}, nil })
	var read func(context.Context, json.RawMessage) (any, error)
	for _, tool := range tools {
		if tool.Name == "read_settings" {
			read = tool.Call
		}
	}
	out, err := read(t.Context(), json.RawMessage(`{"kind":"items"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := `{"note":"2 of 5, this key may not see the rest",`
	if !strings.HasPrefix(string(b), wantPrefix) {
		t.Errorf("got %s, want prefix %s", b, wantPrefix)
	}
	if !strings.Contains(string(b), `"total":2`) {
		t.Errorf("missing entries in %s", b)
	}
}
