package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/pkg/secret/secrettest"
)

func TestSecretsAreTakenOut(t *testing.T) {
	const s = "canary99Xyz"
	for _, text := range []string{
		"password=" + s, "Password: " + s, `"api_key": "` + s + `"`, `{"secret":"a\"` + s + `"}`, "pwd='a " + s + "'",
		"DB_PASS=" + s, "user_pass: " + s, "adminPass=" + s, "user admin pass " + s, "API.KEY=" + s, "Passwörter: " + s, "mot de passe " + s, "curl -u admin:" + s + " https://fw1", "admin:" + s + "@tcp(db)/x", "api key " + s, "set key " + s, "glpat-" + s + s,
		"--password " + s, "tool --token " + s + " -v", "password " + s, "the password is " + s, "password=a b " + s, "-pass " + s,
		"authorization: Digest " + s, "cookie: sid=" + s, "https://admin:p@" + s + "@fw1/", "https://admin:p/" + s + "@fw1/",
		"password=ab," + s, "set psksecret " + s, "set password ENC " + s, "Authorization: Bearer " + s,
		"postgres://app:" + s + "@db/x", "ENC " + s + "AAAA==", "ghp_" + s + s, "eyJhbGciOiJIUzI1NiJ9." + s + "." + s,
		"https://fw/api?access_token=" + s + "&vdom=root", "FortiToken code " + s, "https://<admin>:" + s + "@fw1/", "redis://:12345/" + s + "@cache:6379", "api keyValue: " + s,
		"AKIAIOSFODNN7EXAMPLE_" + s, "password-change: " + s, "x ENC " + s, "Bearer canary22pw",
	} {
		if got := hideSecrets(text); strings.Contains(got, "canary") || !strings.Contains(got, removed) {
			t.Errorf("%q became %q", text, got)
		}
	}
	for _, kind := range []string{"", "RSA ", "EC "} {
		if got := hideSecrets("key: -----BEGIN " + kind + "PRIVATE KEY-----\n" + s + "\n" + s); strings.Contains(got, "canary") {
			t.Errorf("%skey became %q", kind, got)
		}
	}
	for _, key := range []string{"password", "adminPassword", "ADMIN_PASSWD", "api-key", "accessToken", "psk", "snmp_community", "pass", "client.secret",
		"adminPass", "user_pass", "userpass", "db_pass", "new-pass", "DBPass", "pass2", "admin_pw", "adminPin", "API.KEY", "wpa_psk", "WpaPsk", "ssh-key", "consumerKey", "x-functions-key", "api_keys", "Passwort",
		"yubikey_pin", "server_pin", "FortiTokenSecret", "wpa_psk_group_key", "docker_registry_key", "object_key", "password_change", "password_set", "CREDs", "bypass_key"} {
		for _, v := range []string{`"canary"`, `["canary"]`, `{"x":"canary"}`, `12345`} {
			got := string(cleanArgs(json.RawMessage(`{"a":[{"` + key + `":` + v + `}]}`)))
			if got != `{"a":[{"`+key+`":"`+removed+`"}]}` {
				t.Errorf("%s %s became %s", key, v, got)
			}
		}
	}
	for _, text := range []string{"port1", "policy 12 passes traffic", "10.0.0.0/8", "https://fw1.example/path", "name: office", "list_api_tokens", "passwords", "group skip 5", "bypass on, compass north", "keyboard set 1", "public key 7", "sort key name"} {
		if got := hideSecrets(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	for in, want := range map[string]string{
		`{"b":1.0,"a":[null,true]}`:          `{"a":[null,true],"b":1}`,
		`{"n":12345678901234567890}`:         `{"n":"12345678901234567890"}`,
		`{"Name":"password","Value":"x"}`:    `{"Name":"password","Value":"` + removed + `"}`,
		`{"KEY":"psk","val":["x"]}`:          `{"KEY":"psk","val":"` + removed + `"}`,
		`{"param":"password","value":"x"}`:   `{"param":"password","value":"` + removed + `"}`,
		`{"content":"x","id":"db_pass"}`:     `{"content":"` + removed + `","id":"db_pass"}`,
		`["--password","x","-v"]`:            `["--password","` + removed + `","-v"]`,
		`{"name":"snapshotKey","value":"x"}`: `{"name":"snapshotKey","value":"` + removed + `"}`,
		`["--snapshotKey","x"]`:              `["--snapshotKey","` + removed + `"]`,
		`{"name":"yubikey_pin","value":"x"}`: `{"name":"yubikey_pin","value":"` + removed + `"}`,
		`["--key-pin","x"]`:                  `["--key-pin","` + removed + `"]`,
		`{"password=x":1}`:                   `{"password=` + removed + `":"` + removed + `"}`,
		`{"pin:x":1,"pin:y":2}`:              `{"pin:` + removed + `":"` + removed + `","pin:` + removed + `'":"` + removed + `"}`,
		`{"compass":"n","bypass":"y"}`:       `{"bypass":"y","compass":"n"}`,
	} {
		if got := string(cleanArgs(json.RawMessage(in))); got != want {
			t.Errorf("%s became %s", in, got)
		}
	}
}

// What the relay takes for a secret doesn't stay in the audit trail either.
func TestSecretsOfTheRelay(t *testing.T) {
	for _, name := range secrettest.Fields {
		if got := string(cleanArgs(json.RawMessage(`{"` + name + `":"canary"}`))); strings.Contains(got, "canary") {
			t.Errorf("the field became %s", got)
		}
	}
	for _, text := range secrettest.Texts {
		if got := hideSecrets(text); strings.Contains(got, secrettest.Value) {
			t.Errorf("%q became %q", text, got)
		}
	}
	for _, text := range secrettest.Forms {
		if got := hideSecrets(text); got == text {
			t.Errorf("%q stayed", text)
		}
	}
}
