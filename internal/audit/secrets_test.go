package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/pkg/secret/secrettest"
)

// withSecrets are texts that hold s where it must not stay.
func withSecrets(s string) []string {
	return []string{
		"password=" + s, "Password: " + s, `"api_key": "` + s + `"`, `{"secret":"a\"` + s + `"}`, "pwd='a " + s + "'",
		"DB_PASS=" + s, "user_pass: " + s, "adminPass=" + s, "user admin pass " + s, "API.KEY=" + s, "Passwörter: " + s, "mot de passe " + s, "curl -u admin:" + s + " https://fw1", "admin:" + s + "@tcp(db)/x", "api key " + s, "set key " + s, "glpat-" + s + s,
		"--password " + s, "tool --token " + s + " -v", "password " + s, "the password is " + s, "password=a b " + s, "-pass " + s,
		"authorization: Digest " + s, "cookie: sid=" + s, "https://admin:p@" + s + "@fw1/", "https://admin:p/" + s + "@fw1/",
		"password=ab," + s, "set psksecret " + s, "set password ENC " + s, "Authorization: Bearer " + s,
		"postgres://app:" + s + "@db/x", "ENC " + s + "AAAA==", "ghp_" + s + s, "eyJhbGciOiJIUzI1NiJ9." + s + "." + s,
		"https://fw/api?access_token=" + s + "&vdom=root", "FortiToken code " + s, "https://<admin>:" + s + "@fw1/", "redis://:12345/" + s + "@cache:6379", "api keyValue: " + s,
		"AKIAIOSFODNN7EXAMPLE_" + s, "password-change: " + s, "x ENC " + s, "Bearer canary22pw",
	}
}

func TestSecretsAreTakenOut(t *testing.T) {
	const s = "canary99Xyz"
	for _, text := range withSecrets(s) {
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

// A character that nobody sees doesn't hide a secret, wherever it stands.
func TestSecretsBetweenUnseenCharacters(t *testing.T) {
	const s = "canary99Xyz"
	for _, unseen := range []string{"\u200b", "\u00ad", "\u202e", "\ufe0f", "\u3164", "\x00", "\U000e0041"} {
		for _, text := range withSecrets(s) {
			letters := []rune(text)
			for at := range len(letters) + 1 {
				text := string(letters[:at]) + unseen + string(letters[at:])
				if got := hideSecrets(text); strings.Contains(visible(got), "canary") || !strings.Contains(got, removed) {
					t.Errorf("%q became %q", text, got)
				}
			}
		}
		for _, in := range []string{`{"pass` + unseen + `word":"canary"}`, `{"name":"pass` + unseen + `word","va` + unseen + `lue":"canary"}`, `["--pass` + unseen + `word","canary"]`, `{"a":["pass` + unseen + `word=canary"]}`} {
			in = strings.ReplaceAll(in, "\x00", `\u0000`)
			if got := string(cleanArgs(json.RawMessage(in))); strings.Contains(got, "canary") || !strings.Contains(got, removed) {
				t.Errorf("%q became %q", in, got)
			}
		}
	}
	for _, space := range []string{"\u00a0", "\u3000", "\u2009", "\u2800"} {
		for _, text := range withSecrets(s) {
			text = strings.ReplaceAll(text, " ", space)
			if got := hideSecrets(text); strings.Contains(got, "canary") || !strings.Contains(got, removed) {
				t.Errorf("%q became %q", text, got)
			}
		}
	}
	// The character ends a name here: "pin", and with it left out the text says "ping". So only one way of reading finds it.
	for in, want := range map[string]string{
		"admin pin\u200bg canary":                   "admin pin\u200b" + removed,
		"admin pin\u200bg canary, pass\u200bword=x": removed,
	} {
		if got := hideSecrets(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	for _, text := range []string{"👩\u200d💻 laptop", "fw\u200b1", "Zoë\u00a0B.", "\u200fשלום", "a\r\nb", "❤\ufe0f"} {
		if got := hideSecrets(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}
