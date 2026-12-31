// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/pkg/secret"
	"github.com/besfort-ai/besfort/pkg/secret/secrettest"
)

func TestField(t *testing.T) {
	for _, f := range secrettest.Fields {
		for _, name := range []string{f, strings.ToUpper(f[:1]) + f[1:], "x_" + f, f + "_2"} {
			if !secret.Field(name) {
				t.Errorf("a field called %q can hold a secret", name)
			}
		}
	}
	for _, f := range secrettest.HarmlessFields {
		if secret.Field(f) {
			t.Errorf("a field called %q holds no secret", f)
		}
	}
}

func TestInContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	if found, err := secret.InContext(ctx, "password=x7Kq2mW9"); !found || err != nil {
		t.Errorf("a secret: %v, %v", found, err)
	}
	if found, err := secret.InContext(ctx, "nothing"); found || err != nil {
		t.Errorf("no secret: %v, %v", found, err)
	}
	cancel()
	if found, err := secret.InContext(ctx, "nothing"); found || !errors.Is(err, context.Canceled) {
		t.Errorf("not looked at: %v, %v", found, err)
	}
}

// In lines of a configuration only the secret goes, and the rest stays readable. An ordinary word counts there, too.
func TestLines(t *testing.T) {
	for in, want := range map[string]string{
		"username bob password corpnet\nusername eve secret 0 corpnet\n":              "username bob password GONE\nusername eve secret 0 GONE\n",
		"username bob password corpnet role network-admin":                            "username bob password GONE role network-admin",
		`username "bob smith" privilege 15 password corpnet` + "\r\n":                 `username "bob smith" privilege 15 password GONE` + "\r\n",
		"username bob password Hun,corpnet9; more":                                    "username bob password GONE; more",
		"enable secret Hunter22;corpnet":                                              "enable secret GONE",
		"snmp-server community corp RO\nsnmp-server location office":                  "snmp-server community GONE RO\nsnmp-server location office",
		"snmp-server host 10.0.0.1 corp":                                              "snmp-server host 10.0.0.1 GONE",
		"snmp-server host 10.0.0.1 informs version 3 auth corp":                       "snmp-server host 10.0.0.1 informs version 3 auth GONE",
		"snmp-server host 10.0.0.1 vrf red version 2c corp bgp":                       "snmp-server host 10.0.0.1 vrf red version 2c GONE bgp",
		"snmp-server host inside 10.0.0.1 community corpnet version 2c":               "snmp-server host inside 10.0.0.1 community GONE version 2c",
		`enable secret 'Hunter 22x'`:                                                  `enable secret GONE`,
		"the admin PIN 1234, not 5678":                                                "the admin PIN GONE, not 5678",
		`snmp-server host 10.0.0.1 community "corpnet"`:                               `snmp-server host 10.0.0.1 community GONE`,
		"snmp-server user bob admins v3 auth sha one priv aes 128 two\nip routing on": "snmp-server user bob admins v3 auth sha GONE priv aes 128 GONE\nip routing on",
		"snmp-server user bob admins v3 auth sha 256 one":                             "snmp-server user bob admins v3 auth sha 256 GONE",
		"snmp-server user bob admins v3 auth sha 5 Hunter22x priv aes 128 corpnet":    "snmp-server user bob admins v3 auth sha 5 GONE priv aes 128 GONE",
		"ntp authentication-key 1 hmac-sha2-256 corpnet":                              "ntp authentication-key 1 hmac-sha2-256 GONE",
		"ntp authentication-key 1 cmac-aes-128 corpnet 7":                             "ntp authentication-key 1 cmac-aes-128 GONE 7",
		" ip ospf message-digest-key 1 md5 corpnet":                                   " ip ospf message-digest-key 1 md5 GONE",
		"ip ospf authentication-key corpnet":                                          "ip ospf authentication-key GONE",
		"crypto isakmp key corp address 10.0.0.1":                                     "crypto isakmp key GONE address 10.0.0.1",
		"pre-shared-key address 0.0.0.0 0.0.0.0 key corpnet":                          "pre-shared-key address 0.0.0.0 0.0.0.0 key GONE",
		"radius-server key encrypted corpnet":                                         "radius-server key encrypted GONE",
		"tacacs-server host 10.0.0.1 key corpnet timeout 5":                           "tacacs-server host 10.0.0.1 key GONE timeout 5",
		"isis password corpnet level-2":                                               "isis password GONE level-2",
		`enable secret "` + secret.RemovedByServer + `"`:                              `enable secret "` + secret.RemovedByServer + `"`,
		`enable secret "` + secret.RemovedByRelay + `"`:                               `enable secret "` + secret.RemovedByRelay + `"`,
		"ppp chap password corpnet":                                                   "ppp chap password GONE",
		`{&quot;community&quot;: &quot;corpnet`:                                       `{&quot;community&quot;: &quot;GONE`,
		`the line "enable secret Hunter22x" is old`:                                   `the line "enable secret GONE" is old`,
		"key-string corpnet":                                                          "key-string GONE",
		"neighbor 10.0.0.1 password corpnet":                                          "neighbor 10.0.0.1 password GONE",
		"username admin secret 9 $9$abcdefgh$ijklmnop\ninterface port1":               "username admin secret 9 GONE\ninterface port1",
		"hash $argon2id$v=19$m=65536,t=3,p=4$salt$hash, old":                          "hash GONE, old",
		"$2b$10$abcdefghijkl and $apr1$abcdefgh$x and $gy$abcdefgh and $y$abcdefgh":   "GONE and GONE and GONE and GONE",
		"key 6 JDYkqyIFWeBvzpljSfWmRZrmRSRE8syxKlOSjP9RCCkFinZbJI3GD5c6rckJR":         "key 6 GONE",
		"wpa-psk hex 7 0822455D0A16":                                                  "wpa-psk hex 7 GONE",
		"password 7 [removed Hunter22x7 by":                                           "password 7 [removed Hunter22x7 by",
		"username bob password [removed-Hunter22":                                     "username bob password GONE",
		`backup --password "two words" --all`:                                         `backup --password GONE --all`,
	} {
		if got := secret.Hide(in, "GONE"); got != want {
			t.Errorf("%q becomes %q, not %q", in, got, want)
		}
	}
}

// Every way to write such a line that the relay knows, with an ordinary word as the secret.
func TestWaysToWriteALine(t *testing.T) {
	for line, ways := range map[string][]string{
		"snmp-server community corpnet *":                      {"ro", "RW", "view all", "group staff", "ipv6 list1", "use-acl list1", "99", "! old"},
		"snmp-server host 10.0.0.1 corpnet *":                  {"udp-port 162", "snmp", "bgp", "ospf", "config", "syslog", "envmon", "cpu", "entity", "hsrp"},
		"snmp-server host 10.0.0.1 * corpnet":                  {"traps", "informs", "vrf red", "version 1", "version 2c", "version 3 auth", "version 3 noauth", "version 3 priv"},
		"snmp-server host inside 10.0.0.1 community corpnet *": {"version 2c", "udp-port 162"},
		"snmp-server user bob staff v3 auth sha corpnet *":     {"access 10", "localizedkey"},
		"snmp-server user bob staff v3 auth * corpnet":         {"md5", "sha", "sha-256", "sha 256"},
		"snmp-server user bob staff v3 priv * corpnet":         {"des", "3des", "aes", "aes-256", "aes 192", "des 056"},
		"snmp-server user bob staff v3 priv aes corpnet *":     {"access 10", "localizedkey"},
		"username bob * password corpnet":                      {"privilege 15", "role admin", "group staff", "algorithm-type scrypt"},
		"username bob secret corpnet *":                        {"role admin", "privilege 15", "group staff"},
		"* corpnet": {"isakmp key", "crypto isakmp key", "pre-shared-key", "ikev1 pre-shared-key", "ikev2 local-authentication pre-shared-key",
			"ikev2 remote-authentication pre-shared-key", "pre-shared-key address 10.0.0.1 key", "pre-shared-key hostname fw1 key", "isis password",
			"area-password", "domain-password", "ppp chap password", "ppp pap password", "neighbor 10.0.0.1 password", "tacacs-server key", "radius-server key",
			"radius-server host 10.0.0.1 key", "radius-server auth-port 1812 key", "tacacs-server single-connection key", "tacacs-server key encrypted",
			"message-digest-key 1 md5", "ip ospf message-digest-key 1 md5", "ntp authentication-key 1 hmac-sha1", "ntp authentication-key 1 cmac-aes-128",
			"ip nhrp authentication", "vrrp 1 authentication text", "key-string", "ip ospf authentication-key"},
		"isakmp key corpnet *":        {"address 10.0.0.1", "hostname fw1"},
		"isis password corpnet *":     {"level-1", "level-2"},
		"radius-server key corpnet *": {"timeout 5"},
		"* 7 0822455D0A16":            {"password", "passwd", "secret", "key", "key-string", "wpa-psk ascii", "wpa-psk hex"},
	} {
		for _, way := range ways {
			full := strings.ReplaceAll(line, "*", way)
			want := strings.NewReplacer("corpnet", "GONE", "0822455D0A16", "GONE").Replace(full)
			if got := secret.Hide(full, "GONE"); got != want {
				t.Errorf("%q becomes %q", full, got)
			}
		}
	}
	for _, hash := range []string{"$1$", "$10$", "$2a$", "$2b$", "$2x$", "$2y$", "$y$", "$gy$", "$apr1$", "$argon2i$", "$argon2d$", "$argon2id$"} {
		if got := secret.Hide("a "+hash+"abcdefgh b", "GONE"); got != "a GONE b" {
			t.Errorf("%s: %q", hash, got)
		}
	}
	// The same lines as notes, in English and in German.
	for _, about := range strings.Fields("changed down expired forgotten incorrect invalid lost offline rejected refused removed reset rotated unknown updated used missing mismatch " +
		"abgelaufen entfernt erreichbar falsch fehlt fehlerhaft geändert gesperrt ungültig unbekannt vergessen nicht aus") {
		for _, line := range []string{"username bob password ", "snmp-server host 10.0.0.1 ", "radius-server key "} {
			if secret.In(line + about) {
				t.Errorf("%q holds no secret", line+about)
			}
		}
	}
	// However the signs around a name and its value are written.
	for _, s := range []struct{ names, quotes, between, blanks []string }{
		{[]string{"password"}, []string{`"`, `'`, `\"`}, []string{":", "="}, []string{"", " "}},
		{[]string{"password", "pin", "token"}, []string{"%22", "%27", "%2522"}, []string{"%3A", "%3a", "%253A", "%3D", "%253d"}, []string{"", "%20", "%2520"}},
		{[]string{"password"}, []string{"&quot;", "&apos;", "&#34;", "&#39;", "&#x22;", "&#X27;"}, []string{":", "=", "&#58;", "&#x3a;", "&#X3A;", "&colon;", "&#61;", "&#x3d;", "&equals;"}, []string{"", " "}},
	} {
		for _, quote := range s.quotes {
			for _, between := range s.between {
				for _, blank := range s.blanks {
					for _, name := range s.names {
						for _, second := range []string{quote, ""} {
							if name == "pin" && second == "" {
								continue // a PIN with letters only counts in quotes
							}
							before := quote + name + quote + between
							if second != "" || !strings.Contains(blank, "%") { // otherwise the blank goes, too
								before += blank + second
							}
							text := quote + name + quote + between + blank + second + "corpnet"
							if got := secret.Hide(text+second, "GONE"); !strings.HasPrefix(got, before+"GONE") {
								t.Errorf("%q becomes %q", text+second, got)
							}
						}
					}
				}
			}
		}
	}
	// A blank and a quote that are written in two different ways.
	for _, name := range []string{"password", "token"} {
		for _, quote := range []string{`"`, `'`, `\"`, "&quot;", "&#39;"} {
			for _, blank := range []string{"%20", "%2520", " %20"} {
				if text := name + ":" + blank + quote + "corpnet" + quote; strings.Contains(secret.Hide(text, "GONE"), "corpnet") {
					t.Errorf("%q stays readable", text)
				}
			}
		}
	}
	// Two ordinary words can be a secret where the quotes around them say that this is data.
	for _, name := range []string{"token", "community", "pin"} {
		for _, quote := range []string{"&quot;", "&#39;", "&#x22;", "%22", "%2527"} {
			text := name + ": " + quote + "blue horse" + quote
			if strings.Contains(secret.Hide(text, "GONE"), "blue") {
				t.Errorf("%q stays readable", text)
			}
		}
	}
	// A field in such quotes can be empty or hold an ordinary word, like one in plain quotes.
	for _, quote := range []string{`"`, "&quot;", "&#39;", "&#x22;", "%22", "%2527"} {
		for _, name := range []string{"password", "token", "pin"} {
			for _, value := range []string{"", "none", "null", " ", "none "} {
				for _, after := range []string{"", "}", ",", " ", "]", "<", ")", "%7D", "%2C", "%5d"} {
					if quote == `"` && strings.ContainsAny(after, "%<") {
						continue // nobody writes one sign this way and the next one that way
					}
					if text := "{" + quote + name + quote + ":" + quote + value + quote + after; secret.In(text) {
						t.Errorf("%q holds no secret", text)
					}
				}
			}
			for _, text := range []string{"corpnet42" + quote, "\ncorpnet42" + quote, " \r\n  corpnet42" + quote, "' corpnet42" + quote, "yes\ncorpnet42" + quote, "enable corpnet42" + quote, "\ncorpnet42", "' corpnet42", "enable corpnet42", "yes\ncorpnet42", "." + quote + "corpnet42", quote + "corpnet42", "none" + quote + "corpnet42", quote + "corpnet42" + quote} {
				if text = quote + name + quote + ":" + quote + text; quote != `"` && strings.Contains(secret.Hide(text, "GONE"), "corpnet42") {
					t.Errorf("%q stays readable", text)
				}
			}
		}
	}
	// A colon is no quote, however it is written.
	for _, colon := range []string{":", "&#58;", "&#x3a;", "&colon;"} {
		for _, text := range []string{"The token" + colon + " is gone", "The token" + colon + "gone"} {
			if secret.In(text) {
				t.Errorf("%q holds no secret", text)
			}
		}
	}
	for _, text := range []string{"pin:%201234", "pin%3A%201234", "pin: %2520%25201234"} {
		if strings.Contains(secret.Hide(text, "GONE"), "1234") {
			t.Errorf("%q stays readable", text)
		}
	}
	// What people read and click on a web page.
	for _, tag := range strings.Fields("a label legend button option select div span p h1 h6 li td th strong form fieldset") {
		if text := "<" + tag + ` name="password">Password</` + tag + ">"; secret.In(text) {
			t.Errorf("%q holds no secret", text)
		}
	}
	for _, kind := range []string{"submit", "button", "reset", "image"} {
		for _, text := range []string{`<input type="` + kind + `" name="password" value="Password">`, `<input name="password" type="` + kind + `" value="Password">`} {
			if secret.In(text) {
				t.Errorf("%q holds no secret", text)
			}
		}
	}
	// The name of a computer in an address, however its signs are written.
	for _, sign := range [][3]string{{":", "/", "@"}, {"%3A", "%2F", "%40"}, {"%3a", "%2f", "%40"}, {"%253A", "%252F", "%2540"}, {"%253a", "%252f", "%2540"}, {"&#58;", "/", "@"}} {
		colon, slash, at := sign[0], sign[1], sign[2]
		for _, s := range []string{"https" + colon + slash + slash + "vault-secrets" + colon + "8443" + slash + "x", "https" + colon + slash + slash + "me" + at + "vault-secrets" + colon + "8443"} {
			if secret.In(s) {
				t.Errorf("%q holds no secret", s)
			}
		}
	}
	for _, s := range []string{"radius-server key 2001:db8::1", "radius-server key 10.0.0.1", "key 0 2001:db8::1/64"} {
		if secret.In(s) {
			t.Errorf("%q is an address", s)
		}
	}
}

func TestText(t *testing.T) {
	for _, s := range secrettest.Texts {
		for _, in := range []string{s, "Policy 7 (" + s + ")", "x\n" + s + "\ny", strings.ReplaceAll(s, " ", "  ")} {
			got := secret.Hide(in, secret.RemovedByRelay)
			if !secret.In(in) || strings.Contains(got, "canary") || !strings.Contains(got, secret.RemovedByRelay) {
				t.Errorf("%q becomes %q", in, got)
			}
			if secret.In(got) || secret.Hide(got, secret.RemovedByRelay) != got {
				t.Errorf("%q becomes %q, and that would change again", in, got)
			}
		}
	}
	// The quick look behind a name does not go this far.
	if far := "password" + strings.Repeat(" ", 200) + "= canary1"; !secret.In(far) {
		t.Errorf("a secret far behind its name stays: %q", far)
	}
	// Signs of an address, or brackets, over and over: each could be the start of a name. And a long value.
	for _, r := range []struct {
		front, again string
		times        int
	}{{"", "%5D", 8}, {"", "%255D", 8}, {"", "%2525252525255D", 8}, {"", "a%5D", 8}, {"", "a]", 8}, {"", "][0]", 8}, {"", `a\`, 8}, {"enable secret ", `\`, 32}, {`"enable secret `, `\`, 32}, {`"enable secret `, `\"`, 32},
		{"", "standby authentication x\n", 32}, {"", "interface a\n standby authentication x\n", 32}, {"", " standby authentication x\n", 32}, {"", "curl -su a:b ", 32}, {"curl", " -u a:b", 32}, {"curl", " \\\n", 32}, {"curl -s", "s", 32}, {"[", "a-ui", 32},
		{"curl\n", "args=-u a:b ", 8}, {"curl\n", "args=- args=-u a:b ", 8}, {"curl\n", `args=-u "a:`, 8}, {"curl\n", "args=-u a:b\n", 8}} {
		begin := time.Now()
		secret.In(r.front + strings.Repeat(r.again, 8<<10/len(r.again)))
		short := time.Since(begin)
		// Eight times as long may take about eight times as long, and not 64 times. A busy computer doesn't matter then.
		begin = time.Now()
		if secret.In(r.front + strings.Repeat(r.again, r.times*8<<10/len(r.again))); time.Since(begin) > time.Duration(3*r.times)*short+time.Second {
			t.Errorf("%q and %q over and over: 8 KB take %s, %d times as much takes %s", r.front, r.again, short, r.times, time.Since(begin))
		}
	}
	for _, s := range secrettest.Forms {
		if !secret.In(s) || secret.In(secret.Hide(s, secret.RemovedByServer)) {
			t.Errorf("%q stays: %q", s, secret.Hide(s, secret.RemovedByServer))
		}
	}
	for _, s := range secrettest.HarmlessTexts {
		for _, in := range []string{s, "Policy 7 (" + s + ")"} {
			if got := secret.Hide(in, "GONE"); secret.In(in) || got != in {
				t.Errorf("%q becomes %q, but holds no secret", in, got)
			}
		}
	}
}
