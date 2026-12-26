package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestInactiveMenu(t *testing.T) {
	entry := func(name, text string) string { return `{"name":"` + name + `","text":"` + text + `"}` }
	long := strings.Repeat("ü", 40)
	for _, c := range []struct {
		list, want string // want: part of the message, empty if the list is fine
		n          int
	}{
		{"", "", 0},
		{" ", "", 0},
		{"[]", "", 0},
		{"[" + entry("Example", "One sentence.") + "," + entry(long, long+long+long) + "]", "", 2},
		{"[" + strings.Repeat(entry("a", "b")+",", 7) + entry("a", "b") + "]", "", 8},
		{"[" + strings.Repeat(entry("a", "b")+",", 8) + entry("a", "b") + "]", "at most 8", 0},
		{"[" + entry("a", "b") + "," + entry(long+"x", "b") + "]", "entry 2 is too long", 0},
		{"[" + entry("a", long+long+long+"x") + "]", "entry 1 is too long", 0},
		{"[" + entry(" ", "b") + "]", "entry 1 needs a name", 0},
		{`[{"name":"a"}]`, "entry 1 needs a name and a text", 0},
		{`[{"name":"a","text":"b","link":"/"}]`, "link", 0},
		{"Example", "must look like", 0},
		{"[" + entry("a", "b"), "must look like", 0},
		{"[] []", "something after", 0},
	} {
		for _, stage := range []string{"local", "dev", "test", "prod"} {
			got, err := parse(env(map[string]string{
				"BESFORT_STAGE": stage, "BESFORT_PUBLIC_URL": "https://besfort.example.com", "BESFORT_DATABASE_URL": "postgres://x",
				"BESFORT_ENTRA_CLIENT_ID": "id", "BESFORT_ENTRA_CLIENT_SECRET": "s", "BESFORT_ALLOWED_TENANT_IDS": "t",
				"BESFORT_INACTIVE_MENU": c.list,
			}))
			want, n := c.want, c.n
			if stage == "prod" {
				want, n = "", 0
			}
			msg := fmt.Sprint(err)
			if want == "" && err != nil || want != "" && (!strings.Contains(msg, want) || !strings.Contains(msg, "BESFORT_INACTIVE_MENU")) {
				t.Errorf("%s: %s: error %v, want %q", stage, c.list, err, want)
			}
			if err == nil && len(got.InactiveMenu) != n {
				t.Errorf("%s: %s: %d entries, want %d", stage, c.list, len(got.InactiveMenu), n)
			}
			if set := strings.TrimSpace(c.list) != ""; got.InactiveMenuIgnored != (set && stage == "prod") {
				t.Errorf("%s: %s: ignored = %v", stage, c.list, got.InactiveMenuIgnored)
			}
		}
	}
}

func TestParse(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"BESFORT_STAGE":              "dev",
			"BESFORT_PUBLIC_URL":         "https://besfort.example.com",
			"BESFORT_DB_AUTH":            "azure",
			"PGHOST":                     "pg.example",
			"PGDATABASE":                 "besfort_dev",
			"PGUSER":                     "besfort-identity",
			"AZURE_CLIENT_ID":            "11111111-1111-1111-1111-111111111111",
			"BESFORT_ENTRA_CLIENT_ID":    "22222222-2222-2222-2222-222222222222",
			"BESFORT_ALLOWED_TENANT_IDS": "33333333-AAAA-3333-3333-333333333333",
		}
	}

	t.Run("dev on azure is valid", func(t *testing.T) {
		c, err := parse(env(base()))
		if err != nil {
			t.Fatal(err)
		}
		if !c.TenantAllowed("33333333-aaaa-3333-3333-333333333333") || c.TenantAllowed("other") {
			t.Fatal("tenant allowlist not applied")
		}
		if !c.SecureCookies() {
			t.Fatal("https must give secure cookies")
		}
	})

	cases := []struct {
		name string
		edit func(m map[string]string)
		want string
	}{
		{"unknown stage", func(m map[string]string) { m["BESFORT_STAGE"] = "staging" }, "BESFORT_STAGE"},
		{"dev sign-in outside local", func(m map[string]string) { m["BESFORT_DEV_SIGNIN"] = "1" }, "only allowed on the local stage"},
		{"plain http outside local", func(m map[string]string) { m["BESFORT_PUBLIC_URL"] = "http://x.example" }, "https"},
		{"plain http on the network", func(m map[string]string) {
			m["BESFORT_STAGE"], m["BESFORT_PUBLIC_URL"] = "local", "http://192.168.1.10:8080"
		}, "BESFORT_PUBLIC_URL can use http only with localhost"},
		{"url with a name", func(m map[string]string) { m["BESFORT_PUBLIC_URL"] = "https://me:hidden@x.example" }, "plain origin"},
		{"url with a fragment", func(m map[string]string) { m["BESFORT_PUBLIC_URL"] = "https://x.example#a" }, "plain origin"},
		{"url with a path", func(m map[string]string) { m["BESFORT_PUBLIC_URL"] = "https://x.example/app" }, "plain origin"},
		{"no allowlist", func(m map[string]string) { delete(m, "BESFORT_ALLOWED_TENANT_IDS") }, "BESFORT_ALLOWED_TENANT_IDS is required"},
		{"no allowlist on prod", func(m map[string]string) {
			m["BESFORT_STAGE"] = "prod"
			m["BESFORT_ALLOWED_TENANT_IDS"] = " , "
		}, "BESFORT_ALLOWED_TENANT_IDS is required"},
		{"any directory outside prod", func(m map[string]string) { m["BESFORT_ALLOWED_TENANT_IDS"] = "*" }, "only allowed on the prod stage"},
		{"any directory and a list", func(m map[string]string) {
			m["BESFORT_STAGE"] = "prod"
			m["BESFORT_ALLOWED_TENANT_IDS"] = "*,33333333-aaaa-3333-3333-333333333333"
		}, "not both"},
		{"azure db without host", func(m map[string]string) { delete(m, "PGHOST") }, "PGHOST"},
		{"two roles with azure", func(m map[string]string) { m["BESFORT_MIGRATE_DATABASE_URL"] = "postgres://x" }, "does not work with BESFORT_DB_AUTH=azure"},
		{"no sign-in at all", func(m map[string]string) { delete(m, "BESFORT_ENTRA_CLIENT_ID") }, "no sign-in method"},
		{"entra without any proof", func(m map[string]string) {
			m["BESFORT_DB_AUTH"] = "url"
			m["BESFORT_DATABASE_URL"] = "postgres://x"
			delete(m, "AZURE_CLIENT_ID")
		}, "needs BESFORT_ENTRA_CLIENT_SECRET or AZURE_CLIENT_ID"},
		{"a proxy that is everybody", func(m map[string]string) { m["BESFORT_PROXIES"] = "web, 0.0.0.0/0" }, `got "0.0.0.0/0"`},
		{"a proxy network that never matches", func(m map[string]string) { m["BESFORT_PROXIES"] = "::ffff:10.0.0.0/104" }, `got "::ffff:10.0.0.0/104"`},
		{"a proxy with a wrong address", func(m map[string]string) { m["BESFORT_PROXIES"] = "10.0.0.300" }, `got "10.0.0.300"`},
		{"one connection to the database", func(m map[string]string) { m["BESFORT_DB_CONNECTIONS"] = "1" }, `from 2 to 100, got "1"`},
		{"too many connections to the database", func(m map[string]string) { m["BESFORT_DB_CONNECTIONS"] = "101" }, `from 2 to 100, got "101"`},
		{"connections that are no number", func(m map[string]string) { m["BESFORT_DB_CONNECTIONS"] = "many" }, `from 2 to 100, got "many"`},
		{"google without a secret", func(m map[string]string) { m["BESFORT_GOOGLE_CLIENT_ID"] = "g" }, "need each other"},
		{"google for nobody", google(""), "BESFORT_GOOGLE_DOMAINS is required"},
		{"any google organization outside prod", google("*"), "only allowed on the prod stage"},
		{"google mail address", google("pat@example.com"), "must be domains like example.com"},
		{"secret without client id", func(m map[string]string) {
			delete(m, "BESFORT_ENTRA_CLIENT_ID")
			m["BESFORT_ENTRA_CLIENT_SECRET"] = "s"
		}, "BESFORT_ENTRA_CLIENT_ID is not"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base()
			tc.edit(m)
			_, err := parse(env(m))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
			if strings.Contains(err.Error(), "hidden") {
				t.Errorf("the error shows a password: %v", err)
			}
		})
	}

	t.Run("dev with a client secret is valid", func(t *testing.T) {
		m := base()
		m["BESFORT_ENTRA_CLIENT_SECRET"] = "s"
		c, err := parse(env(m))
		if err != nil {
			t.Fatal(err)
		}
		if c.EntraClientSecret != "s" {
			t.Fatal("secret not read")
		}
	})

	t.Run("proxies", func(t *testing.T) {
		m := base()
		m["BESFORT_PROXIES"] = "my_web, ::ffff:10.0.0.1,2001:db8::/32"
		c, err := parse(env(m))
		if got := fmt.Sprint(c.Proxies, err); got != "{[10.0.0.1/32 2001:db8::/32] [my_web]} <nil>" {
			t.Fatal(got)
		}
	})

	t.Run("the last day of the secret", func(t *testing.T) {
		m := base()
		for day, want := range map[string]string{"": "0001-01-01", " 2028-12-24 ": "2028-12-24", "2028-02-30": "", "24.12.2028": "", "2028-12-24T10:00": "", "soon": ""} {
			m["BESFORT_ENTRA_SECRET_ENDS"] = day
			if c, err := parse(env(m)); (err == nil) != (want != "") || err == nil && c.EntraSecretEnds.Format(time.DateOnly) != want {
				t.Errorf("%q: %v %v", day, c.EntraSecretEnds, err)
			}
		}
	})

	t.Run("certificate", func(t *testing.T) {
		m := base()
		for from, good := range map[string]bool{"": true, " web:443 ": true, "10.0.0.1:443": true, "[2001:db8::1]:443": true, "web": false, ":443": false, "web:": false, "https://web": false} {
			m["BESFORT_CERTIFICATE_FROM"] = from
			if c, err := parse(env(m)); (err == nil) != good || good && c.CertificateFrom != strings.TrimSpace(from) {
				t.Errorf("%q: %q %v", from, c.CertificateFrom, err)
			}
		}
	})

	t.Run("only inside", func(t *testing.T) {
		m := base()
		open, err := parse(env(m))
		m["BESFORT_ONLY_INSIDE"] = "yes"
		closed, err2 := parse(env(m))
		if err != nil || err2 != nil || open.OnlyInside || !closed.OnlyInside {
			t.Fatalf("%v and %v: %v %v", open.OnlyInside, closed.OnlyInside, err, err2)
		}
	})

	t.Run("version for everybody", func(t *testing.T) {
		m := base()
		quiet, err := parse(env(m))
		m["BESFORT_SHOW_VERSION"] = "yes"
		shown, err2 := parse(env(m))
		if err != nil || err2 != nil || quiet.ShowVersion || !shown.ShowVersion {
			t.Fatalf("%v and %v: %v %v", quiet.ShowVersion, shown.ShowVersion, err, err2)
		}
	})

	t.Run("connections to the database", func(t *testing.T) {
		m := base()
		c, err := parse(env(m))
		m["BESFORT_DB_CONNECTIONS"] = "20"
		more, err2 := parse(env(m))
		if err != nil || err2 != nil || c.DBConnections != 5 || more.DBConnections != 20 {
			t.Fatalf("%d and %d: %v %v", c.DBConnections, more.DBConnections, err, err2)
		}
	})

	t.Run("google alone", func(t *testing.T) {
		m := base()
		google("Example.com, example.org")(m)
		delete(m, "BESFORT_ENTRA_CLIENT_ID")
		c, err := parse(env(m))
		if err != nil || !c.GoogleAllowed("example.com") || !c.GoogleAllowed("Example.org") || c.GoogleAllowed("sub.example.com") || c.GoogleAllowed("") {
			t.Fatalf("%+v, %v", c.GoogleDomains, err)
		}
	})

	t.Run("any directory on prod", func(t *testing.T) {
		m := base()
		m["BESFORT_STAGE"] = "prod"
		m["BESFORT_ALLOWED_TENANT_IDS"] = "*"
		c, err := parse(env(m))
		if err != nil {
			t.Fatal(err)
		}
		if !c.TenantAllowed("other") {
			t.Fatal("* must let every directory in")
		}
	})

	t.Run("any google organization on prod", func(t *testing.T) {
		m := base()
		m["BESFORT_STAGE"] = "prod"
		google("*")(m)
		c, err := parse(env(m))
		if err != nil {
			t.Fatal(err)
		}
		if !c.GoogleAllowed("other.example") {
			t.Fatal("* must let every Google organization in")
		}
	})

	t.Run("an empty list lets nobody in", func(t *testing.T) {
		if c := (Config{Stage: StageProd}); c.TenantAllowed("other") || c.GoogleAllowed("other.example") {
			t.Fatal("an empty list must allow none")
		}
	})

	t.Run("local defaults", func(t *testing.T) {
		c, err := parse(env(map[string]string{
			"BESFORT_STAGE":        "local",
			"BESFORT_DATABASE_URL": "postgres://localhost/besfort",
			"BESFORT_DEV_SIGNIN":   "1",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if c.PublicURL.String() != "http://localhost:8080" || c.SecureCookies() || c.Addr != ":8080" {
			t.Fatalf("unexpected local defaults: %+v", c)
		}
	})
}

func TestStillAllowed(t *testing.T) {
	c := Config{EntraClientID: "e", AllowedTenantIDs: []string{"ours"}, GoogleClientID: "g", GoogleDomains: []string{"example.com"}}
	if !c.StillAllowed("entra", "ours") || c.StillAllowed("entra", "gone") || c.StillAllowed("google", "ours") || c.StillAllowed("dev", "dev") {
		t.Error("only a directory that may sign in may go on")
	}
	if !c.StillAllowed("google", "example.com") || c.StillAllowed("google", "gone.example") || c.StillAllowed("entra", "example.com") {
		t.Error("only a Google organization that may sign in may go on")
	}
	c.EntraClientID, c.GoogleClientID = "", ""
	if c.StillAllowed("entra", "ours") || c.StillAllowed("google", "example.com") {
		t.Error("nobody may go on once their way to sign in is switched off")
	}
	if c.DevSignIn = true; !c.StillAllowed("dev", "dev") {
		t.Error("the sign-in for a local run is on")
	}
}

func google(domains string) func(map[string]string) {
	return func(m map[string]string) {
		m["BESFORT_GOOGLE_CLIENT_ID"], m["BESFORT_GOOGLE_CLIENT_SECRET"], m["BESFORT_GOOGLE_DOMAINS"] = "g", "s", domains
	}
}
