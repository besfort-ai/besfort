package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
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
		{"no sign-in at all", func(m map[string]string) { delete(m, "BESFORT_ENTRA_CLIENT_ID") }, "no sign-in method"},
		{"entra without any proof", func(m map[string]string) {
			m["BESFORT_DB_AUTH"] = "url"
			m["BESFORT_DATABASE_URL"] = "postgres://x"
			delete(m, "AZURE_CLIENT_ID")
		}, "needs BESFORT_ENTRA_CLIENT_SECRET or AZURE_CLIENT_ID"},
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

	t.Run("an empty list lets nobody in", func(t *testing.T) {
		if (Config{Stage: StageProd}).TenantAllowed("other") {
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
