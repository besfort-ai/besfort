// Package config reads the service settings from environment variables.
// The same image runs with Docker Compose, on a plain server and in a container service.
// Only the managed identity options need Azure, and they are optional.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
)

// Stage names. "local" is a developer machine and is the only stage that allows the
// built-in dev sign-in.
const (
	StageLocal = "local"
	StageDev   = "dev"
	StageTest  = "test"
	StageProd  = "prod"
)

// AnyTenant in BESFORT_ALLOWED_TENANT_IDS lets every Entra directory sign in.
const AnyTenant = "*"

// Config holds every setting the service reads at start.
type Config struct {
	Stage     string
	Addr      string
	PublicURL *url.URL

	// DatabaseURL is a full Postgres URL. Used locally and in tests.
	DatabaseURL string
	// With DBAuth "azure" the service connects with PGHOST, PGDATABASE and PGUSER and a
	// fresh Entra token from its managed identity as the password. No stored password.
	DBAuth     string
	PGHost     string
	PGDatabase string
	PGUser     string

	// AzureClientID is the client id of the app's user-assigned managed identity.
	AzureClientID string

	// Sign in with Microsoft. The app proves itself to Entra in one of two ways:
	//   - EntraClientSecret set: a client secret.
	//   - otherwise: a token from the app's managed identity (AzureClientID), trusted by a
	//     federated credential on the app registration. No secret exists. Works only when
	//     the registration and the identity are in the same directory.
	EntraClientID     string
	EntraClientSecret string
	// AllowedTenantIDs limits sign-in to these Entra directories. Always required, so a
	// forgotten setting never lets a stranger in. AnyTenant ("*") is the explicit way to let
	// every directory in, each with its own workspace, and works only on prod.
	AllowedTenantIDs []string

	// DevSignIn turns on a fake identity provider for local runs. Refused on any other stage.
	DevSignIn bool
}

// FromEnv reads the settings and checks them.
func FromEnv() (Config, error) {
	return parse(os.Getenv)
}

func parse(get func(string) string) (Config, error) {
	c := Config{
		Stage:         strings.TrimSpace(get("BESFORT_STAGE")),
		Addr:          or(get("BESFORT_ADDR"), ":8080"),
		DatabaseURL:   get("BESFORT_DATABASE_URL"),
		DBAuth:        or(get("BESFORT_DB_AUTH"), "url"),
		PGHost:        get("PGHOST"),
		PGDatabase:    get("PGDATABASE"),
		PGUser:        get("PGUSER"),
		AzureClientID: get("AZURE_CLIENT_ID"),
		EntraClientID: get("BESFORT_ENTRA_CLIENT_ID"),
		DevSignIn:     get("BESFORT_DEV_SIGNIN") == "1",

		EntraClientSecret: get("BESFORT_ENTRA_CLIENT_SECRET"),
	}
	for _, t := range strings.Split(get("BESFORT_ALLOWED_TENANT_IDS"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			c.AllowedTenantIDs = append(c.AllowedTenantIDs, strings.ToLower(t))
		}
	}

	var errs []error
	switch c.Stage {
	case StageLocal, StageDev, StageTest, StageProd:
	default:
		errs = append(errs, fmt.Errorf("BESFORT_STAGE must be local, dev, test or prod, got %q", c.Stage))
	}

	pub := get("BESFORT_PUBLIC_URL")
	if pub == "" && c.Stage == StageLocal {
		pub = "http://localhost:8080"
	}
	u, err := url.Parse(pub)
	switch {
	case pub == "":
		errs = append(errs, errors.New("BESFORT_PUBLIC_URL is required"))
	case err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "":
		errs = append(errs, fmt.Errorf("BESFORT_PUBLIC_URL must be a plain origin like https://app.example.com, got %q", pub))
	case u.Scheme != "https" && (c.Stage != StageLocal || u.Scheme != "http"):
		errs = append(errs, errors.New("BESFORT_PUBLIC_URL must use https outside local runs"))
	default:
		u.Path = ""
		c.PublicURL = u
	}

	switch c.DBAuth {
	case "url":
		if c.DatabaseURL == "" {
			errs = append(errs, errors.New("BESFORT_DATABASE_URL is required when BESFORT_DB_AUTH is url"))
		}
	case "azure":
		if c.PGHost == "" || c.PGDatabase == "" || c.PGUser == "" || c.AzureClientID == "" {
			errs = append(errs, errors.New("BESFORT_DB_AUTH=azure needs PGHOST, PGDATABASE, PGUSER and AZURE_CLIENT_ID"))
		}
	default:
		errs = append(errs, fmt.Errorf("BESFORT_DB_AUTH must be url or azure, got %q", c.DBAuth))
	}

	if c.DevSignIn && c.Stage != StageLocal {
		errs = append(errs, errors.New("BESFORT_DEV_SIGNIN is only allowed on the local stage"))
	}
	if c.EntraClientID != "" && c.EntraClientSecret == "" && c.AzureClientID == "" {
		errs = append(errs, errors.New("BESFORT_ENTRA_CLIENT_ID needs BESFORT_ENTRA_CLIENT_SECRET or AZURE_CLIENT_ID (the managed identity that proves the app to Entra)"))
	}
	if c.EntraClientSecret != "" && c.EntraClientID == "" {
		errs = append(errs, errors.New("BESFORT_ENTRA_CLIENT_SECRET is set but BESFORT_ENTRA_CLIENT_ID is not"))
	}
	if c.EntraClientID == "" && !c.DevSignIn {
		errs = append(errs, errors.New("no sign-in method: set BESFORT_ENTRA_CLIENT_ID, or BESFORT_DEV_SIGNIN=1 on a local run"))
	}
	if c.EntraClientID != "" {
		switch all := slices.Contains(c.AllowedTenantIDs, AnyTenant); {
		case len(c.AllowedTenantIDs) == 0:
			errs = append(errs, errors.New("BESFORT_ALLOWED_TENANT_IDS is required: the ids of the Entra directories that may sign in"))
		case all && c.Stage != StageProd:
			errs = append(errs, errors.New("BESFORT_ALLOWED_TENANT_IDS=* is only allowed on the prod stage"))
		case all && len(c.AllowedTenantIDs) > 1:
			errs = append(errs, errors.New("BESFORT_ALLOWED_TENANT_IDS must be * or a list of ids, not both"))
		}
	}
	return c, errors.Join(errs...)
}

// TenantAllowed reports whether an Entra directory may sign in. An empty list allows none.
func (c Config) TenantAllowed(tid string) bool {
	return slices.Contains(c.AllowedTenantIDs, AnyTenant) ||
		slices.Contains(c.AllowedTenantIDs, strings.ToLower(tid))
}

// SecureCookies is false only for a local run over plain http.
func (c Config) SecureCookies() bool { return c.PublicURL.Scheme == "https" }

func or(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
