// Package config reads the service settings from environment variables.
// The same image runs with Docker Compose, on a plain server and in a container service.
// Only the managed identity options need Azure, and they are optional.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/besfort-ai/relay/pkg/link"
)

// Stage names. "local" is a developer machine and is the only stage that allows the
// built-in dev sign-in.
const (
	StageLocal = "local"
	StageDev   = "dev"
	StageTest  = "test"
	StageProd  = "prod"
)

// AnyTenant in BESFORT_ALLOWED_TENANT_IDS lets every Entra directory sign in, and in
// BESFORT_GOOGLE_DOMAINS every Google organization.
const AnyTenant = "*"

// Config holds every setting the service reads at start.
type Config struct {
	Stage     string
	Addr      string
	PublicURL *url.URL

	// DatabaseURL is a full Postgres URL. Used locally and in tests.
	DatabaseURL string
	// MigrateDatabaseURL is the address with the role that owns the tables and runs the
	// migrations. The role in DatabaseURL then needs no more rights than the app uses. Without
	// it, one role does both.
	MigrateDatabaseURL string
	// With DBAuth "azure" the service connects with PGHOST, PGDATABASE and PGUSER and a
	// fresh Entra token from its managed identity as the password. No stored password.
	DBAuth     string
	PGHost     string
	PGDatabase string
	PGUser     string
	// DBConnections is how many connections to the database the app keeps open at most.
	DBConnections int

	// AzureClientID is the client id of the app's user-assigned managed identity.
	AzureClientID string

	// Sign in with Microsoft. The app proves itself to Entra in one of two ways:
	//   - EntraClientSecret set: a client secret.
	//   - otherwise: a token from the app's managed identity (AzureClientID), trusted by a
	//     federated credential on the app registration. No secret exists. Works only when
	//     the registration and the identity are in the same directory.
	EntraClientID     string
	EntraClientSecret string
	// EntraSecretEnds is the last day of that secret, as the person who made it wrote it down. Nobody else knows it: a
	// server can't ask Microsoft. Zero when it is not set.
	EntraSecretEnds time.Time
	// AllowedTenantIDs limits sign-in to these Entra directories. Always required, so a
	// forgotten setting never lets a stranger in. AnyTenant ("*") is the explicit way to let
	// every directory in, each with its own workspace, and works only on prod.
	AllowedTenantIDs []string

	// Sign in with Google, off without GoogleClientID. GoogleDomains limits it to these
	// organizations, by the main domain of their Google account, with the same rules as above.
	GoogleClientID     string
	GoogleClientSecret string
	GoogleDomains      []string

	// DevSignIn turns on a fake identity provider for local runs. Refused on any other stage.
	DevSignIn bool

	// Proxies are the web servers in front of this one that may say who a visitor is.
	Proxies Proxies

	// OnlyInside says that the internet can't reach this server. The pages then say which AI clients can't either.
	OnlyInside bool
	// ShowVersion adds the version to /healthz, which everybody can read.
	ShowVersion bool

	// CertificateFrom is the web server in front, like web:443, that says when its certificate ends. Empty without one.
	CertificateFrom string

	// InactiveMenu are greyed-out entries of the menu that lead nowhere. Never on prod: there
	// the setting is not read, and InactiveMenuIgnored says that it was there.
	InactiveMenu        []MenuEntry
	InactiveMenuIgnored bool
}

// Proxies are networks, and names that are looked up.
type Proxies struct {
	Networks []netip.Prefix
	Names    []string
}

// MenuEntry is an inactive entry of the menu, with one sentence below its name.
type MenuEntry struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// FromEnv reads the settings and checks them.
func FromEnv() (Config, error) {
	return parse(os.Getenv)
}

func parse(get func(string) string) (Config, error) {
	c := Config{
		Stage:              strings.TrimSpace(get("BESFORT_STAGE")),
		Addr:               or(get("BESFORT_ADDR"), ":8080"),
		DatabaseURL:        get("BESFORT_DATABASE_URL"),
		MigrateDatabaseURL: get("BESFORT_MIGRATE_DATABASE_URL"),
		DBAuth:             or(get("BESFORT_DB_AUTH"), "url"),
		PGHost:             get("PGHOST"),
		PGDatabase:         get("PGDATABASE"),
		PGUser:             get("PGUSER"),
		AzureClientID:      get("AZURE_CLIENT_ID"),
		EntraClientID:      get("BESFORT_ENTRA_CLIENT_ID"),
		DevSignIn:          get("BESFORT_DEV_SIGNIN") == "1",
		OnlyInside:         get("BESFORT_ONLY_INSIDE") == "yes",
		ShowVersion:        get("BESFORT_SHOW_VERSION") == "yes",
		CertificateFrom:    strings.TrimSpace(get("BESFORT_CERTIFICATE_FROM")),

		EntraClientSecret: get("BESFORT_ENTRA_CLIENT_SECRET"),
		AllowedTenantIDs:  list(get("BESFORT_ALLOWED_TENANT_IDS")),

		GoogleClientID:     get("BESFORT_GOOGLE_CLIENT_ID"),
		GoogleClientSecret: get("BESFORT_GOOGLE_CLIENT_SECRET"),
		GoogleDomains:      list(get("BESFORT_GOOGLE_DOMAINS")),
	}

	var errs []error
	if day := strings.TrimSpace(get("BESFORT_ENTRA_SECRET_ENDS")); day != "" {
		var err error
		if c.EntraSecretEnds, err = time.Parse(time.DateOnly, day); err != nil {
			errs = append(errs, errors.New("BESFORT_ENTRA_SECRET_ENDS must be a day like 2028-12-24, or empty"))
		}
	}
	if c.CertificateFrom != "" {
		if host, port, err := net.SplitHostPort(c.CertificateFrom); err != nil || host == "" || strings.Trim(port, "0123456789") != "" || port == "" {
			errs = append(errs, errors.New("BESFORT_CERTIFICATE_FROM must be a name and a port, like web:443"))
		}
	}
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
	case err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment != "":
		// Not the value: somebody may have written a password into it.
		errs = append(errs, errors.New("BESFORT_PUBLIC_URL must be a plain origin like https://app.example.com, with no name, path, ? or # part"))
	case u.Scheme != "https" && (c.Stage != StageLocal || u.Scheme != "http"):
		errs = append(errs, errors.New("BESFORT_PUBLIC_URL must use https outside local runs"))
	case !relayCanUse(pub):
		errs = append(errs, fmt.Errorf("BESFORT_PUBLIC_URL can use http only with localhost or 127.0.0.1, because a relay connects to other computers only over https, got %q", pub))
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
		if c.MigrateDatabaseURL != "" {
			errs = append(errs, errors.New("BESFORT_MIGRATE_DATABASE_URL does not work with BESFORT_DB_AUTH=azure"))
		}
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
	if (c.GoogleClientID == "") != (c.GoogleClientSecret == "") {
		errs = append(errs, errors.New("BESFORT_GOOGLE_CLIENT_ID and BESFORT_GOOGLE_CLIENT_SECRET need each other"))
	}
	if c.EntraClientID == "" && c.GoogleClientID == "" && !c.DevSignIn {
		errs = append(errs, errors.New("no sign-in method: set BESFORT_ENTRA_CLIENT_ID or BESFORT_GOOGLE_CLIENT_ID, or BESFORT_DEV_SIGNIN=1 on a local run"))
	}
	if c.EntraClientID != "" {
		errs = append(errs, c.checkAllowed("BESFORT_ALLOWED_TENANT_IDS", "the ids of the Entra directories that may sign in", c.AllowedTenantIDs))
	}
	if c.GoogleClientID != "" {
		errs = append(errs, c.checkAllowed("BESFORT_GOOGLE_DOMAINS", "the main domains of the Google organizations that may sign in", c.GoogleDomains))
		for _, d := range c.GoogleDomains {
			if d != AnyTenant && (strings.ContainsAny(d, "@/: ") || !strings.Contains(d, ".")) {
				errs = append(errs, fmt.Errorf("BESFORT_GOOGLE_DOMAINS must be domains like example.com, separated with commas, got %q", d))
			}
		}
	}
	if c.DBConnections, err = strconv.Atoi(or(get("BESFORT_DB_CONNECTIONS"), "5")); err != nil || c.DBConnections < 2 || c.DBConnections > 100 {
		errs = append(errs, fmt.Errorf("BESFORT_DB_CONNECTIONS must be a number from 2 to 100, got %q", get("BESFORT_DB_CONNECTIONS")))
	}
	if c.Proxies, err = proxies(get("BESFORT_PROXIES")); err != nil {
		errs = append(errs, err)
	}
	if menu := strings.TrimSpace(get("BESFORT_INACTIVE_MENU")); menu != "" && c.Stage == StageProd {
		c.InactiveMenuIgnored = true
	} else if menu != "" {
		if c.InactiveMenu, err = inactiveMenu(menu); err != nil {
			errs = append(errs, fmt.Errorf(`BESFORT_INACTIVE_MENU must look like [{"name":"Example","text":"One sentence."}]: %w`, err))
		}
	}
	return c, errors.Join(errs...)
}

var hostName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)

func proxies(list string) (p Proxies, err error) {
	for _, one := range strings.Split(list, ",") {
		one = strings.TrimSpace(one)
		if ip, err := netip.ParseAddr(one); err == nil {
			ip = ip.Unmap()
			one = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		network, err := netip.ParsePrefix(one)
		switch {
		case one == "":
		case err == nil && network.Bits() > 0 && !network.Addr().Is4In6(): // with 0 everybody could say who they are
			p.Networks = append(p.Networks, network)
		case err != nil && hostName.MatchString(one) && strings.ContainsFunc(one, unicode.IsLetter):
			p.Names = append(p.Names, one)
		default:
			return p, fmt.Errorf("BESFORT_PROXIES must be addresses, networks like 10.0.0.0/24 or names, separated with commas, got %q", one)
		}
	}
	return p, nil
}

// list reads values that are separated with commas.
func list(s string) (out []string) {
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, strings.ToLower(v))
		}
	}
	return out
}

func (c Config) checkAllowed(setting, what string, allowed []string) error {
	switch all := slices.Contains(allowed, AnyTenant); {
	case len(allowed) == 0:
		return fmt.Errorf("%s is required: %s", setting, what)
	case all && c.Stage != StageProd:
		return fmt.Errorf("%s=* is only allowed on the prod stage", setting)
	case all && len(allowed) > 1:
		return fmt.Errorf("%s must be * or a list, not both", setting)
	}
	return nil
}

func inactiveMenu(list string) ([]MenuEntry, error) {
	const most, longestName, longestText = 8, 40, 120
	var menu []MenuEntry
	d := json.NewDecoder(strings.NewReader(list))
	d.DisallowUnknownFields()
	if err := d.Decode(&menu); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is something after the list")
	}
	if len(menu) > most {
		return nil, fmt.Errorf("%d entries, at most %d are allowed", len(menu), most)
	}
	for i, e := range menu {
		e.Name, e.Text = strings.TrimSpace(e.Name), strings.TrimSpace(e.Text)
		if e.Name == "" || e.Text == "" {
			return nil, fmt.Errorf("entry %d needs a name and a text", i+1)
		}
		if utf8.RuneCountInString(e.Name) > longestName || utf8.RuneCountInString(e.Text) > longestText {
			return nil, fmt.Errorf("entry %d is too long: at most %d characters for the name and %d for the text", i+1, longestName, longestText)
		}
		menu[i] = e
	}
	return menu, nil
}

// TenantAllowed reports whether an Entra directory may sign in. An empty list allows none.
func (c Config) TenantAllowed(tid string) bool {
	return slices.Contains(c.AllowedTenantIDs, AnyTenant) ||
		slices.Contains(c.AllowedTenantIDs, strings.ToLower(tid))
}

// GoogleAllowed reports whether a Google organization may sign in. An empty list allows none.
func (c Config) GoogleAllowed(domain string) bool {
	return slices.Contains(c.GoogleDomains, AnyTenant) || slices.Contains(c.GoogleDomains, strings.ToLower(domain))
}

func relayCanUse(address string) bool {
	_, err := link.Address(address)
	return err == nil
}

// StillAllowed reports whether people of an organization may still use what they connected
// earlier. idp and tid are what the organization came in with. Nobody may once their way to sign in
// is switched off, also while its list of organizations is still there.
func (c Config) StillAllowed(idp, tid string) bool {
	return idp == "entra" && c.EntraClientID != "" && c.TenantAllowed(tid) ||
		idp == "google" && c.GoogleClientID != "" && c.GoogleAllowed(tid) ||
		idp == "dev" && c.DevSignIn
}

// SecureCookies is false only for a local run over plain http.
func (c Config) SecureCookies() bool { return c.PublicURL.Scheme == "https" }

func or(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
