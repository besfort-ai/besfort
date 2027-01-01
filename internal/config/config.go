// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package config reads the relay's config file. The file names devices and
// where their credentials are; it never holds a credential itself.
package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/secrets"
)

// Config is the relay's config file.
type Config struct {
	// AuditFile is the local audit log. Default: next to the config file.
	AuditFile string `json:"audit_file,omitempty"`
	// MaxResultKB caps one tool result. Default 256.
	MaxResultKB int `json:"max_result_kb,omitempty"`
	// CallsPerMinute limits the tool calls of all AI clients together, so one person can use it up. Default: 300 for all
	// together and 60 for each person and device, and more with many devices.
	CallsPerMinute int `json:"calls_per_minute,omitempty"`
	// OpenBao is where credentials that begin with openbao: are kept. Nil means nowhere.
	OpenBao *OpenBao `json:"openbao,omitempty"`
	// Infisical is the same for infisical:.
	Infisical *Infisical `json:"infisical,omitempty"`
	// FortiGate lists the FortiGates the relay may read.
	FortiGate []FortiGate `json:"fortigate,omitempty"`
	// Switches lists the network switches the relay may read over SNMP.
	Switches []Switch `json:"switches,omitempty"`
	// SNMPDevices lists other devices that the relay may read over SNMP, of any kind and maker.
	SNMPDevices []Switch `json:"snmp_devices,omitempty"`
	// ActiveDirectory lists the domains the relay may read.
	ActiveDirectory []ActiveDirectory `json:"active_directory,omitempty"`
	// OPNsense lists the OPNsense firewalls the relay may read.
	OPNsense []OPNsense `json:"opnsense,omitempty"`
	// Veeam lists the backup servers of Veeam Backup & Replication the relay may read.
	Veeam []Veeam `json:"veeam,omitempty"`
	// UniFi lists the UniFi consoles the relay may read.
	UniFi []UniFi `json:"unifi,omitempty"`
	// APIDevices lists other devices that the relay may read over their own API, of any kind and maker.
	APIDevices []APIDevice `json:"api_devices,omitempty"`
	// Entra lists the directories of Microsoft Entra ID the relay may sign in to.
	Entra []Entra `json:"entra,omitempty"`
	// Azure lists the apps with which the relay may read subscriptions of Microsoft Azure. It signs in the same way.
	Azure []Entra `json:"azure,omitempty"`
}

// OpenBao says how the relay reads keys from the customer's own OpenBao.
type OpenBao struct {
	URL string `json:"url"`
	// Mount is the path of the key/value engine, version 2. Default "secret".
	Mount string `json:"mount,omitempty"`
	// Folder is the part of the path between the mount and the name of a secret.
	Folder    string `json:"folder,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	// RoleID is the relay's role when it signs in with AppRole. Then Credential is where the secret id
	// is kept. Without a role it is where the relay's token for OpenBao is kept.
	RoleID     string `json:"role_id,omitempty"`
	Credential string `json:"credential"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
}

// MountOrDefault returns the path of the key/value engine.
func (o OpenBao) MountOrDefault() string { return cmp.Or(o.Mount, "secret") }

// pathRE is one or more names with a slash between them. None can be "." or "..".
var (
	pathRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)
	nameInPathRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

func (o OpenBao) mistakes() []error {
	errs := keyServer("openbao", "OpenBao", "token or secret id", o.URL, o.Credential, o.PinSHA256, o.CAFile)
	for name, path := range map[string]string{"mount": o.Mount, "folder": o.Folder, "namespace": o.Namespace} {
		if path != "" && !pathRE.MatchString(path) {
			errs = append(errs, fmt.Errorf("openbao: %s may hold only letters, digits, dot, dash and underscore, with a slash between two names", name))
		}
	}
	return errs
}

// Infisical says how the relay reads keys from the customer's own Infisical.
type Infisical struct {
	URL       string `json:"url"`
	ProjectID string `json:"project_id"`
	// Environment is its short name, for example "prod".
	Environment string `json:"environment"`
	// Path is the folder of the secrets. Default "/".
	Path string `json:"path,omitempty"`
	// ClientID is the relay's machine identity, and Credential is where its client secret is kept.
	ClientID   string `json:"client_id"`
	Credential string `json:"credential"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
}

func (v Infisical) mistakes() []error {
	errs := keyServer("infisical", "Infisical", "client secret", v.URL, v.Credential, v.PinSHA256, v.CAFile)
	for name, value := range map[string]string{"project_id": v.ProjectID, "environment": v.Environment, "client_id": v.ClientID} {
		if !nameInPathRE.MatchString(value) {
			errs = append(errs, fmt.Errorf("infisical: %s is missing, or holds something else than letters, digits, dot, dash and underscore", name))
		}
	}
	if path := strings.Trim(v.Path, "/"); path != "" && !pathRE.MatchString(path) {
		errs = append(errs, errors.New("infisical: path may hold only letters, digits, dot, dash and underscore, with a slash between two names"))
	}
	return errs
}

// keyServer checks what the parts for the servers with keys have in common.
func keyServer(part, name, own, address, credential, pin, caFile string) []error {
	var errs []error
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		errs = append(errs, fmt.Errorf("%s: url must be just https://host[:port], without anything behind it", part))
	}
	switch {
	case credential == "":
		errs = append(errs, fmt.Errorf("%s: credential is missing: it says where the relay's own %s for %s is kept", part, own, name))
	case onServer(credential) != "":
		errs = append(errs, fmt.Errorf("%s: the relay's own credential can't be in %s itself: keep it on this computer", part, onServer(credential)))
	default:
		if err := secrets.ForDevice(credential); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", part, err))
		}
	}
	if pin != "" && caFile != "" {
		errs = append(errs, fmt.Errorf("%s: set pin_sha256 or ca_file, not both", part))
	}
	return errs
}

// onServer names the server a credential is on, or nothing when it is on this computer.
func onServer(credential string) string {
	switch place, _, _ := strings.Cut(credential, ":"); place {
	case "openbao":
		return "OpenBao"
	case "infisical":
		return "Infisical"
	}
	return ""
}

// FortiGate is one device entry.
type FortiGate struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	VDOM string `json:"vdom,omitempty"`
	// Credential is a reference such as keychain:fortigate-fw1 (see package secrets).
	Credential string `json:"credential"`
	// PinSHA256 is the SHA-256 fingerprint of the device certificate.
	PinSHA256 string `json:"pin_sha256,omitempty"`
	// CAFile is a PEM file with the CA that signed the device certificate.
	CAFile string `json:"ca_file,omitempty"`
	// TimeoutSeconds per request. Default 20.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	// HideUsersAndPublicAddresses keeps users, e-mail addresses and public IP addresses in the relay,
	// and leaves comments out.
	HideUsersAndPublicAddresses bool `json:"hide_users_and_public_addresses,omitempty"`
}

// Timeout returns the request timeout.
func (f FortiGate) Timeout() time.Duration { return timeout(f.TimeoutSeconds) }

// ActiveDirectory is one domain entry.
type ActiveDirectory struct {
	Name string `json:"name"`
	// URL is ldaps://host[:port] of a domain controller.
	URL string `json:"url"`
	// User is the read-only account, such as besfort@example.lan. Its password is the credential.
	User string `json:"user"`
	// Credential, PinSHA256, CAFile and TimeoutSeconds are the same as for a FortiGate.
	Credential     string `json:"credential"`
	PinSHA256      string `json:"pin_sha256,omitempty"`
	CAFile         string `json:"ca_file,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Timeout returns the time to wait for one answer.
func (a ActiveDirectory) Timeout() time.Duration { return timeout(a.TimeoutSeconds) }

// OPNsense is one firewall. The user is the first part of an API key, and the credential its secret.
type OPNsense ActiveDirectory

// Timeout returns the time to wait for one answer.
func (o OPNsense) Timeout() time.Duration { return timeout(o.TimeoutSeconds) }

// Veeam is one backup server. The user is the client ID of the application made for the relay, and the credential its secret.
type Veeam struct {
	ActiveDirectory
	// HideUsersAndPublicAddresses is the same as for a FortiGate.
	HideUsersAndPublicAddresses bool `json:"hide_users_and_public_addresses,omitempty"`
}

// APIDevice is a device in the own network that the relay has no reader for. The credential is a key that can only read.
type APIDevice struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Header is the name of the header that the key goes into. Without it, the key goes out as "Authorization: Bearer".
	Header string `json:"header,omitempty"`
	// User is for a device that wants a user and a password. The credential is then the password.
	User string `json:"user,omitempty"`
	// Credential, PinSHA256, CAFile and TimeoutSeconds are the same as for a FortiGate.
	Credential     string `json:"credential"`
	PinSHA256      string `json:"pin_sha256,omitempty"`
	CAFile         string `json:"ca_file,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Timeout returns the time limit per request.
func (d APIDevice) Timeout() time.Duration { return timeout(d.TimeoutSeconds) }

// UniFi is one console in the own network. The credential is an API key.
type UniFi struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Credential, PinSHA256, CAFile and TimeoutSeconds are the same as for a FortiGate.
	Credential     string `json:"credential"`
	PinSHA256      string `json:"pin_sha256,omitempty"`
	CAFile         string `json:"ca_file,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	// HideUsersAndPublicAddresses is the same as for a FortiGate. Users are the names of connected clients.
	HideUsersAndPublicAddresses bool `json:"hide_users_and_public_addresses,omitempty"`
}

// Timeout returns the time to wait for one answer.
func (u UniFi) Timeout() time.Duration { return timeout(u.TimeoutSeconds) }

// Entra is one app of the relay in a directory of Microsoft Entra ID. Its address is always Microsoft's own, so there is none here.
type Entra struct {
	Name string `json:"name"`
	// DirectoryID and ApplicationID are the two IDs that Microsoft's portal shows for the app of the relay.
	DirectoryID   string `json:"directory_id"`
	ApplicationID string `json:"application_id"`
	// Credential is where the key is, and CertificateFile the certificate that belongs to it. besfort entra-key makes both.
	Credential      string `json:"credential"`
	CertificateFile string `json:"certificate_file"`
	// HideUsersAndPublicAddresses is the same as for a FortiGate.
	HideUsersAndPublicAddresses bool `json:"hide_users_and_public_addresses,omitempty"`
}

func timeout(seconds int) time.Duration {
	if seconds <= 0 {
		return 20 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

// Switch is one network switch, or another device that the relay reads over SNMP. The three credentials are references such as keychain:sw1-auth.
type Switch struct {
	Name    string `json:"name"`
	Address string `json:"address"` // host, or host:port when the port is not 161
	// For SNMPv3. Auth is sha224, sha256 (the default), sha384 or sha512, or sha1 for a switch that
	// has nothing better. Priv is aes128 (the default) or aes256.
	User           string `json:"user,omitempty"`
	Auth           string `json:"auth,omitempty"`
	AuthCredential string `json:"auth_credential,omitempty"`
	Priv           string `json:"priv,omitempty"`
	PrivCredential string `json:"priv_credential,omitempty"`
	// AllowUnencrypted has to be set for SNMPv2c, which protects nothing. The community then
	// takes the place of the user.
	AllowUnencrypted    bool   `json:"allow_unencrypted_snmp_v2c,omitempty"`
	CommunityCredential string `json:"community_credential,omitempty"`
	// TimeoutSeconds per request. Default 10.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// Timeout returns the request timeout.
func (s Switch) Timeout() time.Duration {
	if s.TimeoutSeconds <= 0 {
		return 10 * time.Second
	}
	return time.Duration(s.TimeoutSeconds) * time.Second
}

func (s Switch) mistakes(what string) []error {
	var errs []error
	if s.Address == "" {
		errs = append(errs, fmt.Errorf("address is missing: the name or the IP address of the %s, for example 192.0.2.10", what))
	}
	if strings.Contains(s.Address, "/") {
		errs = append(errs, errors.New("address must be only the name or the IP address, such as 192.168.1.2, and the port when it is not 161"))
	}
	v3 := s.User != "" || s.AuthCredential != "" || s.PrivCredential != "" || s.Auth != "" || s.Priv != ""
	switch {
	case s.AllowUnencrypted && v3:
		errs = append(errs, fmt.Errorf("allow_unencrypted_snmp_v2c is for a %s without SNMPv3: remove it, or remove user, auth, auth_credential, priv and priv_credential", what))
	case s.AllowUnencrypted && s.CommunityCredential == "":
		errs = append(errs, errors.New("community_credential is missing: it says where the community is kept, for example keychain:sw1-community"))
	case s.AllowUnencrypted:
	case s.CommunityCredential != "":
		errs = append(errs, errors.New("a community is for SNMPv2c, which sends it and every answer unencrypted: use SNMPv3 with user, auth_credential and priv_credential, or set allow_unencrypted_snmp_v2c to true"))
	default:
		for _, f := range []struct{ name, value, what string }{
			{"user", s.User, "the SNMPv3 user that you made on the " + what + " for the relay"},
			{"auth_credential", s.AuthCredential, "it says where the password for the sign-in is kept, for example keychain:sw1-auth"},
			{"priv_credential", s.PrivCredential, "it says where the password for the encryption is kept, for example keychain:sw1-priv"},
		} {
			if f.value == "" {
				errs = append(errs, fmt.Errorf("%s is missing: %s", f.name, f.what))
			}
		}
	}
	return errs
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// DefaultPath is where the relay looks for its config when none is given.
func DefaultPath() string {
	if runtime.GOOS == "windows" {
		return windowsPath()
	}
	if runtime.GOOS == "linux" && os.Getuid() == 0 {
		return "/etc/besfort/relay/config.json"
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "besfort", "relay", "config.json")
}

// errControl is for a path such as "C:\new\test", which JSON reads as a line break and a tab.
var errControl = errors.New(`in a path, \ has to stand twice, as in "C:\\Besfort\\audit.jsonl"`)

func hasControl(path string) bool {
	return strings.ContainsFunc(path, unicode.IsControl)
}

// Load reads and checks a config file. Unknown fields are an error, so a
// mistyped option or a pasted token is caught.
func Load(path string) (*Config, error) {
	c, err := Read(path)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

// whatToDo says how somebody gets to a config that can be read.
func whatToDo(path string, err error) string {
	if info, e := os.Stat(path); e == nil && info.IsDir() {
		return `: this is a folder. Name the file in it, for example "besfort --config FOLDER/config.json check"`
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return `: "besfort init" makes one. If yours is in another place, name it: besfort --config FILE check`
	case errors.Is(err, os.ErrPermission):
		return ": this user may not read it. Run a command as the user who made the file, such as root or an administrator. For a service, give its user the right to read the file"
	}
	return ""
}

// Read is Load without the look at the values, for somebody who does that too.
func Read(path string) (*Config, error) {
	b, err := secrets.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w%s", err, whatToDo(path, err))
	}
	var c Config
	if err := decode(b, &c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if hasControl(c.AuditFile) {
		return nil, fmt.Errorf("config %s: audit_file: %w", path, errControl)
	}
	if c.AuditFile == "" {
		c.AuditFile = filepath.Join(filepath.Dir(path), "audit.jsonl")
	} else if !filepath.IsAbs(c.AuditFile) {
		c.AuditFile = filepath.Join(filepath.Dir(path), c.AuditFile)
	}
	caFile := func(kind, name string, i int, file *string) error {
		if hasControl(*file) {
			return fmt.Errorf("config %s: %s: ca_file: %w", path, which(kind, name, i), errControl)
		}
		if *file != "" && !filepath.IsAbs(*file) {
			*file = filepath.Join(filepath.Dir(path), *file)
		}
		return nil
	}
	for i := range c.FortiGate {
		if err := caFile("fortigate", c.FortiGate[i].Name, i, &c.FortiGate[i].CAFile); err != nil {
			return nil, err
		}
	}
	for i := range c.ActiveDirectory {
		if err := caFile("active_directory", c.ActiveDirectory[i].Name, i, &c.ActiveDirectory[i].CAFile); err != nil {
			return nil, err
		}
	}
	for i := range c.OPNsense {
		if err := caFile("opnsense", c.OPNsense[i].Name, i, &c.OPNsense[i].CAFile); err != nil {
			return nil, err
		}
	}
	for i := range c.Veeam {
		if err := caFile("veeam", c.Veeam[i].Name, i, &c.Veeam[i].CAFile); err != nil {
			return nil, err
		}
	}
	for i := range c.APIDevices {
		if err := caFile("api_devices", c.APIDevices[i].Name, i, &c.APIDevices[i].CAFile); err != nil {
			return nil, err
		}
	}
	for i := range c.UniFi {
		if err := caFile("unifi", c.UniFi[i].Name, i, &c.UniFi[i].CAFile); err != nil {
			return nil, err
		}
	}
	for _, part := range c.apps() {
		for i := range part.apps {
			file := &part.apps[i].CertificateFile
			if hasControl(*file) {
				return nil, fmt.Errorf("config %s: %s: certificate_file: %w", path, which(part.kind, part.apps[i].Name, i), errControl)
			}
			if *file != "" && !filepath.IsAbs(*file) {
				*file = filepath.Join(filepath.Dir(path), *file)
			}
		}
	}
	if c.OpenBao != nil && hasControl(c.OpenBao.CAFile) || c.Infisical != nil && hasControl(c.Infisical.CAFile) {
		return nil, fmt.Errorf("config %s: ca_file of the server with the keys: %w", path, errControl)
	}
	if c.OpenBao != nil && c.OpenBao.CAFile != "" && !filepath.IsAbs(c.OpenBao.CAFile) {
		c.OpenBao.CAFile = filepath.Join(filepath.Dir(path), c.OpenBao.CAFile)
	}
	if c.Infisical != nil && c.Infisical.CAFile != "" && !filepath.IsAbs(c.Infisical.CAFile) {
		c.Infisical.CAFile = filepath.Join(filepath.Dir(path), c.Infisical.CAFile)
	}
	return &c, nil
}

// which names a device in a message: by its name only when it has the form of a name. Anything else could be a key somebody pasted.
func which(kind, name string, i int) string {
	if nameRE.MatchString(name) {
		return fmt.Sprintf("%s %q", kind, name)
	}
	return kind + " " + Shown(name, i)
}

// Shown is the name of a device for a message, or its number when it doesn't have the form of a name.
func Shown(name string, i int) string {
	if nameRE.MatchString(name) {
		return name
	}
	return fmt.Sprintf("number %d", i+1)
}

// Validate checks the values.
func (c *Config) Validate() error { return errors.Join(c.Mistakes()...) }

// Mistakes are the errors of Validate, one by one.
func (c *Config) Mistakes() []error {
	var errs []error
	if c.MaxResultKB < 0 || c.MaxResultKB > 4096 {
		errs = append(errs, errors.New("max_result_kb must be between 1 and 4096"))
	}
	if c.CallsPerMinute < 0 || c.CallsPerMinute > 600 {
		errs = append(errs, errors.New("calls_per_minute must be between 1 and 600"))
	}
	if c.OpenBao != nil {
		errs = append(errs, c.OpenBao.mistakes()...)
	}
	if c.Infisical != nil {
		errs = append(errs, c.Infisical.mistakes()...)
		if c.OpenBao != nil && c.OpenBao.Credential != "" && strings.EqualFold(c.OpenBao.Credential, c.Infisical.Credential) {
			errs = append(errs, errors.New("openbao and infisical have the same credential, so each would get the secret that opens the other: give each its own"))
		}
	}
	seen := map[string]bool{} // over all kinds of devices, because a call names only the device
	checkName := func(where, name string) {
		if !nameRE.MatchString(name) {
			errs = append(errs, fmt.Errorf("%s: name must be lowercase letters, digits, dash or underscore", where))
		}
		if seen[name] {
			errs = append(errs, fmt.Errorf("%s: name used twice: give each device its own", where))
		}
		seen[name] = true
	}
	check := func(where, example, name, url, credential, pin, caFile string) { // what is reached over TLS
		checkName(where, name)
		if url == "" {
			errs = append(errs, fmt.Errorf("%s: url is missing: the address of the device, for example %s", where, example))
		}
		if credential == "" {
			example := "fw1"
			if nameRE.MatchString(name) { // anything else could be a key that somebody pasted
				example = name
			}
			errs = append(errs, fmt.Errorf("%s: credential is missing: it says where the key or password is kept, for example keychain:%s", where, example))
		}
		if err := c.forDevice(credential); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if pin != "" && caFile != "" {
			errs = append(errs, fmt.Errorf("%s: set pin_sha256 or ca_file, not both", where))
		}
	}
	hides := func(where, name string, on bool) {
		if on && guard.HasPublicAddress(name) {
			errs = append(errs, fmt.Errorf("%s: with hide_users_and_public_addresses, name can't have a public address in it: an AI client gets the name and asks with it", where))
		}
	}
	for i, f := range c.FortiGate {
		where := which("fortigate", f.Name, i)
		check(where, "https://192.0.2.1", f.Name, f.URL, f.Credential, f.PinSHA256, f.CAFile)
		hides(where, f.Name, f.HideUsersAndPublicAddresses)
	}
	overSNMP := func(kind, what string, i int, s Switch) {
		where := which(kind, s.Name, i)
		checkName(where, s.Name)
		all := s.mistakes(what)
		for _, ref := range []string{s.AuthCredential, s.PrivCredential, s.CommunityCredential} {
			if err := c.forDevice(ref); err != nil {
				all = append(all, err)
			}
		}
		for _, err := range all {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
	}
	for i, s := range c.Switches {
		overSNMP("switch", "switch", i, s)
	}
	for i, s := range c.SNMPDevices {
		overSNMP("snmp_devices", "device", i, s)
	}
	withUser := func(where, example, user string, a ActiveDirectory) {
		check(where, example, a.Name, a.URL, a.Credential, a.PinSHA256, a.CAFile)
		if a.User == "" {
			errs = append(errs, fmt.Errorf("%s: user is missing: %s", where, user))
		}
	}
	users := map[string]bool{}
	for i, a := range c.ActiveDirectory {
		where := which("active_directory", a.Name, i)
		withUser(where, "ldaps://dc1.example.lan", "the account of the relay, for example besfort@example.lan", a)
		if hasControl(a.User) {
			errs = append(errs, fmt.Errorf(`%s: user: \ has to stand twice, as in "OFFICE\\besfort"`, where))
		} else if a.User != "" && !strings.ContainsAny(a.User, `@\=`) { // the third one is a whole name such as CN=besfort,DC=example,DC=lan
			errs = append(errs, fmt.Errorf(`%s: user needs the domain, too: besfort@example.lan, or "EXAMPLE\\besfort" with \ twice`, where))
		}
		// The relay stops after a wrong password, but it counts for each entry.
		if user := strings.ToLower(a.User); user != "" && users[user] {
			errs = append(errs, fmt.Errorf("%s: another entry has the same user; one entry for each domain is enough, and with two of them a wrong password could lock the account", where))
		} else {
			users[user] = true
		}
	}
	for i, o := range c.OPNsense {
		withUser(which("opnsense", o.Name, i), "https://192.0.2.1", "the key from the file of the API key, without key= in front", ActiveDirectory(o))
	}
	for i, v := range c.Veeam {
		where := which("veeam", v.Name, i)
		withUser(where, "https://192.0.2.1:9419", "the clientId of the application that you made in Veeam", v.ActiveDirectory)
		hides(where, v.Name, v.HideUsersAndPublicAddresses)
	}
	for i, u := range c.UniFi {
		where := which("unifi", u.Name, i)
		check(where, "https://192.0.2.1", u.Name, u.URL, u.Credential, u.PinSHA256, u.CAFile)
		hides(where, u.Name, u.HideUsersAndPublicAddresses)
	}
	asked := map[string]bool{}
	for i, d := range c.APIDevices {
		where := which("api_devices", d.Name, i)
		if to := strings.TrimSuffix(strings.ToLower(devicetls.Host(d.URL)), ":443"); to != "" && asked[to] {
			errs = append(errs, fmt.Errorf("%s: another entry in api_devices has the same address. Remove one of the two", where))
		} else {
			asked[to] = true
		}
		check(where, "https://192.0.2.1", d.Name, d.URL, d.Credential, d.PinSHA256, d.CAFile)
		if d.Header != "" && d.User != "" {
			errs = append(errs, fmt.Errorf("%s: set header or user, not both", where))
		}
		if c.hasReader(d.URL) {
			errs = append(errs, fmt.Errorf("%s: another entry reads the device at this address already, with the reader that the relay has for it. Remove one of the two", where))
		}
	}
	for _, part := range c.apps() {
		for i, e := range part.apps {
			where := which(part.kind, e.Name, i)
			checkName(where, e.Name)
			for _, f := range []struct{ name, value, what string }{
				{"directory_id", e.DirectoryID, "Microsoft's portal shows it on the page of the app, as Directory (tenant) ID"},
				{"application_id", e.ApplicationID, "Microsoft's portal shows it on the page of the app, as Application (client) ID"},
				{"credential", e.Credential, "besfort entra-key makes the key and says what to write here"},
				{"certificate_file", e.CertificateFile, "besfort entra-key writes this file and says where it is"},
			} {
				if f.value == "" {
					errs = append(errs, fmt.Errorf("%s: %s is missing: %s", where, f.name, f.what))
				}
			}
			if err := c.forDevice(e.Credential); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
			}
			hides(where, e.Name, e.HideUsersAndPublicAddresses)
		}
	}
	return errs
}

// forDevice refuses a credential that must not go to a device, or that nobody can find.
func (c *Config) forDevice(ref string) error {
	opens := map[string]string{} // the relay's own credential for each server with keys
	if c.OpenBao != nil {
		opens["OpenBao"] = c.OpenBao.Credential
	}
	if c.Infisical != nil {
		opens["Infisical"] = c.Infisical.Credential
	}
	for server, own := range opens {
		if ref != "" && strings.EqualFold(ref, own) {
			return fmt.Errorf("its credential is the one that opens %s, and the device would get it: name the device's own key, for example %s:fortigate-fw1", server, strings.ToLower(server))
		}
	}
	if server := onServer(ref); server != "" {
		if _, ok := opens[server]; !ok {
			return fmt.Errorf("the credential is in %s, but the config has no part %q that says where that is", server, strings.ToLower(server))
		}
	}
	return secrets.ForDevice(ref)
}

// hasReader reports whether a device at this address stands in the config with a reader of its own, on any port.
func (c *Config) hasReader(address string) bool {
	host := func(address string) string {
		if !strings.Contains(address, "//") {
			address = "//" + address
		}
		u, err := url.Parse(address)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	var others []string
	for _, d := range c.FortiGate {
		others = append(others, d.URL)
	}
	for _, d := range c.OPNsense {
		others = append(others, d.URL)
	}
	for _, d := range c.Veeam {
		others = append(others, d.URL)
	}
	for _, d := range c.UniFi {
		others = append(others, d.URL)
	}
	for _, d := range c.ActiveDirectory {
		others = append(others, d.URL)
	}
	own := host(address)
	return own != "" && slices.ContainsFunc(others, func(other string) bool { return host(other) == own })
}

// Devices returns how many devices the config has.
func (c *Config) Devices() int {
	return len(c.FortiGate) + len(c.Switches) + len(c.SNMPDevices) + len(c.ActiveDirectory) + len(c.OPNsense) + len(c.Veeam) + len(c.UniFi) + len(c.APIDevices) + len(c.Entra) + len(c.Azure)
}

type apps struct {
	kind string // the name of the part in the config
	apps []Entra
}

// apps are the parts of the config that have the form of Entra.
func (c *Config) apps() []apps { return []apps{{"entra", c.Entra}, {"azure", c.Azure}} }

// MaxResultBytes returns the result cap in bytes.
func (c *Config) MaxResultBytes() int {
	if c.MaxResultKB <= 0 {
		return 256 << 10
	}
	return c.MaxResultKB << 10
}
