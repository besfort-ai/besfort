// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Admins are the accounts that may sign in to a FortiGate, as its backup file has them. The FortiGate's
// API shows a reading key only a part of them, so the relay never asks for them there.
type Admins struct {
	People []Admin `json:"people"`
	Keys   []Admin `json:"api_users"` // of the API, for programs
	// SingleSignOn is true when people who have no account yet can get one with their first sign-in.
	SingleSignOn bool `json:"single_sign_on,omitempty"`
}

// Admin is one account. It says what is set, and nothing about passwords, keys, e-mail addresses or
// phone numbers.
type Admin struct {
	Name         string `json:"name"`
	Profile      string `json:"profile"`                 // empty when the backup has none, notClear when it doesn't know this one
	AllRights    bool   `json:"all_rights"`              // the profile is FortiOS's own super_admin
	OtherProfile bool   `json:"other_profile,omitempty"` // the system behind the sign-in can name another profile
	SignIn       string `json:"sign_in"`
	Everybody    bool   `json:"everybody,omitempty"` // not one person: everybody whom the other system lets in
	// LocalPassword is true when SignIn is another system or a certificate, and a password is set here too.
	LocalPassword bool `json:"also_local,omitempty"`
	SSHKey        bool `json:"also_by_ssh,omitempty"` // whoever has the key is asked for nothing else
	// SecondFactor is "none", or how the FortiGate asks for it, or notClear. Empty when SignIn isn't a
	// password here and none is set.
	SecondFactor string `json:"second_factor,omitempty"`
	// How many networks the account may sign in from. 0 means that no limit is set, nil that nobody can tell.
	Networks4 *int `json:"networks_ipv4"`
	Networks6 *int `json:"networks_ipv6"`
}

const (
	withPassword    = "password"
	withCertificate = "certificate"
	withOther       = "another system"
	withSSO         = "single sign-on"
	withKey         = "API key"
	notClear        = "not clear"
)

const (
	adminPart  = "system admin"
	apiPart    = "system api-user"
	apiTrusted = "api-user trusthost"
	// FortiOS leaves its own profiles out of this part, see ownProfiles.
	profilePart = "system accprofile"
	samlPart    = "system saml"
	cloudSSO    = "admin-forticloud-sso-login" // in the part system global
)

// ownProfiles come with FortiOS.
var ownProfiles = []string{"super_admin", "super_admin_readonly", "prof_admin"}

// secondFactors are what FortiOS knows. Anything else could be a piece of another value, from a damaged file.
var secondFactors = []string{"fortitoken", "fortitoken-cloud", "email", "sms"}

// ssoParts hold the admins that sign in through single sign-on. FortiOS writes them there at their
// first sign-in, or somebody enters them.
var ssoParts = []string{"system sso-admin", "system sso-forticloud-admin", "system sso-fortigate-cloud-admin"}

// adminParts are the parts of a backup with accounts, in the order of the report.
var adminParts = append(append([]string{adminPart}, ssoParts...), apiPart)

var accountFields = adminFields()

// adminFields are the only fields of an account whose value the relay reads. From Fortinet's command
// reference for FortiOS 7.4.8, 7.6.4 and 8.0.0.
func adminFields() map[string][]string {
	admin := []string{"accprofile", "accprofile-override", "two-factor", "remote-auth", "peer-auth", "wildcard"}
	for i := range 10 {
		admin = append(admin, fmt.Sprintf("trusthost%d", i+1), fmt.Sprintf("ip6-trusthost%d", i+1))
	}
	out := map[string][]string{adminPart: admin, apiPart: {"accprofile"}, apiTrusted: {"type", "ipv4-trusthost", "ipv6-trusthost"}}
	for _, part := range ssoParts {
		out[part] = []string{"accprofile"}
	}
	return out
}

// accountHas are the fields of an account of which the relay keeps only that they are set.
var accountHas = []string{"password", "ssh-public-key1", "ssh-public-key2", "ssh-public-key3"}

// onOrOff are the fields of an account that have only these two values.
var onOrOff = []string{"accprofile-override", "remote-auth", "peer-auth", "wildcard"}

// adminsFrom turns what the reader kept into the accounts. It is nil when the backup has none, which
// is so for a single VDOM: they belong to the whole FortiGate.
func adminsFrom(kept map[string][]map[string]any, profiles map[string]bool, sso bool) *Admins {
	out := &Admins{People: []Admin{}, Keys: []Admin{}, SingleSignOn: sso}
	for _, part := range adminParts {
		for _, e := range kept[part] {
			text := func(field string) string { s, _ := e[field].(string); return s }
			on := func(field string) bool { return text(field) == "enable" }
			a := Admin{Name: text("name"), Profile: text("accprofile"), AllRights: text("accprofile") == "super_admin", OtherProfile: on("accprofile-override")}
			if a.Profile != "" && !profiles[a.Profile] && !slices.Contains(ownProfiles, a.Profile) {
				a.Profile = notClear
			}
			switch part {
			case apiPart:
				a.SignIn = withKey
				hosts, _ := e["trusthost"].([]any)
				var v4, v6 []string
				for _, h := range hosts {
					host, _ := h.(map[string]any)
					of := func(field string) string { s, _ := host[field].(string); return s }
					switch of("type") {
					case "", "ipv4-trusthost":
						v4 = append(v4, of("ipv4-trusthost"))
					case "ipv6-trusthost":
						v6 = append(v6, of("ipv6-trusthost"))
					default:
						v4, v6 = append(v4, "?"), append(v6, "?")
					}
				}
				a.Networks4, a.Networks6 = ofKey(v4), ofKey(v6)
			case adminPart:
				var v4, v6 []string
				for i := range 10 {
					v4, v6 = append(v4, text(fmt.Sprintf("trusthost%d", i+1))), append(v6, text(fmt.Sprintf("ip6-trusthost%d", i+1)))
				}
				a.Networks4, a.Networks6 = networks(v4), networks(v6)
				switch {
				case on("remote-auth"):
					a.SignIn, a.Everybody = withOther, on("wildcard")
				case on("peer-auth"):
					a.SignIn = withCertificate
				default:
					a.SignIn = withPassword
				}
				has := func(field string) bool { return e[field] == true }
				a.LocalPassword = a.SignIn != withPassword && has("password")
				a.SSHKey = has("ssh-public-key1") || has("ssh-public-key2") || has("ssh-public-key3")
				switch factor := text("two-factor"); {
				case slices.Contains(secondFactors, factor):
					a.SecondFactor = factor
				case factor != "" && factor != "disable":
					a.SecondFactor = notClear
				case a.SignIn == withPassword || a.LocalPassword:
					a.SecondFactor = "none"
				}
			default:
				a.SignIn = withSSO
			}
			if part == apiPart {
				out.Keys = append(out.Keys, a)
			} else {
				out.People = append(out.People, a)
			}
		}
	}
	if len(out.People)+len(out.Keys) == 0 && !sso {
		return nil
	}
	return out
}

// ofKey is networks for a key. Its entries are a list, so a single one for every address lifts the
// limit. An admin has ten fields instead, and those at their default are not in use.
func ofKey(list []string) *int {
	n := networks(list)
	if n != nil && *n < len(list) {
		*n = 0
	}
	return n
}

// networks counts the entries that limit something. An empty one is at its default: every address.
func networks(list []string) *int {
	n := 0
	for _, text := range list {
		every, ok := openTo(text)
		if !ok {
			return nil
		}
		if !every {
			n++
		}
	}
	return &n
}

// openTo reports whether a network is all there is. It is not ok when nobody can read it.
func openTo(text string) (every, ok bool) {
	if text == "" {
		return true, true
	}
	if address, mask, two := strings.Cut(text, " "); two {
		a, err := netip.ParseAddr(address)
		m, err2 := netip.ParseAddr(mask)
		return err2 == nil && m.IsUnspecified(), err == nil && err2 == nil && a.Is4() && m.Is4()
	}
	p, err := netip.ParsePrefix(text)
	return err == nil && p.Bits() == 0, err == nil
}

// inTable is checks.InMarkdown for a cell of a table.
func inTable(text string) string { return strings.ReplaceAll(checks.InMarkdown(text), "|", `\|`) }

// noSecondFactor reports whether a password or an SSH key of the FortiGate's own is enough.
func (a Admin) noSecondFactor() bool { return a.SSHKey || a.SecondFactor == "none" }

// ways says in words how somebody signs in, and what is asked besides.
func (a Admin) ways() (signIn, factor string) {
	signIn, factor = a.SignIn, a.SecondFactor
	if a.Everybody {
		signIn += ", everybody it lets in"
	}
	if a.LocalPassword && a.SignIn == withOther {
		signIn += ", or the password here when that system can't be reached"
	} else if a.LocalPassword {
		signIn += ", or a password"
	}
	if a.SSHKey {
		signIn += ", or an SSH key"
	}
	switch {
	case factor == "":
		factor = "not asked by the FortiGate"
	case a.SSHKey && factor != "none":
		factor += ", but not with the SSH key"
	}
	return signIn, factor
}

// markdown writes the accounts for people. It counts what is worth a look first.
func (a *Admins) markdown(b *strings.Builder) {
	count := func(list []Admin, is func(Admin) bool) (n int) {
		for _, x := range list {
			if is(x) {
				n++
			}
		}
		return n
	}
	anywhere := func(x Admin) bool { return x.Networks4 != nil && *x.Networks4 == 0 }
	b.WriteString("## Who can sign in to the FortiGate\n\n")
	b.WriteString("This part has no severity: only you know who needs an account. Remove those that nobody needs any more. " +
		"\"All rights\" stands only beside FortiOS's own profile super_admin. Other profiles can allow a lot too, and the list doesn't judge them.\n\n")
	b.WriteString("The list has only the accounts that exist already. FortiGate Cloud can create one when somebody opens the FortiGate from there.\n\n")
	if a.SingleSignOn {
		b.WriteString("**Single sign-on is on.** Others whom that system lets in can get an account here with their first sign-in.\n\n")
	}
	if !slices.ContainsFunc(a.People, func(x Admin) bool { return x.SignIn != withSSO }) {
		b.WriteString("The backup has no admins in its part \"config system admin\". A FortiGate normally has one there, so the list may not be complete.\n\n")
	}
	if len(a.People) > 0 {
		sso := func(x Admin) bool { return x.SignIn == withSSO }
		fmt.Fprintf(b, "**Admins: %d.** With all rights: %d. With no limit for IPv4 addresses: %d. With a password or an SSH key and no second factor: %d.\n\n", len(a.People),
			count(a.People, func(x Admin) bool { return x.AllRights }), count(a.People, anywhere),
			count(a.People, Admin.noSecondFactor))
		b.WriteString("| Admin | Profile | Signs in with | Second factor | Only from IPv4 | Only from IPv6 |\n|---|---|---|---|---|---|\n")
		for _, x := range a.People {
			signIn, factor := x.ways()
			from4, from6 := from(x.Networks4), from(x.Networks6)
			if sso(x) {
				from4, from6 = "not set here", "not set here"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n", inTable(x.Name), x.profile(), signIn, factor, from4, from6)
		}
		b.WriteString("\n")
		if slices.ContainsFunc(a.People, func(x Admin) bool { return x.SignIn != withPassword }) {
			b.WriteString("Where another system checks the sign-in, it can ask for a second factor of its own. The backup doesn't say so.\n\n")
		}
	}
	if len(a.Keys) > 0 {
		fmt.Fprintf(b, "**Keys for programs: %d.** With all rights: %d. With no limit for IPv4 addresses: %d.\n\n", len(a.Keys),
			count(a.Keys, func(x Admin) bool { return x.AllRights }), count(a.Keys, anywhere))
		b.WriteString("| Key | Profile | Only from IPv4 | Only from IPv6 |\n|---|---|---|---|\n")
		for _, x := range a.Keys {
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", inTable(x.Name), x.profile(), from(x.Networks4), from(x.Networks6))
		}
		b.WriteString("\n")
	}
}

func (a Admin) profile() string {
	switch {
	case a.Profile == "":
		return "not in the backup"
	case a.AllRights:
		return a.Profile + ": all rights"
	case a.OtherProfile:
		return inTable(a.Profile) + ", or what the other system says"
	}
	return inTable(a.Profile)
}

func from(networks *int) string {
	switch {
	case networks == nil:
		return notClear
	case *networks == 0:
		return "no limit"
	case *networks == 1:
		return "1 network"
	}
	return fmt.Sprintf("%d networks", *networks)
}
