// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/relay/internal/guard"
)

// Account is a person, a computer, a group or another member of a group.
type Account struct {
	Name          string     `json:"name"`
	Kind          string     `json:"kind"`
	DisplayName   string     `json:"display_name,omitempty"`
	SignInName    string     `json:"sign_in_name,omitempty"`
	DN            string     `json:"dn"`
	Description   string     `json:"description,omitempty"`
	Disabled      *bool      `json:"disabled,omitempty"` // nil: unknown, or something that nobody can disable
	Locked        bool       `json:"locked,omitempty"`
	NeverExpires  bool       `json:"pwd_never_expires,omitempty"`
	MustChange    bool       `json:"pwd_must_change,omitempty"`
	PwdLastSet    *time.Time `json:"pwd_last_set,omitempty"`
	LastSignIn    *time.Time `json:"last_sign_in,omitempty"`
	Created       *time.Time `json:"created,omitempty"`
	StateUnknown  bool       `json:"state_unknown,omitempty"`   // the relay's account may not read whether it is disabled
	SignInUnknown bool       `json:"sign_in_unknown,omitempty"` // nobody told the relay when, and not that there was none
	DNSName       string     `json:"dns_name,omitempty"`
	System        string     `json:"system,omitempty"`
	SystemVersion string     `json:"system_version,omitempty"`
	SupportEnded  string     `json:"support_ended,omitempty"`
	SupportEnds   string     `json:"support_ends,omitempty"`
	SupportUnsure bool       `json:"support_unknown,omitempty"` // nobody knows here whether it still gets updates
	DomainControl bool       `json:"domain_controller,omitempty"`
	sent          string     // the name of the account as the domain controller sent it, or empty
	cn            string
	sid           []byte
	flags         int64  // userAccountControl
	release       string // such as "version 24H2"
	service       bool   // has a service principal name
	signInAhead   bool   // the date of the last sign-in is in the future, so SignInUnknown is true
	noComputer    bool   // stands for a cluster or a cloud service, not for one computer
	serves        bool   // has a service name that a computer doesn't give itself
	// The description looks very much like one with a password. More than these are left out.
	passwordInText bool
	// textMark is a fingerprint of such a description, to notice another one. The text itself isn't kept.
	textMark string
}

// Group is one group, without its members.
type Group struct {
	Name        string `json:"name"`
	DN          string `json:"dn"`
	Description string `json:"description,omitempty"`
	Scope       string `json:"scope"`
	Security    bool   `json:"security"` // false: only a mailing list
	cn          string
}

// Kinds of accounts.
const (
	kindUser     = "user"
	kindComputer = "computer"
	kindGroup    = "group"
	kindService  = "service account"
	kindForeign  = "account of another domain"
	kindBuiltin  = "built-in identity"
	kindHidden   = "not readable" // the relay's account sees it, but not what it is
)

// builtinNames are identities that stand for many people at once. A group holds only their number.
var builtinNames = map[string]string{
	"S-1-1-0": "Everyone", "S-1-5-2": "Network", "S-1-5-4": "Interactive", "S-1-5-7": "Anonymous Logon", "S-1-5-9": "Enterprise Domain Controllers",
	"S-1-5-11": "Authenticated Users", "S-1-5-14": "Remote Interactive Logon", "S-1-5-15": "This Organization", "S-1-5-17": "IUSR", "S-1-5-18": "System",
}

// lastDay is the last time that fits into an answer: JSON has four digits for the year.
var lastDay = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

// fileTime reads a time in steps of 100 nanoseconds since 1601. It is nil for never. A later one than lastDay
// becomes lastDay, which is in the future too.
func fileTime(e *ldap.Entry, attribute string) (*time.Time, error) {
	n, _, err := number(e, attribute)
	if err != nil || n <= 0 || n == math.MaxInt64 {
		return nil, err
	}
	t := time.Unix(n/10_000_000-11644473600, 0).UTC()
	if t.After(lastDay) {
		t = lastDay
	}
	return &t, nil
}

var accountAttributes = []string{
	"objectClass", "objectSid", "sAMAccountName", "cn", "displayName", "userPrincipalName", "description", "whenCreated",
	"userAccountControl", "msDS-User-Account-Control-Computed", "pwdLastSet", "lastLogonTimestamp", "lastLogon",
	"dNSHostName", "operatingSystem", "operatingSystemVersion", "servicePrincipalName",
}

// account reads one entry. The names and the system are there even when it returns an error. A missing date means "never" only when the domain passes on sign-ins.
func (s *session) account(e *ldap.Entry) (Account, error) {
	text := e.GetEqualFoldAttributeValue
	a := Account{
		Name: strings.TrimSuffix(text("sAMAccountName"), "$"), DisplayName: text("displayName"), SignInName: text("userPrincipalName"), DN: e.DN,
		Description: description(text("description")), DNSName: text("dNSHostName"), System: text("operatingSystem"),
		SystemVersion: text("operatingSystemVersion"), sid: e.GetEqualFoldRawAttributeValue("objectSid"),
		service: text("servicePrincipalName") != "",
	}
	a.sent, a.cn = text("sAMAccountName"), text("cn")
	if a.Name == "" {
		a.Name = firstName(e.DN)
	}
	// The accounts for the sign-in with Microsoft Entra ID have these names everywhere.
	a.noComputer = strings.EqualFold(a.Name, "AZUREADSSOACC") || strings.EqualFold(a.Name, "AzureADKerberos")
	for _, name := range e.GetEqualFoldAttributeValues("servicePrincipalName") {
		kind, host, _ := strings.Cut(strings.ToLower(name), "/")
		switch {
		case kind == "msclustervirtualserver" || kind == "cifs" && strings.HasSuffix(host, ".file.core.windows.net"):
			a.noComputer = true
		case kind != "host" && kind != "restrictedkrbhost":
			a.serves = true
		}
	}
	classes := strings.ToLower(strings.Join(e.GetEqualFoldAttributeValues("objectClass"), " "))
	if classes == "" {
		a.Kind = kindHidden
	}
	for _, k := range []struct{ class, kind string }{
		{"managedserviceaccount", kindService}, {"computer", kindComputer}, {"group", kindGroup},
		{"user", kindUser}, {"foreignsecurityprincipal", kindForeign}, {"", "other"},
	} {
		if classes != "" && strings.Contains(classes, k.class) {
			a.Kind = k.kind
			break
		}
	}
	if a.Kind == kindForeign && !strings.HasPrefix(a.Name, "S-1-5-21-") { // not from a domain at all
		a.Kind = kindBuiltin
		if name, ok := builtinNames[a.Name]; ok {
			a.Name = name
		}
	}
	flags, known, err := number(e, "userAccountControl")
	if err != nil {
		return a, err
	}
	computed, _, err := number(e, "msDS-User-Account-Control-Computed")
	if err != nil {
		return a, err
	}
	a.flags = flags
	if a.passwordInText = tellsPassword(text("description")); a.passwordInText {
		sum := sha256.Sum256([]byte(text("description")))
		a.textMark = hex.EncodeToString(sum[:])
	}
	a.StateUnknown = !known && a.signsIn()
	if known {
		disabled := flags&0x2 != 0
		a.Disabled = &disabled
	}
	a.NeverExpires, a.DomainControl = flags&0x10000 != 0, flags&0x2000 != 0
	a.Locked = computed&0x10 != 0
	if set, ok, _ := number(e, "pwdLastSet"); ok && set == 0 {
		a.MustChange = true
	}
	if a.PwdLastSet, err = fileTime(e, "pwdLastSet"); err != nil {
		return a, err
	}
	// The first is copied between domain controllers, but can be days old (signInAge). The second is
	// exact, but only for the domain controller that answers.
	if a.LastSignIn, err = fileTime(e, "lastLogonTimestamp"); err != nil {
		return a, err
	}
	here, err := fileTime(e, "lastLogon")
	if err != nil {
		return a, err
	}
	if here != nil && (a.LastSignIn == nil || here.After(*a.LastSignIn)) {
		a.LastSignIn = here
	}
	// The clock of a domain controller was wrong once. The date stays until that day comes.
	a.signInAhead = a.LastSignIn != nil && a.LastSignIn.After(s.now.AddDate(0, 0, 1))
	if a.signInAhead {
		a.LastSignIn = nil
	}
	// For somebody who never signed in, the domain controller sends "0". When it sends neither, the
	// relay's account may not read them, or this domain controller doesn't know.
	_, copied, _ := number(e, "lastLogonTimestamp")
	_, own, _ := number(e, "lastLogon")
	a.SignInUnknown = a.signsIn() && (a.signInAhead || !copied && !own || a.LastSignIn == nil && s.signInAge().why != "")
	if v := text("whenCreated"); v != "" {
		t, err := time.Parse("20060102150405.0Z", v)
		if err != nil {
			return a, broken("whenCreated")
		}
		a.Created = &t
	}
	return a, nil
}

func (a Account) disabled() bool { return a.Disabled != nil && *a.Disabled }

// signsIn reports whether this is somebody or something that signs in to this domain.
func (a Account) signsIn() bool {
	return a.Kind == kindUser || a.Kind == kindComputer || a.Kind == kindService || a.Kind == kindHidden // which can be one
}

// firstName is the first part of a DN: "CN=Anna Albers,OU=Sales" is Anna Albers.
func firstName(dn string) string {
	d, err := ldap.ParseDN(dn)
	if err != nil || len(d.RDNs) == 0 {
		return dn
	}
	return d.RDNs[0].Attributes[0].Value
}

var aboutPassword = regexp.MustCompile(`(?i)\bpass\b|passw|passcode|passphrase|pwd|\bpw\b|\bpw[_\d]|_pw\b|\bpin\b|\bsecret\b|credential|login\s*[:=]|` +
	`kennwort|geheim\b|zugangsdaten|mot de passe|\bmdp\b|contrase(ñ|n)a|\bsenha\b|\bparola\b|wachtwoord|(ö|o)senord|adgangskode|salasana|has(ł|l)o\b|\bheslo\b|jelsz(ó|o)|пароль`)

// description leaves out a description that may hold a password. Admins often write one there,
// and every account of the domain can read it. Better one text too many than one password. It
// doesn't find all of them.
func description(s string) string {
	clean := guard.Visible(s)
	words := strings.Fields(clean)
	alone := len(words) == 1 && strings.ContainsFunc(clean, func(r rune) bool { return unicode.IsDigit(r) || strings.ContainsRune(special, r) })
	if alone || aboutPassword.MatchString(clean) || slices.ContainsFunc(words, looksLikePassword) {
		return guard.DescriptionLeftOut()
	}
	return s
}

// tellsPassword is for a finding, so a room or a phone number must not be enough: only words around a
// password, and words such as Winter2026! or x7Kp9wQz.
func tellsPassword(s string) bool {
	clean := guard.Visible(s)
	return aboutPassword.MatchString(clean) || slices.ContainsFunc(strings.Fields(clean), func(word string) bool {
		has := func(is func(rune) bool) bool { return strings.ContainsFunc(word, is) }
		lower, upper := has(unicode.IsLower), has(unicode.IsUpper)
		return looksLikePassword(word) && (lower && upper || strings.ContainsAny(word, special))
	})
}

const special = "!@#$%^&*?+=~§€"

// looksLikePassword finds words such as Winter2026!, x7Kp9wQz or summer26.
func looksLikePassword(word string) bool {
	return len(word) >= 6 && strings.ContainsFunc(word, unicode.IsDigit) && strings.ContainsFunc(word, unicode.IsLetter)
}

// accounts reads all accounts that match the filter, sorted by name. finds says which of them belong to the
// answer, by their names and their system only. Nothing of the others counts, not even what can't be read. nil
// takes all.
func (s *session) accounts(filter string, finds func(Account) bool) ([]Account, error) {
	all := []Account{}
	err := s.search(s.base, ldap.ScopeWholeSubtree, filter, accountAttributes, func(e *ldap.Entry) error {
		a, err := s.account(e)
		if finds != nil && !finds(a) {
			return nil
		}
		all = append(all, a)
		return err
	})
	sortShown(s.ctx, all, func(a Account) string { return a.Name }, func(a Account) string { return a.DN })
	return all, err
}

// groups does the same with groups. finds gets only their names.
func (s *session) groups(filter string, finds func(Group) bool) ([]Group, error) {
	all := []Group{}
	err := s.search(s.base, ldap.ScopeWholeSubtree, filter, []string{"sAMAccountName", "cn", "description", "groupType"}, func(e *ldap.Entry) error {
		g := Group{Name: e.GetEqualFoldAttributeValue("sAMAccountName"), DN: e.DN, cn: e.GetEqualFoldAttributeValue("cn")}
		if !finds(g) {
			return nil
		}
		kind, ok, err := number(e, "groupType")
		if err != nil || !ok {
			return broken("groupType")
		}
		g.Description, g.Security = description(e.GetEqualFoldAttributeValue("description")), kind&0x80000000 != 0
		switch {
		case kind&2 != 0:
			g.Scope = "global"
		case kind&4 != 0:
			g.Scope = "domain local"
		case kind&8 != 0:
			g.Scope = "universal"
		}
		all = append(all, g)
		return nil
	})
	sortShown(s.ctx, all, func(g Group) string { return g.Name }, func(g Group) string { return g.DN })
	return all, err
}

// Member is somebody in a group.
type Member struct {
	Account
	// Through are the groups in between, from the outside to the inside.
	Through []string `json:"through,omitempty"`
}

// walk finds everybody in a group through all levels, each account once with its shortest way.
func (s *session) walk(group Account) ([]Member, error) {
	type step struct {
		group   Account
		through []string
	}
	all := []Member{}
	seen := map[string]bool{strings.ToLower(group.DN): true}
	next := []step{{group: group}}
	for n := 0; len(next) > 0; n++ {
		if n == s.c.groups {
			return nil, fmt.Errorf("%s %s: %w: it has more than %d groups inside", product, s.c.cfg.Name, ErrIncomplete, n)
		}
		at := next[0]
		next = next[1:]
		members, err := s.direct(at.group)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			key := strings.ToLower(m.DN)
			if seen[key] {
				continue
			}
			seen[key] = true
			all = append(all, Member{Account: m, Through: at.through})
			if m.Kind == kindGroup {
				through := append(slices.Clone(at.through), m.Name)
				if len(strings.Join(through, "")) > maxPath {
					return nil, fmt.Errorf("%s %s: %w", product, s.c.cfg.Name, errLongPath)
				}
				next = append(next, step{m, through})
			}
		}
	}
	return all, nil
}

// direct finds who is in a group itself. The search finds everybody in this domain, also those
// whose primary group it is. The group's own list adds those the search can't see.
func (s *session) direct(group Account) ([]Account, error) {
	if known, ok := s.members[group.DN]; ok {
		return known, nil
	}
	filter := "(memberOf=" + ldap.EscapeFilter(group.DN) + ")"
	if len(group.sid) == 28 { // a group of this domain, not a built-in one
		filter = fmt.Sprintf("(|%s(primaryGroupID=%d))", filter, binary.LittleEndian.Uint32(group.sid[24:]))
	}
	members, err := s.accounts(filter, nil)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, m := range members {
		seen[strings.ToLower(m.DN)] = true
	}
	// A domain controller sends long lists in parts: member;range=0-1499, then the next.
	for from := 0; from >= 0; {
		ask, start := fmt.Sprintf("member;range=%d-*", from), from
		from = -1
		err := s.search(group.DN, ldap.ScopeBaseObject, "(objectClass=*)", []string{ask}, func(e *ldap.Entry) error {
			for _, a := range e.Attributes {
				name, part, _ := strings.Cut(strings.ToLower(a.Name), ";range=")
				if name != "member" {
					continue
				}
				for _, dn := range a.Values {
					if !seen[strings.ToLower(dn)] {
						seen[strings.ToLower(dn)] = true
						if s.unseen++; s.unseen > s.c.unseen {
							return errTooManyUnseen
						}
						members = append(members, Account{Name: firstName(dn), Kind: "not readable, or in another domain", DN: dn, StateUnknown: true, SignInUnknown: true})
					}
				}
				if _, end, _ := strings.Cut(part, "-"); end != "" && end != "*" {
					last, err := strconv.Atoi(end)
					if err != nil || len(a.Values) == 0 || last < start { // or it would never end
						return broken("member")
					}
					from = last + 1
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	s.members[group.DN] = members
	return members, nil
}
