// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// adminGroups have rights over the whole domain or its servers. Their numbers are the same
// everywhere, their names depend on the language. Some are only in the first domain of a forest, or
// only there since Windows Server 2016. All others are in every domain, and nobody can delete them.
var adminGroups = []struct {
	rid     uint32
	builtin bool
	name    string
}{
	{512, false, "Domain Admins"}, {518, false, "Schema Admins"}, {519, false, "Enterprise Admins"}, {520, false, "Group Policy Creator Owners"},
	{526, false, "Key Admins"}, {527, false, "Enterprise Key Admins"},
	{544, true, "Administrators"}, {548, true, "Account Operators"}, {549, true, "Server Operators"}, {550, true, "Print Operators"}, {551, true, "Backup Operators"},
}

// Privileged is an account with rights over the domain.
type Privileged struct {
	Account
	Groups []Right `json:"groups"`
}

// Right says which admin group an account is in, and through which others.
type Right struct {
	Group   string   `json:"group"`
	Through []string `json:"through,omitempty"`

	rid uint32 // the number of Group, which stays when somebody changes its name
}

// domainAdminsNumber is the number of Domain Admins, whatever its name is.
const domainAdminsNumber = 512

// everybodyIn says who is in a group that Windows fills by itself, such as Domain Users, whatever its name is.
// It is empty for every other group.
func everybodyIn(group Account) string {
	if len(group.sid) != 28 {
		return ""
	}
	switch binary.LittleEndian.Uint32(group.sid[24:]) {
	case 513:
		return "Every new user of the domain is in this group."
	case 514:
		return "This group is for guests."
	case 515:
		return "Every computer that joins the domain is in this group."
	}
	return ""
}

// privileged also says which groups are not there, and in which of the two most important nobody was found.
func (s *session) privileged() (all, wide []Privileged, missing, empty []string, err error) {
	var sid []byte
	err = s.search(s.base, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectSid"}, func(e *ldap.Entry) error { sid = e.GetEqualFoldRawAttributeValue("objectSid"); return nil })
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(sid) != 24 {
		return nil, nil, nil, nil, fmt.Errorf("%s %s: %w", product, s.c.cfg.Name, broken("objectSid"))
	}
	filter := "(|"
	want := make([]string, len(adminGroups)) // the number of each group
	for i, g := range adminGroups {
		id := slices.Clone(sid)
		id[1] = 5
		if g.builtin {
			id = []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0}
		}
		id = binary.LittleEndian.AppendUint32(id, g.rid)
		want[i] = string(id)
		filter += "(objectSid="
		for _, b := range id {
			filter += fmt.Sprintf(`\%02x`, b)
		}
		filter += ")"
	}
	groups, err := s.accounts(filter+")", nil)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	place := map[string]int{}
	for i, g := range adminGroups {
		found := slices.DeleteFunc(slices.Clone(groups), func(a Account) bool { return string(a.sid) != want[i] })
		main := g.rid == 512 || g.rid == 544
		if len(found) == 0 && main {
			return nil, nil, nil, nil, fmt.Errorf("%s %s: %w: the group %s can't be found", product, s.c.cfg.Name, ErrIncomplete, g.name)
		}
		if len(found) == 0 {
			missing = append(missing, g.name)
			continue
		}
		members, err := s.walk(found[0])
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if main && !slices.ContainsFunc(members, func(m Member) bool { return m.Kind != kindGroup }) {
			empty = append(empty, g.name)
		}
		for _, m := range members {
			list := &all
			if m.Kind == kindGroup {
				if everybodyIn(m.Account) == "" {
					continue
				}
				list = &wide
			}
			i, ok := place[m.DN]
			if !ok {
				i = len(*list)
				place[m.DN] = i
				*list = append(*list, Privileged{Account: m.Account})
			}
			(*list)[i].Groups = append((*list)[i].Groups, Right{found[0].Name, m.Through, g.rid})
		}
	}
	return all, wide, missing, empty, nil
}

// notEverywhere are the groups of [adminGroups] that a domain can be without.
var notEverywhere = []string{"Schema Admins", "Enterprise Admins", "Key Admins", "Enterprise Key Admins"}

// hiddenGroups says which of the missing groups must be there. It is empty when none is.
func hiddenGroups(missing []string) string {
	hidden := slices.DeleteFunc(slices.Clone(missing), func(name string) bool { return slices.Contains(notEverywhere, name) })
	if len(hidden) == 0 {
		return ""
	}
	return "The relay's account can't see " + strings.Join(hidden, ", ") + ". Every domain has these groups, so administrators can be missing here."
}

// whichAdmins says which groups the relay looked at, and what is not in the list.
func whichAdmins(missing []string) (notes []string) {
	var looked []string
	for _, g := range adminGroups {
		if !slices.Contains(missing, g.name) {
			looked = append(looked, g.name)
		}
	}
	notes = []string{"Who has rights over the domain: the relay looked at " + strings.Join(looked, ", ") + ". It doesn't show members of other groups with far-reaching rights, such as DnsAdmins, or rights given to somebody directly. A member from another domain can be a whole group; the relay can't look into it."}
	if gone := slices.DeleteFunc(slices.Clone(missing), func(name string) bool { return !slices.Contains(notEverywhere, name) }); len(gone) > 0 {
		notes = append(notes, "Not found in this domain: "+strings.Join(gone, ", ")+". Groups for a whole forest are in its first domain, and Key Admins came with Windows Server 2016.")
	}
	return notes
}

func nobodyIn(empty []string) string {
	return "Nobody was found in " + strings.Join(empty, " and ") + ". That is rare. The relay's account may not be allowed to see the members, and then administrators are missing here."
}

// listAdmins is the tool for them.
func (c *Connector) listAdmins() *sdk.Tool {
	return sdk.MustTool("list_privileged_accounts", "Accounts with rights over the domain",
		forDirectories+"Lists every account in an admin group, such as Domain Admins, Administrators or Backup Operators, also through other groups. groups says in which ones and through which others, and notes which groups the relay looked at. Works in every language of Windows. Answers in pages.",
		sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
			return with(ctx, c, a.Device, func(s *session) (any, error) {
				all, _, missing, empty, err := s.privileged()
				if err != nil {
					return nil, err
				}
				each := make([]Account, len(all))
				for i, p := range all {
					each[i] = p.Account
				}
				notes := whichAdmins(missing)
				if hidden := hiddenGroups(missing); hidden != "" {
					notes = append(notes, hidden)
				}
				if len(empty) > 0 {
					notes = append(notes, nobodyIn(empty))
				}
				notes = slices.Concat(notes, []string{s.signInAge().note()}, unreadable(each))
				return page(s.c.Name(), all, a, notes...)
			})
		})
}
