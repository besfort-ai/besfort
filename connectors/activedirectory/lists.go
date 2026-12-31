// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// PageArgs are the arguments every list has.
type PageArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the domain, as list_devices gives it. Leave out when there is only one."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 200."`
}

// ReviewArgs ask for a page of the review.
type ReviewArgs struct {
	PageArgs
	Check string `json:"check,omitempty" jsonschema:"Only the findings of this check, by its id, such as AD-006 for accounts that nobody uses. The error for an unknown id names all of them."`
}

// UserArgs filter the users. All filters apply together.
type UserArgs struct {
	PageArgs
	Search       string `json:"search,omitempty" jsonschema:"Only users with this text in the account name, display name or sign-in name. A text that the relay hides can't be found."`
	Disabled     *bool  `json:"disabled,omitempty" jsonschema:"true: only disabled users. false: only enabled ones."`
	Locked       bool   `json:"locked,omitempty" jsonschema:"Only users that are locked out right now."`
	NeverSigned  bool   `json:"never_signed_in,omitempty" jsonschema:"Only users that never signed in, as far as the relay may see."`
	InactiveDays int    `json:"inactive_days,omitempty" jsonschema:"Only users that have not signed in for this many days. At most 36500. A user who never signed in counts from the day the account was made."`
	NeverExpires bool   `json:"pwd_never_expires,omitempty" jsonschema:"Only users whose password never expires."`
}

// GroupArgs filter the groups.
type GroupArgs struct {
	PageArgs
	Search string `json:"search,omitempty" jsonschema:"Only groups with this text in the name. A text that the relay hides can't be found."`
}

// MemberArgs name one group.
type MemberArgs struct {
	PageArgs
	Group string `json:"group" jsonschema:"Name or DN of the group."`
}

// Page is a part of a longer list.
type Page[T any] struct {
	Device string   `json:"device"`
	Total  int      `json:"total"`
	Offset int      `json:"offset"`
	Items  []T      `json:"items"`
	More   bool     `json:"more"`
	Notes  []string `json:"notes,omitempty"`
}

const maxDays = 36500

// maxAge is the most days that a last sign-in can be too old and still say something. With more, somebody would
// count as unused only after more than a year.
const maxAge = 365

// signInAge says how much too old a last sign-in in the directory can be.
type signInAge struct {
	days int
	why  string // why nobody can tell. Then a date says nothing about whether somebody is still here.
}

// signInAge reads the setting of the domain. Domain controllers pass on a new sign-in only when the one they
// know is older than this. It is 14 days when nobody set it.
func (s *session) signInAge() *signInAge {
	if s.signIns != nil {
		return s.signIns
	}
	const attribute, always = "msDS-LogonTimeSyncInterval", "ms-DS-MachineAccountQuota"
	s.signIns = &signInAge{why: "The relay can't tell how often this domain passes on sign-ins: " + attribute + " and " + always + " have no value, or the relay's account may not read them."}
	// An error stays such a gap. When the connection is broken, the next question ends with an error anyway.
	_ = s.search(s.base, ldap.ScopeBaseObject, "(objectClass=*)", []string{attribute, always}, func(e *ldap.Entry) error {
		n, set, err := number(e, attribute)
		// A setting without a value looks like one that the account may not read. The other one has a value in
		// every new domain. An account that can't see it may not read the settings of the domain.
		_, sees, _ := number(e, always)
		switch {
		case err != nil || n < 0 || !set && !sees:
		case !set:
			s.signIns = &signInAge{days: 14}
		case n == 0:
			s.signIns = &signInAge{why: "This domain does not pass on sign-ins from one domain controller to the others (" + attribute + " is 0)."}
		case n > maxAge:
			s.signIns = &signInAge{why: fmt.Sprintf("This domain passes on sign-ins from one domain controller to the others only every %d days (%s), so the dates say too little.", n, attribute)}
		default:
			s.signIns = &signInAge{days: int(n)}
		}
		return nil
	})
	return s.signIns
}

// note explains the dates of a list.
func (a *signInAge) note() string {
	const others = " Groups, built-in identities and accounts of other domains never have it."
	if a.why != "" {
		return a.why + " So last_sign_in can be much too old, and nobody can tell here who is unused. An account without it can be in use, too." + others
	}
	return fmt.Sprintf("last_sign_in can be up to %d days too old, because domain controllers rarely tell each other. inactive_days takes that into account. A user or computer without it never signed in, unless sign_in_unknown is there.", a.days) + others
}

// filter is an error when nobody can tell who has not signed in for some days.
func (a *signInAge) filter(days int) error {
	if days > 0 && a.why != "" {
		return errors.New(a.why + " So inactive_days has no answer here. Leave it out to see the dates that are known.")
	}
	return nil
}

// tooManyDays is an error for a number of days that makes no sense.
func tooManyDays(days int) error {
	if days < 0 || days > maxDays {
		return &sdk.ArgError{Err: fmt.Errorf("inactive_days must be from 0 to %d", maxDays)}
	}
	return nil
}

// unreadable are the notes about accounts that hide something from the relay.
func unreadable(all []Account) (notes []string) {
	count := func(is func(Account) bool) (n int) {
		for _, a := range all {
			if is(a) {
				n++
			}
		}
		return n
	}
	if n := count(func(a Account) bool { return a.StateUnknown }); n > 0 {
		notes = append(notes, fmt.Sprintf("The relay's account may not read the state of %d of these accounts. They have state_unknown, and filters on the state leave them out.", n))
	}
	if n := count(func(a Account) bool { return a.SignInUnknown }); n > 0 {
		ahead := count(func(a Account) bool { return a.SignInUnknown && a.signInAhead })
		notes = append(notes, whyUnknown(n, ahead, fmt.Sprintf("%d of these accounts", n))+" They have sign_in_unknown, and never_signed_in and inactive_days leave them out. Don't take them for unused.")
	}
	return notes
}

// whyUnknown says why nobody knows when n accounts last signed in. For ahead of them the date is in the future.
func whyUnknown(n, ahead int, who string) string {
	const clock = "Look whether the clock of the relay's computer is right. If it is, the clock of a domain controller was wrong once."
	switch ahead {
	case 0:
		return "Nobody knows here when " + who + " last signed in: the relay's account may not read it, or this domain controller doesn't know."
	case n:
		return "Nobody knows here when " + who + " last signed in: the date is in the future. " + clock
	}
	return fmt.Sprintf("Nobody knows here when %s last signed in. For %d the date is in the future. %s For the others, the relay's account may not read it, or this domain controller doesn't know.", who, ahead, clock)
}

func page[T any](device string, all []T, a PageArgs, notes ...string) (*Page[T], error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, &sdk.ArgError{Err: fmt.Errorf("offset and limit must not be negative")}
	}
	if a.Limit == 0 {
		a.Limit = 100
	}
	from := min(a.Offset, len(all))
	to := min(from+min(a.Limit, 200), len(all))
	return &Page[T]{Device: device, Total: len(all), Offset: a.Offset, Items: append([]T{}, all[from:to]...), More: to < len(all), Notes: notes}, nil
}

// containing is a search filter for a text in one of the attributes. It escapes the text.
func containing(text string, attributes ...string) string {
	if text == "" {
		return ""
	}
	f := "(|"
	for _, a := range attributes {
		f += "(" + a + "=*" + ldap.EscapeFilter(text) + "*)"
	}
	return f + ")"
}

// inactive reports whether somebody has surely not signed in for this many days. The date in the directory can
// be tooOld days too old.
func (a Account) inactive(days, tooOld int, now time.Time) bool {
	if a.SignInUnknown {
		return false
	}
	last := a.LastSignIn
	if last == nil {
		last, tooOld = a.Created, 0
	}
	return last == nil || now.Sub(*last).Hours() > float64(days+tooOld)*24
}

// lists are the tools that answer with a list.
func (c *Connector) lists() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("review_directory", "Review an Active Directory domain",
			forDirectories+"Checks a domain for common mistakes: passwords that never expire or are not needed, weak sign-in options, unused accounts and computers, descriptions that may hold a password, too many or old admin accounts, old Windows versions, delegation to every service, weak password rules, groups that contain each other. Returns findings sorted by severity, in pages: total, counts and counts_by_id are about all findings, also those on other pages, and more says whether another page follows. When there are many, ask for one check at a time with check: total, findings, checks and not_checked are only about that one then, and the counts still about all. checks says for each id once why it matters and how to fix it. Always tell the user what stands in not_checked: these checks have no answer or one with gaps. Explain the findings and suggest fixes, but do not claim anything was changed.",
			sdk.Read, func(ctx context.Context, a ReviewArgs) (any, error) {
				if _, err := Checks.Find(a.Check); a.Check != "" && err != nil {
					return nil, err // before the domain is asked
				}
				r, err := c.Review(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return r.Page(ctx, a)
			}),
		sdk.MustTool("list_directory_users", "List Active Directory users",
			forDirectories+"Lists users with their state, last sign-in and password age, sorted by name, in pages: total counts all matches and more says whether another page follows. Filters: text, disabled, locked, never signed in, inactive for some days, password never expires. It doesn't show groups: list_privileged_accounts has the accounts with admin rights.",
			sdk.Read, func(ctx context.Context, a UserArgs) (any, error) {
				if err := tooManyDays(a.InactiveDays); err != nil {
					return nil, err
				}
				return with(ctx, c, a.Device, func(s *session) (any, error) {
					age := s.signInAge()
					if err := age.filter(a.InactiveDays); err != nil {
						return nil, err
					}
					all, err := s.accounts("(&(sAMAccountType=805306368)"+containing(a.Search, "sAMAccountName", "displayName", "userPrincipalName")+")", func(u Account) bool {
						return a.Search == "" || found(ctx, having(a.Search), false, u.sent, u.DisplayName, u.SignInName)
					})
					if err != nil {
						return nil, err
					}
					notes := append([]string{age.note()}, unreadable(all)...)
					all = slices.DeleteFunc(all, func(u Account) bool {
						return a.Disabled != nil && (u.Disabled == nil || *u.Disabled != *a.Disabled) || a.Locked && !u.Locked || a.NeverSigned && (u.LastSignIn != nil || u.SignInUnknown) ||
							a.InactiveDays > 0 && !u.inactive(a.InactiveDays, age.days, c.now()) || a.NeverExpires && !u.NeverExpires
					})
					return page(s.c.Name(), all, a.PageArgs, notes...)
				})
			}),
		sdk.MustTool("list_directory_groups", "List Active Directory groups",
			forDirectories+"Lists groups with scope and description, sorted by name, in pages. Use get_directory_group_members to see who is in one.",
			sdk.Read, func(ctx context.Context, a GroupArgs) (any, error) {
				return with(ctx, c, a.Device, func(s *session) (any, error) {
					all, err := s.groups("(&(objectCategory=group)"+containing(a.Search, "sAMAccountName", "cn")+")", func(g Group) bool {
						cn, hidden := commonName(ctx, g.cn, g.DN)
						return a.Search == "" || found(ctx, having(a.Search), hidden, g.Name, cn)
					})
					if err != nil {
						return nil, err
					}
					return page(s.c.Name(), all, a.PageArgs)
				})
			}),
		sdk.MustTool("get_directory_group_members", "Members of an Active Directory group",
			forDirectories+"Lists everybody in a group, also through other groups. through names the groups in between; without it the member is in the group itself. Each member appears once. Answers in pages.",
			sdk.Read, func(ctx context.Context, a MemberArgs) (any, error) {
				if strings.TrimSpace(a.Group) == "" {
					return nil, &sdk.ArgError{Err: fmt.Errorf("group must not be empty")}
				}
				return with(ctx, c, a.Device, func(s *session) (any, error) {
					name := ldap.EscapeFilter(a.Group)
					groups, err := s.accounts(fmt.Sprintf("(&(objectCategory=group)(|(sAMAccountName=%s)(cn=%s)(distinguishedName=%s)))", name, name, name), func(g Account) bool {
						cn, hidden := commonName(ctx, g.cn, g.DN)
						return found(ctx, being(a.Group), hidden, g.sent, cn, g.DN)
					})
					if err != nil {
						return nil, err
					}
					if len(groups) != 1 {
						return nil, fmt.Errorf("%d groups have this name; look it up with list_directory_groups and pass its dn", len(groups))
					}
					members, err := s.walk(groups[0])
					if err != nil {
						return nil, err
					}
					each := make([]Account, len(members))
					for i, m := range members {
						each[i] = m.Account
					}
					return page(s.c.Name(), members, a.PageArgs, append([]string{s.signInAge().note()}, unreadable(each)...)...)
				})
			}),
		c.listAdmins(),
		c.listComputers(),
	}
}
