// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/pkg/sdk"
)

// UserArgs filter the users. All filters apply together.
type UserArgs struct {
	PageArgs
	Search   string `json:"search,omitempty" jsonschema:"Only users with this text in the display name or the sign-in name, upper or lower case. A name that the relay hides can't be found."`
	Disabled *bool  `json:"disabled,omitempty" jsonschema:"true: only disabled users. false: only enabled ones."`
	Guests   *bool  `json:"guests,omitempty" jsonschema:"true: only guests. false: only members."`
}

// User is an account of the directory. Every text that isn't about its name can be "not known".
type User struct {
	ID         string `json:"id"`
	Name       string `json:"display_name,omitempty"`
	SignInName string `json:"sign_in_name,omitempty"`
	Enabled    string `json:"enabled"`
	Kind       string `json:"kind"`
	Created    string `json:"created"`
	PwdLastSet string `json:"pwd_last_set"`
	FromDomain string `json:"from_domain"`
	Invitation string `json:"invitation,omitempty"` // only of guests
}

// account is a user as Microsoft sends it.
type account struct {
	ID         string `json:"id"`
	Name       string `json:"displayName"`
	SignInName string `json:"userPrincipalName"`
	Enabled    *bool  `json:"accountEnabled"`
	Kind       string `json:"userType"`
	Created    string `json:"createdDateTime"`
	PwdLastSet string `json:"lastPasswordChangeDateTime"`
	Invitation string `json:"externalUserState"`
	// FromDomain is null or false when no domain keeps the account up to date. The guide says so.
	FromDomain json.RawMessage `json:"onPremisesSyncEnabled"`
}

func (a account) id() string { return a.ID }

// guest is nil when nobody knows it.
func (a account) guest() *bool {
	guest := a.Kind == "Guest"
	if !guest && a.Kind != "Member" {
		return nil
	}
	return &guest
}

func (a account) user() User {
	u := User{
		ID: a.ID, Name: a.Name, SignInName: a.SignInName, Enabled: yesNo(a.Enabled), Created: date(a.Created), PwdLastSet: date(a.PwdLastSet),
		FromDomain: cmp.Or(map[string]string{"true": "yes", "false": "no", "null": "no"}[string(a.FromDomain)], notKnown),
		Kind:       map[string]string{"yes": "guest", "no": "member"}[yesNo(a.guest())],
	}
	u.Kind = cmp.Or(u.Kind, notKnown)
	if a.Invitation != "" || u.Kind == "guest" {
		u.Invitation = cmp.Or(map[string]string{"Accepted": "accepted", "PendingAcceptance": "not accepted yet"}[a.Invitation], notKnown)
	}
	return u
}

func (c *Client) users(ctx context.Context, a UserArgs) (*Page[User], error) {
	q := &question{c: c}
	all, err := list[account](ctx, q, usersPath, userFields)
	if err != nil {
		return nil, err
	}
	if a.Search != "" {
		all = slices.DeleteFunc(all, func(u account) bool { return !c.finds(ctx, a.Search, u.Name, u.SignInName) })
	}
	missing := unknown{}
	all = slices.DeleteFunc(all, func(one account) bool {
		u := one.user()
		for field, value := range map[string]string{"display_name": cmp.Or(u.Name, notKnown), "sign_in_name": cmp.Or(u.SignInName, notKnown), "enabled": u.Enabled, "kind": u.Kind, "created": u.Created, "pwd_last_set": u.PwdLastSet, "from_domain": u.FromDomain, "invitation": u.Invitation} {
			missing.look(field, value)
		}
		return a.Disabled != nil && (one.Enabled == nil || *a.Disabled == *one.Enabled) || a.Guests != nil && (one.guest() == nil || *a.Guests != *one.guest())
	})
	notes := missing.note()
	if len(notes) > 0 && (a.Disabled != nil || a.Guests != nil) {
		notes = append(notes, "The filters disabled and guests leave out the accounts where that is not known, and these numbers count them.")
	}
	if len(all) == 0 {
		notes = append(notes, "No user fits. That doesn't prove that there is none: the name can be written in another way, and Microsoft shows new accounts and changes late.")
	}
	notes = append(notes, c.aboutSearch(ctx, a.Search, true)...)
	all = sorted(all, func(u account) string { return c.order(ctx, cmp.Or(u.Name, u.SignInName)) })
	users := make([]User, len(all))
	for i, one := range all {
		users[i] = one.user()
	}
	return page(q, users, a.PageArgs, notes), nil
}

// aboutSearch is what an answer to a search says, whatever it found. people: it looked at their names.
func (c *Client) aboutSearch(ctx context.Context, search string, people bool) (notes []string) {
	if search == "" {
		return nil
	}
	notes = append(notes, hiddenName)
	if people && c.hide != nil {
		notes[0] += standIns
	}
	if guard.HideIn(ctx, c.hide).Unknown(search) {
		notes = append(notes, oldStandIn)
	}
	return notes
}

const forEntra = "Works for Microsoft Entra ID. "

// people are the tools about users.
func (c *Connector) people() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("list_entra_users", "List Microsoft Entra users",
			forEntra+"Lists the users of the directory behind Microsoft 365, sorted by name, or by ID when the relay hides the names, in pages: total counts all matches, and more says whether another page follows. Use it to find an account, or for who is disabled or a guest. "+
				"kind is member or guest. created is when the account came into this directory. For an account from the office's own domain, that can be long after it was made there, so never call it the age of the account. pwd_last_set is the last change of the password, or when it was first set. from_domain says whether the office's own domain keeps the account up to date now. invitation is there for guests. "+
				"\"not known\" means that Microsoft sent no value, so never read it as no. "+
				"The last sign-in is not here: Microsoft gives it only with one more permission (AuditLog.Read.All) and a license for Entra ID P1 or P2. So never say from this list that nobody uses an account. "+
				"When no user is found, that doesn't prove that there is none.",
			sdk.Read, func(ctx context.Context, a UserArgs) (any, error) {
				cl, err := c.ready(ctx, a.PageArgs)
				if err != nil {
					return nil, err
				}
				return cl.users(ctx, a)
			}),
	}
}

// ready checks the arguments before anybody is asked.
func (c *Connector) ready(ctx context.Context, a PageArgs) (*Client, error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	}
	return c.client(ctx, a.Device)
}
