// Package views holds the portal pages (templ).
package views

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// User is the signed-in person as the pages show them.
type User struct {
	ID         string // two people can have the same address
	Name       string
	Email      string
	Role       string
	TenantName string
	NoAdmin    bool // the organization never had one
	MayConnect bool // a relay; for admins
}

// Initials returns up to two letters for the avatar.
func (u User) Initials() string {
	var out []rune
	for _, f := range strings.Fields(u.Name) {
		r, _ := utf8.DecodeRuneInString(f)
		if unicode.IsLetter(r) {
			out = append(out, unicode.ToUpper(r))
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

// RoleLabel is the role as a word.
func (u User) RoleLabel() string {
	switch u.Role {
	case "admin":
		return "Admin"
	case "owner": // this and the next one only stand in older records
		return "Owner"
	case "approver":
		return "Approver"
	default:
		return "Viewer"
	}
}

// recordedRole is the role in a record. Older records have none.
func (u User) recordedRole() string {
	if u.Role == "" {
		return ""
	}
	return u.RoleLabel()
}

// SignInOption is one button on the sign-in page.
type SignInOption struct {
	ID    string
	Label string
}
