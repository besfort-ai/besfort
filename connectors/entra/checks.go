// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"fmt"

	"github.com/besfort-ai/besfort/internal/checks"
)

const (
	docsRoles  = "https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices"
	docsAccess = "https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access"
	docsGroups = "https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept"

	// globalAdmin is the ID of the role Global Administrator. The review finds the role by it, whatever its name is in the answer.
	globalAdmin = "62e90394-69f5-4237-9190-012177145e10"
	// mostGlobal is how many people may be global administrators before the review says something. Microsoft recommends
	// fewer than five.
	mostGlobal = 4
)

// The checks of the Entra review. An ID never gets another meaning.
var (
	checkGuest = &checks.Check{ID: "ENT-001", LeavesTo: []string{"ENT-002"}, Title: "A guest has an admin role", Severity: checks.Medium, Unless: "high when Microsoft calls one of the roles privileged and it counts for the whole directory", Docs: docsRoles,
		Reason:  "Another organization decides how well this account is protected, and whether it still belongs to somebody who works there.",
		Fix:     "Give the person an account of your own directory for this work, or take the role away.",
		Example: "Somebody from a service company was invited as a guest and got the role User Administrator. The work ended last year, and the role is still there.",
		Repair:  "Microsoft Entra admin center > Entra ID > Roles & admins, open the role, Assignments. For somebody who has it through a group: Groups > the group > Members.",
		Leave:   "When this company looks after your directory by contract, only for the roles that it needs, and somebody checks the list from time to time."}
	checkOff = &checks.Check{ID: "ENT-002", Title: "A switched-off account still has an admin role", Severity: checks.Low, Docs: docsRoles,
		Reason:  "Whoever switches it on again, by mistake or on purpose, gets an administrator at once.",
		Fix:     "Take the roles away from each switched-off account, also those that it has through a group.",
		Example: "Somebody left. The account can't sign in any more, and it is still Exchange Administrator.",
		Repair:  "Microsoft Entra admin center > Entra ID > Users > the user > Assigned roles. For a role through a group: Groups > the group > Members.",
		Leave:   "For a short time, while somebody is away and comes back to the same work."}
	checkOneGlobal = &checks.Check{ID: "ENT-003", Title: "Only one person is global administrator", Severity: checks.Medium, Docs: docsAccess,
		Reason:  "When this account is locked, lost or its owner is away, nobody can repair the directory any more.",
		Fix:     "Make a second account for emergencies, with a long password and a second factor of its own, both kept in a safe place.",
		Example: "The owner of the office is the only global administrator, and the phone with the second factor breaks.",
		Repair:  "Microsoft Entra admin center > Entra ID > Users, make the account. Then Entra ID > Roles & admins > Global Administrator > Add assignments.",
		Leave:   "Never for long. Even a small office needs a second way in."}
	checkManyGlobal = &checks.Check{ID: "ENT-004", Title: fmt.Sprintf("More than %d people are global administrators", mostGlobal), Severity: checks.Medium, Docs: docsRoles,
		Reason:  "Each of them can do everything in the directory. One stolen sign-in is enough.",
		Fix:     "Keep a few, and give everybody else only the role for their work, such as User Administrator or Exchange Administrator.",
		Example: "Nine people of the IT team have the role, because it was the quickest way when they started.",
		Repair:  "Microsoft Entra admin center > Entra ID > Roles & admins > Global Administrator. Give the smaller role first, then remove this one.",
		Leave:   "In a large organization, when each of them has an account of its own for this and uses another one for daily work."}
	checkGroup = &checks.Check{ID: "ENT-005", Title: "A group gives an admin role to everybody in it", Severity: checks.Info, Docs: docsGroups,
		Reason:  "Whoever may add somebody to the group makes an administrator. That is easy to overlook.",
		Fix:     "Look at who is in the group, and who may change that. Take out everybody who doesn't need the role.",
		Example: "The group IT Support has the role Helpdesk Administrator, and somebody who changed the department two years ago is still in it.",
		Repair:  "Microsoft Entra admin center > Groups > the group > Members and Owners.",
		Leave:   "This is a good way to give a role when somebody looks at the group regularly."}
)

// Checks are all checks of the Entra review.
var Checks = checks.System{Name: "Microsoft Entra ID", Checks: []*checks.Check{checkGuest, checkOff, checkOneGlobal, checkManyGlobal, checkGroup}, NotLookedAt: []string{
	"Whether an administrator has a second factor, and which one. The relay doesn't ask Microsoft for it.",
	"When an administrator signed in last. The relay doesn't ask Microsoft for it.",
	"The rules for signing in (Conditional Access) and the security defaults.",
	"Apps with permissions that make them as powerful as an administrator. ENT-001 to ENT-004 look only at people.",
	"Who may switch on the membership in a group with a role for a time.",
	"Rights in Azure, and roles that exist only inside a service such as Exchange.",
	"The staff of a Microsoft partner who looks after the directory.",
	"What the roles of your own may do. The review takes over from Microsoft whether a role is privileged.",
}}
