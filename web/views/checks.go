package views

import "strings"

// checkTitles say what a check of the review looks for. Only the ID is stored with an accepted finding. An ID never gets
// another meaning in the relay, so its title can stand here. These are the checks whose findings can be accepted.
var checkTitles = map[string]string{
	"FGT-001": "A policy allows everything",
	"FGT-002": "An outbound policy allows every service to the internet",
	"FGT-003": "A policy opens a risky service to the whole internet",
	"FGT-004": "A policy does not log allowed traffic",
	"FGT-005": "Internet traffic is not inspected",
	"FGT-006": "A policy is hidden by an earlier one",
	"FGT-007": "A policy has no hits",
	"FGT-008": "A policy had no new connection for 90 days",
	"FGT-009": "A policy is disabled or has run out",
	"FGT-010": "Admin access on an internet interface",
	"FGT-011": "A server open to the internet has no protection against attacks",
	"FGT-012": "No rules for the passwords of the admins",

	"AD-001": "A password never expires",
	"AD-002": "An account needs no password",
	"AD-003": "Passwords are stored so that they can be turned back",
	"AD-004": "An account signs in without Kerberos pre-authentication",
	"AD-005": "An account may only use DES encryption",
	"AD-006": "An account was not used for 90 days",
	"AD-007": "An account is older than 30 days and was never used",
	"AD-008": "A description may hold a password",
	"AD-009": "Domain Admins has more than five members",
	"AD-010": "A disabled account is still in an admin group",
	"AD-011": "An administrator's password is older than a year",
	"AD-012": "An administrator has a service name",
	"AD-013": "The password of krbtgt is older than 180 days",
	"AD-014": "A computer runs a Windows without free updates, or soon without",
	"AD-015": "A computer was not used for 90 days",
	"AD-016": "Trusted for delegation to every service",
	"AD-017": "Everybody may add computers to the domain",
	"AD-018": "The password rules of the domain are weak",
	"AD-019": "The recycle bin of Active Directory is off",
	"AD-020": "Groups contain each other",
	"AD-021": "Everybody is in an admin group",

	"OPN-001": "A rule allows everything",
	"OPN-002": "A rule opens a risky service to the whole internet",
	"OPN-003": "A rule lets the internet in and logs nothing",
	"OPN-004": "A rule is hidden by another one",
	"OPN-005": "A rule is switched off",
	"OPN-006": "The interface of a rule doesn't exist any more",
	"OPN-007": "A port forward opens a risky service to the whole internet",

	"SW-001": "Many broken packets on a port",
	"SW-002": "A port runs with half duplex",
	"SW-003": "The relay reads this switch without encryption",
}

// withTitle is the ID of a check with its title. A relay can be newer than this server and have a check without one here.
func withTitle(check string) string {
	if t := checkTitles[check]; t != "" {
		return check + ": " + t
	}
	return check
}

// checked is the check that a record about an accepted finding names, when its title is known.
func (c AuditCall) checked() (id, title string) {
	if c.Change != "finding_accepted" && c.Change != "finding_open_again" {
		return "", ""
	}
	id, _, _ = strings.Cut(c.Target, " on ") // see target in internal/findings
	return id, checkTitles[id]
}
