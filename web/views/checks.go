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
