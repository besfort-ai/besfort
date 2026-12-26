package views

import (
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/connectors/activedirectory"
	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/connectors/opnsense"
	"github.com/besfort-ai/relay/connectors/switches"
)

// The titles are those of the relay, for every check whose findings can be accepted.
func TestTheTitlesOfTheChecks(t *testing.T) {
	theirs := map[string]string{}
	for _, c := range slices.Concat(fortigate.Checks.Checks, activedirectory.Checks.Checks, opnsense.Checks.Checks, switches.Checks.Checks) {
		theirs[c.ID] = c.Title
		if checkTitles[c.ID] != c.Title {
			t.Errorf("%s is %q here and %q in the relay", c.ID, checkTitles[c.ID], c.Title)
		}
	}
	for id := range checkTitles {
		if theirs[id] == "" {
			t.Errorf("the relay has no check %s", id)
		}
	}
}

// Only the ID is stored. The list of accepted findings and the record about one say what it means.
func TestAnAcceptedFindingHasATitle(t *testing.T) {
	const title = "A policy opens a risky service to the whole internet"
	list := []Accepted{{ID: "1", Check: "FGT-003", About: []string{"policy 4"}, Reason: "r"}, {ID: "2", Check: "FGT-999", About: []string{"policy 5"}, Reason: "r"}}
	page := shown(t, AcceptedFindings(Page{}, User{}, "fw1", "", "FortiGate", true, false, true, list))
	if !strings.Contains(page, ">FGT-003: "+title+"</h2>") || !strings.Contains(page, ">FGT-999</h2>") {
		t.Errorf("the list: %s", page)
	}
	// Somebody who hears the page gets it from the button, too.
	if !strings.Contains(page, ">: FGT-003: "+title+", policy 4</span>") || !strings.Contains(page, ">: FGT-999, policy 5</span>") {
		t.Errorf("the buttons: %s", page)
	}
	for name, x := range map[string]struct {
		call AuditCall
		want bool
	}{
		"accepted":        {AuditCall{Change: "finding_accepted", Target: "FGT-003 on fw1: policy 4", To: "accepted without an end. Reason: r"}, true},
		"open again":      {AuditCall{Change: "finding_open_again", Target: "FGT-003 on fw1: policy 4"}, true},
		"all of them":     {AuditCall{Change: "finding_open_again", Target: "all accepted findings of fw1: 3"}, false},
		"a check unknown": {AuditCall{Change: "finding_accepted", Target: "FGT-999 on fw1: policy 4", To: "x"}, false},
		"something else":  {AuditCall{Change: "device_named", Target: "FGT-003 on fw1", From: "a", To: "b"}, false},
	} {
		page := shown(t, AuditRecord(Page{}, User{}, x.call, nil))
		if strings.Contains(page, `FGT-003 is the check "`+title+`". This title is not a part of the record.`) != x.want || strings.Contains(page, "is the check") != x.want {
			t.Errorf("%s: %s", name, page)
		}
		// In the list it stands once for a wide screen and once for a phone, always with the ID.
		page = shown(t, Audit(Page{}, User{}, AuditList{Calls: []AuditCall{x.call}}))
		if n := strings.Count(page, ">FGT-003: "+title+"</span>"); n != 2 && x.want || n != 0 && !x.want {
			t.Errorf("%s: %d times in the list: %s", name, n, page)
		}
		if !strings.Contains(page, x.call.Target) || strings.Contains(page, "FGT-999:") {
			t.Errorf("%s: not as the record has it: %s", name, page)
		}
	}
}
