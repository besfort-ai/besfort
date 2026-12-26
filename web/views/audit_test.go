package views

import (
	"context"
	"strings"
	"testing"
)

func TestOneOfAKind(t *testing.T) {
	for n, want := range map[int64]string{0: "0 bytes", 1: "1 byte", 2: "2 bytes"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q", n, got)
		}
	}
	for n, want := range map[int64]string{1: "Your organization has one record, and it is unchanged. Checked at", 2: "The 2 records of your organization fit together without a gap. Checked at"} {
		var page strings.Builder
		if err := ChainResult(AuditChain{Records: n}).Render(context.Background(), &page); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(strings.Fields(page.String()), " "); !strings.Contains(got, want) {
			t.Errorf("%d records: %s", n, got)
		}
	}
}

// A record says before and after only of a change that has them, and names somebody or something only when there is one.
func TestARecordHasNoEmptyLines(t *testing.T) {
	for name, c := range map[string]struct {
		call AuditCall
		want string
	}{
		"a pause":            {AuditCall{Change: "ai_paused"}, ""},
		"a relay":            {AuditCall{Change: "relay_connected", Target: "office", TargetID: "7"}, "To whom or what=office, Its id=7"},
		"a removed person":   {AuditCall{Change: "person_removed", Target: "Ann", TargetID: "7"}, "To whom or what=Ann, Its id=7"},
		"all of a device":    {AuditCall{Change: "finding_open_again", Target: "all accepted findings of fw: 3"}, "To whom or what=all accepted findings of fw: 3"},
		"a role":             {AuditCall{Change: "role_changed", Target: "Ann", TargetID: "7", From: "viewer", To: "admin"}, "To whom or what=Ann, Its id=7, Role before=Viewer, Role after=Admin"},
		"an accepted one":    {AuditCall{Change: "finding_accepted", Target: "FGT-004 on fw", TargetID: "7", To: "accepted"}, "To whom or what=FGT-004 on fw, Its id=7, Finding before=open, Finding after=accepted"},
		"a name taken back":  {AuditCall{Change: "device_named", Target: "fw", From: "Main office"}, "To whom or what=fw, Name before=Main office, Name after="},
		"limits from before": {AuditCall{Change: "client_limits_changed", Target: "laptop", To: "5 calls in a minute"}, "To whom or what=laptop, Limits before=, Limits after=5 calls in a minute"},
	} {
		var got []string
		for _, f := range c.call.Fields()[5:] {
			if !strings.HasPrefix(f.Name, "Hash of") && f.Name != "Organization id" {
				got = append(got, f.Name+"="+f.Value)
			}
		}
		if s := strings.Join(got, ", "); s != c.want {
			t.Errorf("%s: %s", name, s)
		}
	}
}
