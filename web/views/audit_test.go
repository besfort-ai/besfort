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
