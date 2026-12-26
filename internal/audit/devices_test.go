package audit

import (
	"fmt"
	"strings"
	"testing"
)

func TestWordsForAChangeOfDevices(t *testing.T) {
	six := []string{"a1", "a2", "a3", "a4", "a5", "backup"}
	for _, c := range []struct {
		before, after []string
		from, to      string
	}{
		{nil, []string{"a1"}, "Every device", "1 device: a1"},
		{[]string{"a1", "a2"}, nil, "2 devices: a1, a2", "Every device"},
		{six, []string{"a1", "a2", "a3", "a4", "a5", "domain-controller"}, "6 devices: a1, a2, a3, a4, a5, backup", "6 devices (added: domain-controller; removed: backup): a1, a2, a3, a4, a5, domain-controller"},
		{six[:2], six[:3], "2 devices: a1, a2", "3 devices (added: a3): a1, a2, a3"},
		{six[:3], six[:2], "3 devices: a1, a2, a3", "2 devices (removed: a3): a1, a2"},
		{[]string{"vpn-psk-gw", "zz-office"}, []string{"vpn-psk-gw", "zz-lab"}, "2 devices: vpn-psk-gw, zz-office", "2 devices (added: zz-lab; removed: zz-office): vpn-psk-gw, zz-lab"},
	} {
		if from, to := deviceWords(c.before, c.after); from != c.from || to != c.to {
			t.Errorf("from %q to %q", from, to)
		}
	}

	// A side that needs little leaves its room to the other.
	many, one := strings.Split("b"+strings.Repeat(",b", 99), ","), []string{"c"}
	for _, x := range [][2][]string{{many, one}, {one, many}} {
		_, to := deviceWords(x[0], x[1])
		if changes, _, _ := strings.Cut(to, "): "); len(changes) < 280 {
			t.Errorf("%d characters for what changed: %s", len(changes), to)
		}
	}

	// However long the names are, what changed is in the record, and nothing is cut without saying so.
	long := func(kind string, n, length int) (names []string) {
		for i := range n {
			start := fmt.Sprintf("%s%03d-", kind, i)
			names = append(names, start+strings.Repeat("ä", length-len(start)))
		}
		return names
	}
	for _, length := range []int{10, 63, 120, 200} {
		for _, n := range [][3]int{{6, 1, 1}, {1, 1, 40}, {20, 40, 1}, {300, 200, 100}, {499, 1, 1}, {0, 500, 500}} {
			same, added, removed := long("s", n[0], length), long("a", n[1], length), long("r", n[2], length)
			from, to := deviceWords(append(same[:n[0]:n[0]], removed...), append(same[:n[0]:n[0]], added...))
			for _, s := range []string{from, to} {
				if len([]rune(s)) > maxText || clean(s) != s {
					t.Errorf("%d, %v: %d characters: %s", length, n, len([]rune(s)), s)
				}
			}
			if !strings.HasPrefix(from, fmt.Sprintf("%d device", n[0]+n[2])) || !strings.HasPrefix(to, fmt.Sprintf("%d device", n[0]+n[1])) ||
				!strings.Contains(to, "(added: a000-") || !strings.Contains(to, "removed: r000-") {
				t.Errorf("%d, %v: from %q to %q", length, n, from, to)
			}
			// Each name is there or counted.
			for kind, want := range map[string]int{"a": n[1], "r": n[2]} {
				_, part, _ := strings.Cut(to, map[string]string{"a": "(added: ", "r": "removed: "}[kind])
				part, _, _ = strings.Cut(part, map[string]string{"a": "; ", "r": ")"}[kind])
				more := 0
				if _, rest, ok := strings.Cut(part, " and "); ok {
					if _, err := fmt.Sscanf(rest, "%d more", &more); err != nil {
						t.Error(err)
					}
				}
				if got := strings.Count(part, kind+"0") + strings.Count(part, kind+"1") + strings.Count(part, kind+"2") + strings.Count(part, kind+"3") + strings.Count(part, kind+"4") + more; got != want {
					t.Errorf("%d, %v: %d of %d in %q", length, n, got, want, part)
				}
			}
		}
	}
}

func TestALongTextIsCut(t *testing.T) {
	for n, want := range map[int]int{maxText: maxText, maxText + 1: maxText, 5 * maxText: maxText} {
		if got := clean(strings.Repeat("ü", n)); len([]rune(got)) != want || strings.HasSuffix(got, "…") != (n > maxText) {
			t.Errorf("%d characters became %d: %q", n, len([]rune(got)), got)
		}
	}
}
