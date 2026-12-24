package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

// node is the program that runs the script of the pages in a test.
func node(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("needs Node, and the computers of GitHub have it")
		}
		t.Skip("needs Node")
	}
	return path
}

// The script writes each time in the time zone of the browser, and the filter for a day sends that zone.
func TestTimesOfTheBrowser(t *testing.T) {
	type result struct {
		First, Swapped, Changed []string
		Failed                  []string
		Closed                  []bool
		Said, Zone, Label       string
	}
	const utc = "24 December 2026, 18:45:07.123 UTC"
	for _, x := range []struct {
		zone, chosen string
		want         result
	}{
		{"Australia/Adelaide", "", result{
			First: []string{"25 December 2026 at 05:15", "05:15", "05:15:07", "25 December 2026, 05:15:07.123 (" + utc + ")", "25 Dec 05:15:07", ""},
			Said:  "Times are in the time zone of your browser, Australia/Adelaide.", Zone: "Australia/Adelaide", Label: "Day (Australia/Adelaide)",
			Swapped: []string{"2 July 2026 at 09:00"}, Changed: []string{"Australia/Adelaide", "Day (Australia/Adelaide)"},
		}},
		// A link from somebody in Tokyo keeps their day, until another one is chosen here.
		{"America/New_York", "2026-12-24", result{
			First: []string{"24 December 2026 at 13:45", "13:45", "13:45:07", "24 December 2026, 13:45:07.123 (" + utc + ")", "24 Dec 13:45:07", ""},
			Said:  "Times are in the time zone of your browser, America/New_York.", Zone: "Asia/Tokyo", Label: "Day (UTC)",
			Swapped: []string{"1 July 2026 at 19:30"}, Changed: []string{"America/New_York", "Day (America/New_York)"},
		}},
	} {
		cmd := exec.CommandContext(t.Context(), node(t), "app_test.mjs", x.chosen)
		cmd.Env = append(os.Environ(), "TZ="+x.zone)
		var errOut strings.Builder
		cmd.Stderr = &errOut
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %s", err, errOut.String())
		}
		var got result
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		x.want.Failed = []string{"Only an admin. Ask one.", "That did not work. Try again in a minute."}
		x.want.Closed = []bool{true, false}
		if !reflect.DeepEqual(got, x.want) {
			t.Errorf("in %s:\n got %+v\nwant %+v", x.zone, got, x.want)
		}
	}
}
