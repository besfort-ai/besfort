package views

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTimesAreInUTCAndSaySo(t *testing.T) {
	at := time.Date(2026, 12, 3, 1, 5, 6, 789e6, time.FixedZone("", 2*3600))
	for s, want := range map[style]string{
		inWords: "2 December 2026 at 23:05 UTC", clock: "23:05 UTC", seconds: "23:05:06 UTC",
		exact: "2 December 2026, 23:05:06.789 UTC", row: "2 Dec", rowTime: "23:05:06",
	} {
		if got := s.of(at); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	a := inWords.attrs(at)
	if a["datetime"] != "2026-12-02T23:05:06.789Z" || a["title"] != "2 December 2026, 23:05:06.789 UTC" || a["data-time"] != "words" {
		t.Errorf("attributes: %v", a)
	}
}

// The script changes only what it knows. So no page may write a time in another way.
func TestEveryTimeOnAPageIsOneThatTheScriptKnows(t *testing.T) {
	pages, _ := filepath.Glob("*.templ")
	if len(pages) < 10 {
		t.Fatalf("only %d pages found", len(pages))
	}
	for _, name := range pages {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if text := string(b); strings.Contains(text, ".Format(") || strings.Count(text, "<time ") != strings.Count(text, ".attrs(") {
			t.Errorf("%s writes a time by itself", name)
		}
	}
	script, err := os.ReadFile("../static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for s, name := range styles {
		if !strings.Contains(string(script), `e.dataset.time === "`+name+`"`) {
			t.Errorf("the script does not know the style %q (%s)", name, s)
		}
	}
}
