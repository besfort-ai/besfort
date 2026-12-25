package relays

import (
	"runtime/debug"
	"testing"
)

func TestOlder(t *testing.T) {
	for _, c := range []struct {
		version, known string
		want           bool
	}{
		{"v0.2.0", "v0.3.0", true},
		{"0.2.0", "v0.3.0", true},
		{"0.3.0", "v0.3.0", false},
		{"0.4.0", "v0.3.0", false},
		{"v0.9.9", "v0.10.0", true},
		{"v0.3.0", "v0.3.1", true},
		{"v0.9.9", "v1.0.0", true},
		{"v0.3.0", "v0.3.0", false},
		{"v0.4.0", "v0.3.1", false},
		{"v1.0.0", "v0.9.9", false},
		{"commit 4571d7c0aaaa", "v0.3.0", false},
		{"commit 4571d7c0aaaa with changes", "v0.3.0", false},
		{"unknown", "v0.3.0", false},
		{"", "v0.3.0", false},
		{"v0.3", "v0.3.1", false},
		{"v0.2.0 v0.2.0", "v0.3.0", false},
		{"v99999999999999999999.0.0", "v0.3.0", false},
		{"v0.2.0", "v0.2.1-0.20261225035340-7b24aa52f47e", false}, // built between two releases: v0.2.0 can be the newest
		{"v0.2.0", "(devel)", false},
		{"v0.2.0", "", false},
	} {
		if got := older(c.version, c.known); got != c.want {
			t.Errorf("a relay %q with a server that knows %q: old %v, want %v", c.version, c.known, got, c.want)
		}
	}
}

func TestKnownRelease(t *testing.T) {
	other, relay := &debug.Module{Path: "example.com/other", Version: "v9.9.9"}, &debug.Module{Path: module, Version: "v0.3.0"}
	if got := knownIn(&debug.BuildInfo{Deps: []*debug.Module{other, relay}}); got != "v0.3.0" {
		t.Errorf("known = %q", got)
	}
	replaced := &debug.Module{Path: module, Version: "v0.3.0", Replace: &debug.Module{Path: "../relay"}}
	if got := knownIn(&debug.BuildInfo{Deps: []*debug.Module{other, replaced}}); got != "" {
		t.Errorf("with a copy of the source, known = %q", got)
	}
}
