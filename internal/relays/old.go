package relays

import (
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
)

const module = "github.com/besfort-ai/relay"

// known is the release of the relay that this server was built with, and "" when it was built with none.
// So nobody has to be asked whether there is a newer one.
var known = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return knownIn(info)
})

func knownIn(info *debug.BuildInfo) string {
	for _, d := range info.Deps {
		if d.Path == module && d.Replace == nil {
			return d.Version
		}
	}
	return ""
}

// release is a version with nothing behind the three numbers. A build between two releases has more. A relay from a
// file of a release says 0.3.0, and one that was built with "go install" says v0.3.0.
var release = regexp.MustCompile(`^v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})$`)

func numbers(version string) (n []int) {
	for _, s := range release.FindStringSubmatch(version) {
		if i, err := strconv.Atoi(s); err == nil {
			n = append(n, i)
		}
	}
	return n
}

// Old says whether there is a newer release of the relay than this version. Of a build that is no release, on
// either side, nobody can say that, so it says no.
func Old(version string) bool { return older(version, known()) }

func older(version, than string) bool {
	a, b := numbers(version), numbers(than)
	return a != nil && b != nil && slices.Compare(a, b) < 0
}
