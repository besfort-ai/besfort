package deploy

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A commit becomes a release only with its number in every place, and with an image that anybody can load.
func TestWhatCanBecomeARelease(t *testing.T) {
	t.Parallel()
	const (
		version = "internal/release/VERSION"
		image   = "deploy/compose.image.yaml"
		both    = `{"manifests":[{"platform":{"architecture":"amd64"}},{"platform":{"architecture":"arm64"}}]}`
	)
	fingerprint := func(index string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(index))) }
	for what, c := range map[string]struct {
		before   func(t *testing.T, up *copyOfBesfort) // before the image is built
		after    func(t *testing.T, up *copyOfBesfort) // after it is named
		late     bool                                  // another file changes in between
		number   string
		index    string // what the registry has
		serves   string // what it answers, when that is something else
		numbered string // what it has under the number, when that is something else
		want     string
	}{
		"all is there":     {want: "git push origin "},
		"another number":   {number: "v0.3.0", want: "not v0.3.0"},
		"no number":        {number: "0.2.0", want: "Says whether"},
		"out already":      {before: func(t *testing.T, up *copyOfBesfort) { up.git(t, up.dir, "tag", "v0.2.0") }, want: "v0.2.0 is out already"},
		"lower than one":   {before: func(t *testing.T, up *copyOfBesfort) { up.git(t, up.dir, "tag", "v0.10.0") }, want: "v0.10.0 is out already"},
		"higher than one":  {before: func(t *testing.T, up *copyOfBesfort) { up.git(t, up.dir, "tag", "v0.1.9") }, want: "git push origin "},
		"a file not saved": {after: func(t *testing.T, up *copyOfBesfort) { up.write(t, "a", "1") }, want: "in no commit"},
		"not on main": {after: func(t *testing.T, up *copyOfBesfort) {
			up.git(t, up.dir, "switch", "-q", "-c", "side")
			up.commit(t, "More", "a", "1")
		}, want: "not the newest commit of main"},
		"not in the README":                  {before: func(t *testing.T, up *copyOfBesfort) { up.commit(t, "Words", "README.md", "v0.2.0") }, want: "README.md doesn't name v0.2.0"},
		"the image is older than the number": {after: func(t *testing.T, up *copyOfBesfort) { up.commit(t, "Another day", version, "v0.2.0 2027-01-06\n") }, want: "doesn't call itself"},
		"the files changed after the image":  {late: true, want: "may not fit the image"},
		"nobody can load it":                 {serves: "none", want: "without signing in"},
		"another image":                      {serves: strings.ReplaceAll(both, "amd64", "amd64 "), want: "another image"},
		"built once more after that":         {numbered: both + " ", want: "leads to another image"},
		"no image with the number":           {numbered: "none", want: "No image has the number v0.2.0"},
		"only for one processor":             {index: strings.ReplaceAll(both, "arm64", "s390x"), want: "not there for arm64"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			up := &copyOfBesfort{server: &server{dir: t.TempDir()}}
			up.github = up.dir
			for _, name := range []string{"release.sh", "image.sh"} {
				script, err := os.ReadFile("../scripts/" + name)
				if err != nil {
					t.Skip("only on Linux and macOS")
				}
				up.write(t, "scripts/"+name, string(script))
			}
			if c.index == "" {
				c.index = both
			}
			if c.serves == "" {
				c.serves = c.index
			}
			if c.numbered == "" {
				c.numbered = c.serves
			}
			if c.number == "" {
				c.number = "v0.2.0"
			}
			up.git(t, up.dir, "init", "-q", "-b", "main")
			up.git(t, up.dir, "remote", "add", "origin", up.dir)
			up.write(t, "README.md", "The newest release is [v0.2.0](https://github.com/besfort-ai/besfort/releases/tag/v0.2.0).\n")
			up.write(t, image, names(t, strings.Repeat("0", 40)))
			made := up.commit(t, "v0.2.0", version, "v0.2.0 2027-01-05\n")
			if c.before != nil {
				c.before(t, up)
				made = up.git(t, up.dir, "rev-parse", "HEAD")
			}
			if c.late {
				up.commit(t, "Another setting", "deploy/compose.yaml", "1")
			}
			b, _ := os.ReadFile(filepath.Join(up.dir, image))
			named := up.commit(t, "Name the image", image, regexp.MustCompile(`@sha256:[0-9a-f]+`).ReplaceAllString(strings.ReplaceAll(string(b), strings.Repeat("0", 40), made), "@"+fingerprint(c.index)))
			if c.after != nil {
				c.after(t, up)
			}
			bin := &server{dir: t.TempDir()}
			bin.write(t, "curl", `#!/bin/sh
case "$*" in
*/token\?*) echo '{"token":"abc"}' ;;
*/manifests/`+fingerprint(c.index)+`) read -r h; [ "$h" = "Authorization: Bearer abc" ] && [ '`+c.serves+`' != none ] && printf %s '`+c.serves+`' ;;
*/manifests/v0.2.0) read -r h; [ "$h" = "Authorization: Bearer abc" ] && [ '`+c.numbered+`' != none ] && printf %s '`+c.numbered+`' ;;
*) exit 9 ;;
esac`)
			cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(up.dir, "scripts/release.sh"), c.number)
			cmd.Env = append(os.Environ(), "PATH="+bin.dir+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			fine := strings.HasPrefix(c.want, "git push")
			if fine {
				c.want += named + ":refs/tags/v0.2.0"
			}
			if (err == nil) != fine || !strings.Contains(string(out), c.want) || !fine && strings.Contains(string(out), "git push") {
				t.Errorf("%v %s", err, out)
			}
		})
	}
}

// After a release, the next commit says so. Otherwise everything built from main would call itself like the release.
func TestTheNumberAfterARelease(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../scripts/release.sh")
	if err != nil {
		t.Skip("only on Linux and macOS")
	}
	up := &copyOfBesfort{server: &server{dir: t.TempDir()}}
	up.github = up.dir
	up.write(t, "scripts/release.sh", string(script))
	up.git(t, up.dir, "init", "-q", "-b", "main")
	for _, c := range []struct {
		line, tag, want string
		fine            bool
	}{
		{"before v0.1.0", "", "VERSION is fine", true},
		{"v0.1.0 2026-12-27", "", "VERSION is fine", true},
		{"v0.1.0 2026-12-28", "v0.1.0", "This is v0.1.0.", true},
		{"v0.1.0 2026-12-29", "", `has to say "after v0.1.0" now`, false},
		{"after v0.1.0", "", "VERSION is fine", true},
	} {
		up.commit(t, c.line, "internal/release/VERSION", c.line+"\n")
		if c.tag != "" {
			up.git(t, up.dir, "tag", c.tag)
		}
		out, err := exec.CommandContext(t.Context(), "bash", filepath.Join(up.dir, "scripts/release.sh"), "--check").CombinedOutput()
		if (err == nil) != c.fine || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: %v %s", c.line, err, out)
		}
	}
}
