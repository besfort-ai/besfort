package deploy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// copyOfBesfort is a clone with update.sh, and real Git. Docker and the network are stand-ins that write
// down what they are asked.
type copyOfBesfort struct {
	*server
	github string // where the clone comes from
	first  string // the version that runs before
}

func (c *copyOfBesfort) git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-c", "user.name=A", "-c", "user.email=a@example.com", "-c", "protocol.file.allow=always", "-C", dir}, args...)...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func newCopy(t *testing.T) *copyOfBesfort {
	t.Helper()
	s := newServer(t)
	c := &copyOfBesfort{server: s, github: t.TempDir()}
	script, err := os.ReadFile("update.sh")
	if err != nil {
		t.Fatal(err)
	}
	up := &server{dir: c.github}
	up.write(t, "deploy/update.sh", string(script))
	up.write(t, "deploy/setup.sh", "#!/bin/sh\necho \"setup $*\" >> \"$ASKED\"\n[ ! -e fail-setup ] && { [ ! -e fail-new-setup ] || [ ! -e ../b ]; } || { echo 'a setting is wrong' >&2; exit 1; }\n[ ! -e fail-added ] || { [ ! -s fail-added ] && echo 'Added a password. Keep a new copy of the file.' || { cat fail-added; echo; }; rm fail-added; }\necho 'Everything is ready. Start Besfort with: docker compose up'\n")
	up.write(t, "deploy/healthy.sh", "#!/bin/sh\necho \"healthy $*\" >> \"$ASKED\"\n[ ! -e fail-healthy ]\n")
	up.write(t, "deploy/Caddyfile", "one")
	up.write(t, "deploy/Caddyfile.behind", "one")
	up.write(t, "deploy/Caddyfile.inside", "one")
	up.write(t, "migrations/1.sql", "one")
	c.git(t, c.github, "init", "-q", "-b", "main")
	c.git(t, c.github, "add", ".")
	c.git(t, c.github, "commit", "-q", "-m", "The first version")
	c.git(t, t.TempDir(), "clone", "-q", c.github, s.dir+"/clone")
	c.first = c.git(t, c.github, "rev-parse", "HEAD")
	s.dir += "/clone"
	s.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nBESFORT_ENTRA_CLIENT_SECRET='"+secret+"'\n")
	s.write(t, ".git/info/exclude", "/deploy/.env\n/deploy/besfort-*\n/deploy/fail-*\n")
	s.write(t, "../running", c.first[:12])
	s.write(t, "../running.db", "1")
	return c
}

// commit puts a change on GitHub that is in no release yet.
func (c *copyOfBesfort) commit(t *testing.T, title, file, text string) string {
	t.Helper()
	(&server{dir: c.github}).write(t, file, text)
	c.git(t, c.github, "add", ".")
	c.git(t, c.github, "commit", "-q", "-m", title)
	return c.git(t, c.github, "rev-parse", "HEAD")
}

// release puts a new version on GitHub, with the next number: v0.8.0, v0.9.0, v0.10.0.
func (c *copyOfBesfort) release(t *testing.T, title, file, text string) string {
	t.Helper()
	made := c.commit(t, title, file, text)
	c.git(t, c.github, "tag", fmt.Sprintf("v0.%d.0", 8+len(strings.Fields(c.git(t, c.github, "tag")))))
	return made
}

// name is what a person reads for a commit: the number of the release, or the commit.
func (c *copyOfBesfort) name(t *testing.T, commit string) string {
	t.Helper()
	if number := c.git(t, c.github, "tag", "--points-at", commit); number != "" {
		return number
	}
	return commit[:12]
}

// update runs update.sh. more is what docker or curl does differently.
func (c *copyOfBesfort) update(t *testing.T, answer string, more map[string]string, args ...string) (ok bool, out string, asked []string) {
	t.Helper()
	for name, does := range map[string]string{
		"docker": `case "$*" in *"/besfort-server version") cat "$RUNNING";; *goose_db_version*) cat "$RUNNING.db";; "compose ps --format {{.Image}} app") cat "$RUNNING.image" 2>/dev/null || echo besfort-server-app;; *pg_restore*) grep -q "a backup";;
			*pg_dump*) ! ls besfort-*.dump 2>/dev/null | grep -vxF "$(cat "$RUNNING.backups")" || exit 1; echo a backup;; # half of one never has its name
			*" df "*) printf 'x\nx 1 1 41943040 1%% /\n';; "compose up -d --build") git rev-parse --short=12 HEAD > "$RUNNING"; ls ../migrations | tr -dc '0-9\n' | sort -n | tail -n 1 > "$RUNNING.db";; esac`,
		"curl":    `case "$*" in "-sk --noproxy * --max-time 5 --connect-to besfort.example.com:443:127.0.0.1:443 https://besfort.example.com/readyz") echo ready;; esac`,
		"date":    `case "$1" in *S) echo 2027-01-15-183001;; *) echo 2027-01-15-1830;; esac`,
		"df":      `printf 'x\nx 1 1 41943040 1%% /\n'`,
		"sleep":   ``,
		"timeout": `[ "$1 $2" = "-k 5" ] || exit 1; shift 3; exec "$@"`,
	} {
		if d, there := more[name]; there {
			does = d + "\n" + does
		}
		c.write(t, "../bin/"+name, "#!/bin/sh\necho \""+name+" $*\" >> \"$ASKED\"\n"+does)
	}
	var there []string
	for _, name := range c.backups(t) {
		there = append(there, filepath.Base(name))
	}
	c.write(t, "../running.backups", strings.Join(there, "\n"))
	list := filepath.Join(t.TempDir(), "asked")
	cmd := exec.CommandContext(t.Context(), filepath.Join(c.dir, "deploy/update.sh"), args...)
	cmd.Dir, cmd.Stdin = t.TempDir(), strings.NewReader(answer)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(c.dir, "../bin")+":"+os.Getenv("PATH"), "ASKED="+list, "RUNNING="+filepath.Join(c.dir, "../running"))
	b, err := cmd.CombinedOutput()
	if strings.Contains(string(b), secret) {
		t.Errorf("the client secret is on the screen: %s", b)
	}
	lines, _ := os.ReadFile(list)
	return err == nil, string(b), strings.Split(strings.TrimSpace(string(lines)), "\n")
}

func (c *copyOfBesfort) backups(t *testing.T) []string {
	t.Helper()
	list, err := filepath.Glob(filepath.Join(c.dir, "deploy/*besfort*.dump*")) // also an unfinished one
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// What changes something here. Until the person says yes, none of it may happen.
var changing = regexp.MustCompile(`^(docker .*(pg_dump| up | restart | down| stop| rm|prune|run ).*|healthy.*)$`)

func TestUpdate(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Show the devices faster", "a", "1")
	newest := c.release(t, "Keep \x1b[8mmore records", "migrations/2.sql", "two")

	ok, out, asked := c.update(t, "no\n", nil)
	if ok || !strings.Contains(out, "Nothing that runs was changed.") || slices.ContainsFunc(asked, changing.MatchString) || c.backups(t) != nil || c.git(t, c.dir, "rev-parse", "HEAD") != c.first {
		t.Fatalf("after a no: %v %s %q", ok, out, asked)
	}
	for _, want := range []string{"version from before is " + c.name(t, c.first), "newest is " + c.name(t, newest), "What is new (2):\n  - Keep [8mmore records\n  - Show the devices faster\n", "It changes the database."} {
		if !strings.Contains(out, want) {
			t.Errorf("it does not say %q: %s", want, out)
		}
	}
	if ok, _, asked := c.update(t, "", nil); ok || slices.ContainsFunc(asked, changing.MatchString) {
		t.Errorf("without an answer it goes on: %q", asked)
	}

	ok, out, asked = c.update(t, "yes\n", nil, "--address-is-right")
	if !ok || c.git(t, c.dir, "rev-parse", "HEAD") != newest || strings.Contains(out, "Start Besfort with") {
		t.Fatalf("the update: %v %s", ok, out)
	}
	if slices.IndexFunc(asked, func(s string) bool { return strings.HasPrefix(s, "setup") }) > slices.IndexFunc(asked, func(s string) bool { return strings.Contains(s, "goose_db_version") }) {
		t.Errorf("it asks the database before it checks the settings: %q", asked)
	}
	var steps []string
	for _, line := range asked {
		if changing.MatchString(line) || strings.Contains(line, "pg_restore") || strings.HasPrefix(line, "setup") {
			steps = append(steps, line)
		}
	}
	if want := []string{"setup --address-is-right", "docker compose exec -T db pg_dump -U postgres -Fc besfort", "docker compose exec -T db pg_restore -f /dev/null", "setup --address-is-right",
		"docker compose up -d --build", "docker compose restart web", "healthy"}; !slices.Equal(steps, want) {
		t.Errorf("the steps are %q", steps)
	}
	list := c.backups(t)
	if len(list) != 2 {
		t.Fatalf("the backup: %v", list)
	}
	check := exec.CommandContext(t.Context(), "sha256sum", "-c", list[1])
	check.Dir = filepath.Dir(list[0])
	if b, err := check.CombinedOutput(); err != nil {
		t.Errorf("the checksum: %s", b)
	}
	if info, err := os.Stat(list[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the backup: %v %v", info.Mode(), err)
	}
	if !strings.Contains(out, c.goBack(t, c.first, list[0])) || !strings.Contains(out, "The update to "+c.name(t, newest)+" is done.") {
		t.Errorf("it does not say how to go back: %s", out)
	}
	if strings.Contains(out, "too new") {
		t.Errorf("it warns of the very backup that fits: %s", out)
	}

	ok, out, asked = c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, "You have the newest version, "+c.name(t, newest)) || slices.ContainsFunc(asked, changing.MatchString) {
		t.Errorf("a second time: %v %s", ok, out)
	}
	c.release(t, "Correct a word", "a", "2")
	if _, out, _ = c.update(t, "no\n", nil); strings.Contains(out, "It changes the database") {
		t.Errorf("a version that leaves the database alone: %s", out)
	}
}

// An update goes from release to release. A server that is on a newer commit stays there, because its database can be too
// new for the release.
func TestUpdateGoesFromReleaseToRelease(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	stays := func(when, want string) {
		t.Helper()
		before := c.git(t, c.dir, "rev-parse", "HEAD")
		ok, out, asked := c.update(t, "yes\n", nil)
		if !ok || !strings.Contains(out, want) || slices.ContainsFunc(asked, changing.MatchString) || c.git(t, c.dir, "rev-parse", "HEAD") != before {
			t.Errorf("%s: %v %s", when, ok, out)
		}
	}
	c.commit(t, "Only on main", "a", "1")
	stays("no release", "You have version "+c.first[:12]+". There is no release yet where this folder comes from")

	// None of these is a release: other names, a tag from here, and one that is not on main.
	for _, name := range []string{"v1", "v1.0.0-rc1", "vnext", "1.0.0"} {
		c.git(t, c.github, "tag", name)
	}
	c.git(t, c.dir, "fetch", "-q", "origin", "main")
	c.git(t, c.dir, "tag", "v9.9.9", "origin/main")
	c.git(t, c.github, "checkout", "-q", "-b", "another")
	c.commit(t, "Not on main", "b", "1")
	c.git(t, c.github, "tag", "v8.8.8")
	c.git(t, c.github, "checkout", "-q", "main")
	stays("no release on main", "There is no release yet")
	c.git(t, c.github, "tag", "-d", "v1", "v1.0.0-rc1", "vnext", "1.0.0", "v8.8.8")

	// A number is no text: v0.10.0 is newer than v0.9.0. A tag with a text of its own counts like one without.
	c.release(t, "The first release", "a", "2")
	c.release(t, "The second release", "a", "3")
	third := c.commit(t, "The third release", "a", "4")
	c.git(t, c.github, "tag", "-a", "-m", "with a text", "v0.10.0")
	after := c.commit(t, "After the third release", "migrations/2.sql", "two")
	c.git(t, c.dir, "config", "remote.origin.url", "https://github.com/example/besfort.git")
	c.git(t, c.dir, "config", "url."+c.github+".insteadOf", "https://github.com/example/besfort.git")
	ok, out, _ := c.update(t, "yes\n", nil)
	if !ok || c.git(t, c.dir, "rev-parse", "HEAD") != third || !strings.Contains(out, "The newest is v0.10.0 from ") || !strings.Contains(out, "The update to v0.10.0 is done.") ||
		!strings.Contains(out, "What is new (4):") || strings.Contains(out, "After the third") || !strings.Contains(out, "https://github.com/example/besfort/releases\n") {
		t.Fatalf("to the newest release: %v %s", ok, out)
	}
	stays("on the newest release", "You have the newest version, v0.10.0.")

	// Somebody ran "git pull". The first update brings what is here, and then nothing leads back to the release.
	c.git(t, c.dir, "pull", "-q")
	ok, out, _ = c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, "from before is v0.10.0 from ") || !strings.Contains(out, "The files here are "+after[:12]+" from ") || !strings.Contains(out, "The update to "+after[:12]+" is done.") ||
		!strings.Contains(out, "To go back to v0.10.0: ") || strings.Contains(out, "github.com/example") {
		t.Errorf("newer files than the release: %v %s", ok, out)
	}
	stays("newer than the release", "This server has "+after[:12]+", a version from after v0.10.0 and before the next release.")
	next := c.release(t, "The next release", "a", "5") // the helper counts the tags, so this is v0.11.0
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || c.git(t, c.dir, "rev-parse", "HEAD") != next || !strings.Contains(out, "from before is "+after[:12]) || !strings.Contains(out, "The update to v0.11.0 is done.") {
		t.Errorf("the next release: %v %s", ok, out)
	}
	c.git(t, c.github, "tag", "-d", "v0.11.0")
	stays("a release that is gone", "a version from after v0.10.0")
}

// The files here can be older than the version that runs, after "git reset" for example. When that one has changed the
// database, an update to the release would lead back, to a version that does not start with it.
func TestUpdateNeverLeadsBackOverTheDatabase(t *testing.T) {
	t.Parallel()
	for name, older := range map[string]bool{"to the release": false, "to a version before it": true} {
		t.Run(name, func(t *testing.T) {
			c := newCopy(t)
			release := c.release(t, "The first release", "a", "1")
			after := c.commit(t, "Another table", "migrations/2.sql", "two")
			c.git(t, c.dir, "pull", "-q")
			if ok, out, _ := c.update(t, "yes\n", nil); !ok {
				t.Fatal(out)
			}
			if older {
				release = c.first
			}
			c.git(t, c.dir, "reset", "-q", "--hard", release)
			back := `git merge --ff-only ` + after[:12]
			ok, out, asked := c.update(t, "yes\n", nil)
			if ok || !strings.Contains(out, "this would lead back") || !strings.Contains(out, `"`+back+`"`) || slices.ContainsFunc(asked, changing.MatchString) || c.git(t, c.dir, "rev-parse", "HEAD") != release {
				t.Fatalf("%v %s", ok, out)
			}
			c.git(t, c.dir, strings.Fields(back)[1:]...)
			if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "a version from after v0.8.0") {
				t.Errorf("after the command: %v %s", ok, out)
			}
			// The next release is newer than both, so it goes on from there.
			c.release(t, "The next release", "b", "1")
			c.git(t, c.dir, "reset", "-q", "--hard", release)
			if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "from before is "+after[:12]) || !strings.Contains(out, "The update to v0.9.0 is done.") {
				t.Errorf("the next release: %v %s", ok, out)
			}
		})
	}
}

// The same when the app is down, so that only the database can say it.
func TestUpdateLooksAtTheDatabaseWhenTheAppIsDown(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	release := c.release(t, "The first release", "a", "1")
	newest := c.commit(t, "Another table", "migrations/2.sql", "two")
	c.git(t, c.dir, "pull", "-q")
	c.git(t, c.dir, "reset", "-q", "--hard", release)
	c.write(t, "../running", "")
	c.write(t, "../running.db", "2")
	ok, out, asked := c.update(t, "yes\n", nil)
	if ok || !strings.Contains(out, "The app does not run, and the database is newer than "+release[:12]) || !strings.Contains(out, `"git merge --ff-only origin/main"`) || slices.ContainsFunc(asked, changing.MatchString) || c.git(t, c.dir, "rev-parse", "HEAD") != release {
		t.Fatalf("%v %s", ok, out)
	}
	c.git(t, c.dir, "merge", "-q", "--ff-only", "origin/main")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || c.git(t, c.dir, "rev-parse", "HEAD") != newest || !strings.Contains(out, "The update to "+newest[:12]+" is done.") {
		t.Errorf("after the command: %v %s", ok, out)
	}
}

// A clone with only the newest commits can't say which releases are before it.
func TestUpdateWithoutTheWholeHistory(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "The first release", "a", "1")
	after := c.commit(t, "After it", "a", "2")
	short := filepath.Join(t.TempDir(), "clone")
	c.git(t, t.TempDir(), "clone", "-q", "--depth", "1", "file://"+c.github, short)
	for _, name := range []string{"deploy/.env", ".git/info/exclude"} {
		b, _ := os.ReadFile(filepath.Join(c.dir, name))
		(&server{dir: short}).write(t, name, string(b))
	}
	c.dir = short
	c.write(t, "../running", after[:12])
	c.write(t, "../running.db", "1")
	if ok, out, asked := c.update(t, "yes\n", nil); ok || !strings.Contains(out, "git fetch --unshallow") || slices.ContainsFunc(asked, changing.MatchString) {
		t.Errorf("%v %s", ok, out)
	}
	c.git(t, c.dir, "-c", "protocol.file.allow=always", "fetch", "-q", "--unshallow")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "a version from after v0.8.0") {
		t.Errorf("with the whole history: %v %s", ok, out)
	}
}

// An older update.sh went to the newest commit of main and stopped there. The one that is here now ends that update, and
// doesn't lead back to the release.
func TestUpdateGoesOnToWhatAnOlderScriptBegan(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "The release", "a", "1")
	began := c.commit(t, "After the release", "b", "1")
	c.git(t, c.dir, "pull", "-q")
	c.write(t, ".git/besfort-update", c.first+"\n"+began+"\n\nno\n")
	ok, out, _ := c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, "This one goes on with it") || !strings.Contains(out, "from before is "+c.first[:12]) || !strings.Contains(out, "The update to "+began[:12]+" is done.") || c.git(t, c.dir, "rev-parse", "HEAD") != began {
		t.Errorf("%v %s", ok, out)
	}
	if ok, out, _ := c.update(t, "", nil); !ok || !strings.Contains(out, "before the next release") {
		t.Errorf("after that: %v %s", ok, out)
	}
}

func TestUpdateStops(t *testing.T) {
	t.Parallel()
	const old, updated = "old", "new" // which files are there afterwards
	docker := func(when, does string) map[string]string {
		return map[string]string{"docker": `case "$*" in ` + when + `) ` + does + `;; esac`}
	}
	for name, x := range map[string]struct {
		more   map[string]string
		change func(c *copyOfBesfort)
		args   []string
		want   string
		files  string
		backup bool // there is one afterwards
	}{
		"another option":        {args: []string{"--now"}, want: "Usage: ./update.sh", files: old},
		"no settings":           {change: func(c *copyOfBesfort) { _ = os.Remove(filepath.Join(c.dir, "deploy/.env")) }, want: "There is no ", files: old},
		"an older version":      {change: func(c *copyOfBesfort) { c.git(t, c.dir, "checkout", "-q", "--detach") }, want: `"git switch main"`, files: old},
		"a changed file":        {change: func(c *copyOfBesfort) { c.write(t, "deploy/healthy.sh", "mine") }, want: "\n M healthy.sh\n", files: old},
		"a change with git add": {change: func(c *copyOfBesfort) { c.write(t, "deploy/healthy.sh", "mine"); c.git(t, c.dir, "add", ".") }, want: "\nM  healthy.sh\n", files: old},
		"an own commit":         {change: func(c *copyOfBesfort) { c.git(t, c.dir, "commit", "-q", "--allow-empty", "-m", "mine") }, want: "changes of its own", files: old},
		"no GitHub":             {change: func(c *copyOfBesfort) { _ = os.RemoveAll(c.github) }, want: "could not be fetched from GitHub, so nothing was changed", files: old},
		"no answer from GitHub": {more: map[string]string{"timeout": `case "$*" in *fetch*) exit 124;; esac`}, want: "no answer for 60 seconds", files: old},
		"no database":           {more: docker(`*goose_db_version*`, "exit 1"), want: "The database did not answer", files: old},
		"a silent database":     {more: docker(`*goose_db_version*`, `[ ! -e "$RUNNING.asked" ] || exit 1; : > "$RUNNING.asked"`), want: "did not answer any more, so there is no backup, and nothing was changed", files: old},
		"a full disk":           {more: map[string]string{"df": `printf 'x\nx 1 1 2097152 1%% /\n'; exit`}, want: "Only 2 GB of disk space", files: old},
		"Docker's own disk":     {more: docker(`*" df "*`, `printf 'x\nx 1 1 1048576 1%% /\n'; exit`), want: "Only 1 GB of disk space", files: old},
		"no backup":             {more: docker(`*pg_dump*`, "echo half; exit 1"), want: "There is no backup, so nothing was changed", files: old},
		"a broken backup":       {more: docker(`*pg_restore*`, "exit 1"), want: "There is no backup, so nothing was changed", files: old},
		"a file in the way":     {change: func(c *copyOfBesfort) { c.write(t, "b", "mine") }, want: "The new files could not be put here", files: old, backup: true},
		"a wrong setting":       {change: func(c *copyOfBesfort) { c.write(t, "deploy/fail-setup", "") }, want: "a setting is wrong\nNothing was changed. The lines above are from ./setup.sh. When they are settled, run ./update.sh, or ./update.sh --address-is-right", files: old},
		"a new setting":         {change: func(c *copyOfBesfort) { c.write(t, "deploy/fail-new-setup", "") }, want: "What ran before still runs", files: updated, backup: true},
		"it does not build":     {more: docker(`"compose up"*`, "exit 1"), want: "The new version did not start", files: updated, backup: true},
		"no web server":         {more: docker(`"compose restart"*`, "exit 1"), want: "the web server did not start again", files: updated, backup: true},
		"it is not ready":       {more: map[string]string{"curl": `[ -e ../b ] || { echo ready; exit; }; echo starting; exit`}, want: "it is not ready yet", files: updated, backup: true},
		"the old one stays":     {more: docker(`"compose up"*`, "exit 0"), want: "not with the new version", files: updated, backup: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCopy(t)
			newest := c.release(t, "Show the devices faster", "b", "1")
			if x.change != nil {
				x.change(c)
			}
			before := c.git(t, c.dir, "rev-parse", "HEAD")
			ok, out, asked := c.update(t, "yes\n", x.more, x.args...)
			if ok || !strings.Contains(out, x.want) {
				t.Fatalf("%v %s", ok, out)
			}
			if is := c.git(t, c.dir, "rev-parse", "HEAD"); is != map[string]string{old: before, updated: newest}[x.files] {
				t.Error("the wrong files are there")
			}
			if (len(c.backups(t)) == 2) != x.backup || len(c.backups(t)) == 1 {
				t.Errorf("the backups: %v", c.backups(t))
			}
			if x.files == old && slices.ContainsFunc(asked, func(s string) bool { return strings.Contains(s, " up ") }) {
				t.Errorf("it goes on: %q", asked)
			}
			if x.files == updated && !strings.Contains(out, "run ./update.sh again") {
				t.Errorf("it does not say what to do: %s", out)
			}
			if (name == "it is not ready" || name == "it does not build") && !strings.Contains(out, c.goBackAlone(t, c.first)) {
				t.Errorf("it does not say how to go back: %s", out)
			}
		})
	}
}

// A folder that Git can't read, for example a download without Git or one of another account.
func TestUpdateWithoutGit(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	if err := os.RemoveAll(filepath.Join(c.dir, ".git")); err != nil {
		t.Fatal(err)
	}
	if ok, out, asked := c.update(t, "yes\n", nil); ok || !strings.Contains(out, "Git can't read this folder") || strings.Contains(out, "git switch main") || slices.ContainsFunc(asked, changing.MatchString) {
		t.Errorf("%v %s", ok, out)
	}
}

// goBack is what the script says when the database was changed: only with the backup.
func (c *copyOfBesfort) goBack(t *testing.T, version, backup string) string {
	t.Helper()
	return c.back(t, version) + `: "git checkout ` + version[:12] + ` && chmod a+r Caddyfile Caddyfile.behind Caddyfile.inside", then restore ` + filepath.Base(backup) + " as in the guide"
}

// goBackAlone is what it says when the database still fits the version from before.
func (c *copyOfBesfort) goBackAlone(t *testing.T, version string) string {
	t.Helper()
	return c.back(t, version) + `: "git checkout ` + version[:12] + ` && chmod a+r Caddyfile Caddyfile.behind Caddyfile.inside && docker compose up -d --build && docker compose restart web"`
}

func (c *copyOfBesfort) back(t *testing.T, version string) string {
	t.Helper()
	if name := c.name(t, version); name != version[:12] {
		return "To go back to " + name
	}
	return "To go back"
}

const newestAlready = "You have the newest version"

// After a stop, the way back leads to the last version that ran, with a backup that fits it.
func TestTheWayBackAfterAStop(t *testing.T) {
	t.Parallel()
	// The new version changes the database and then does not start.
	const changes = `case "$*" in "compose up"*) : > "$RUNNING"; echo 2 > "$RUNNING.db"; exit 1;; esac`
	c := newCopy(t)
	broken := c.release(t, "A version that never ran", "migrations/2.sql", "two")
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `case "$*" in "compose up"*) : > "$RUNNING"; exit 1;; esac`}); ok || !strings.Contains(out, c.goBackAlone(t, c.first)) || !strings.Contains(out, "run ./update.sh again") {
		t.Errorf("the database is as before: %v %s", ok, out)
	}
	ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": changes})
	second := "besfort-2027-01-15-183001.dump" // the database had not changed, so the newer backup fits
	if ok || !strings.Contains(out, "did not come to its end") || !strings.Contains(out, c.goBack(t, c.first, second)) || len(c.backups(t)) != 4 {
		t.Fatalf("a second try: %v %s %v", ok, out, c.backups(t))
	}
	for _, name := range c.backups(t) { // the script gives no name twice in one second, this test would
		if !strings.Contains(name, second) {
			_ = os.Remove(name)
		}
	}
	newest := c.release(t, "Repair it", "a", "1")
	ok, out, _ = c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, "from before is "+c.name(t, c.first)) || !strings.Contains(out, c.goBack(t, c.first, second)) || strings.Contains(out, "git checkout "+broken[:12]) || !strings.Contains(out, "update to "+c.name(t, newest)+" is done") {
		t.Errorf("after the repair: %v %s", ok, out)
	}
	if ok, out, _ := c.update(t, "", nil); !ok || !strings.Contains(out, newestAlready) {
		t.Errorf("after that: %v %s", ok, out)
	}
}

// The new version runs, but the web server still has its settings from before.
func TestUpdateRestartsTheWebServerLater(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Show the devices faster", "b", "1")
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `[ "$2" != restart ] || exit 1`}); ok || !strings.Contains(out, "the web server did not start again") {
		t.Fatalf("%v %s", ok, out)
	}
	ok, out, asked := c.update(t, "yes\n", nil)
	if !ok || strings.Contains(out, newestAlready) || !slices.Contains(asked, "docker compose restart web") || !strings.Contains(out, c.goBackAlone(t, c.first)) {
		t.Errorf("%v %s %q", ok, out, asked)
	}
	if ok, out, _ := c.update(t, "", nil); !ok || !strings.Contains(out, newestAlready) {
		t.Errorf("after that: %v %s", ok, out)
	}
}

// Somebody brought a newer version here by hand after an update that stopped.
func TestUpdateForgetsAnOldStop(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Show the devices faster", "b", "1")
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `[ "$2" != restart ] || exit 1`}); ok {
		t.Fatal(out)
	}
	by := c.release(t, "Correct a word", "b", "2")
	c.git(t, c.dir, "pull", "-q")
	c.write(t, "../running", by[:12])
	if ok, out, _ := c.update(t, "", nil); !ok || !strings.Contains(out, newestAlready) {
		t.Errorf("%v %s", ok, out)
	}
	c.release(t, "Correct another word", "b", "3")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, c.goBackAlone(t, by)) {
		t.Errorf("the next update: %v %s", ok, out)
	}
}

// The database is newer than the app that still answers, so no backup of today fits that app.
func TestUpdateWithADatabaseThatIsNewer(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Keep more records", "migrations/2.sql", "two")
	c.write(t, "../running.db", "2")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "too new for that version") || strings.Contains(out, "git checkout") {
		t.Errorf("%v %s", ok, out)
	}
}

func TestOnlyOneUpdateAtATime(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Show the devices faster", "b", "1")
	second := filepath.Join(c.dir, "../second")
	// The first question for "ready" starts a second update, and only the first one: without the lock, every
	// update would start another one, without end.
	ok, out, _ := c.update(t, "yes\n", map[string]string{"curl": "if mkdir '" + second + ".once' 2>/dev/null; then echo yes | ./update.sh > '" + second + "' 2>&1; fi"})
	if says, _ := os.ReadFile(second); !ok || !strings.Contains(string(says), "Another ./update.sh is open") || len(c.backups(t)) != 2 {
		t.Errorf("%v %s\nthe second one: %s", ok, out, says)
	}
}

// Somebody ran "git pull" and no more.
func TestUpdateGoesOnAfterAStop(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	newest := c.release(t, "Show the devices faster", "b", "1")
	c.git(t, c.dir, "pull", "-q")
	ok, out, _ := c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, "from before is "+c.name(t, c.first)) || !strings.Contains(out, "  - Show the devices faster") || !strings.Contains(out, "update to "+c.name(t, newest)+" is done") || !strings.Contains(out, c.goBackAlone(t, c.first)) {
		t.Errorf("%v %s", ok, out)
	}
	// An app that doesn't know its version, from before it could say one.
	c.write(t, "../running", "dev")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "The app does not name a version that works") || strings.Contains(out, "git checkout") || !strings.Contains(out, "only you know where to go back to") || strings.Contains(out, "What is new") || !strings.Contains(out, "is done") {
		t.Errorf("%v %s", ok, out)
	}
	// What is not well after an update is no failed update.
	c.release(t, "Correct a word", "b", "2")
	c.write(t, "deploy/fail-healthy", "")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, `What stands behind "look at" needs you`) {
		t.Errorf("%v %s", ok, out)
	}
}

// sick is a curl that gets no "ready" while this version runs.
func sick(version string) map[string]string {
	return map[string]string{"curl": `[ "$(cat "$RUNNING")" != ` + version[:12] + ` ] || exit 0`}
}

// Two updates in a row fail. The first of them runs, but never works, so nobody may be sent back to it.
func TestTheWayBackAfterTwoFailedUpdates(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	broken := c.release(t, "A version that never works", "migrations/2.sql", "two")
	ok, out, _ := c.update(t, "yes\n", sick(broken))
	first := "besfort-2027-01-15-1830.dump"
	if ok || !strings.Contains(out, "it is not ready yet") || !strings.Contains(out, c.goBack(t, c.first, first)) {
		t.Fatalf("the first one: %v %s", ok, out)
	}
	c.release(t, "A version with a file that is in the way", "b", "1")
	c.write(t, "b", "mine")
	if ok, out, _ := c.update(t, "yes\n", sick(broken)); ok || !strings.Contains(out, "could not be put here, so what ran before still runs") {
		t.Fatalf("the second one: %v %s", ok, out)
	}
	if err := os.Remove(filepath.Join(c.dir, "b")); err != nil {
		t.Fatal(err)
	}
	for _, name := range c.backups(t) { // this test has only two names for a backup
		if !strings.Contains(name, first) {
			_ = os.Remove(name)
		}
	}
	ok, out, _ = c.update(t, "yes\n", sick(broken))
	if !ok || !strings.Contains(out, "did not come to its end") || !strings.Contains(out, "from before is "+c.name(t, c.first)) || !strings.Contains(out, c.goBack(t, c.first, first)) || strings.Contains(out, "git checkout "+broken[:12]) {
		t.Errorf("the third one: %v %s", ok, out)
	}
}

// The new version was slow and got ready later, so the next update starts from it.
func TestAnUpdateThatWasOnlySlow(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	slow := c.release(t, "Keep more records", "migrations/2.sql", "two")
	if ok, out, _ := c.update(t, "yes\n", sick(slow)); ok {
		t.Fatal(out)
	}
	for _, name := range c.backups(t) {
		_ = os.Remove(name) // a month ago
	}
	c.release(t, "Keep even more", "migrations/3.sql", "three")
	ok, out, _ := c.update(t, "yes\n", nil)
	if !ok || strings.Contains(out, "did not come to its end") || !strings.Contains(out, "from before is "+c.name(t, slow)) || !strings.Contains(out, c.goBack(t, slow, c.backups(t)[0])) {
		t.Errorf("%v %s", ok, out)
	}
}

// An update by hand failed, so there is no note, and the files are of a version that never worked.
func TestUpdateAfterAFailedOneByHand(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	broken := c.release(t, "A version that never works", "b", "1")
	c.git(t, c.dir, "pull", "-q")
	c.release(t, "Repair it", "b", "2")
	for what, runs := range map[string]string{"the app is down": "", "it runs and does not work": broken[:12]} {
		c.write(t, "../running", runs)
		_, out, _ := c.update(t, "no\n", sick(broken))
		if !strings.Contains(out, "only you know which one worked last. The files here are "+c.name(t, broken)) || !strings.Contains(out, "What is new (1):\n  - Repair it\n") || strings.Contains(out, "from before is") {
			t.Errorf("%s: %s", what, out)
		}
	}
	if ok, out, _ := c.update(t, "yes\n", sick(broken)); !ok || strings.Contains(out, "git checkout") || !strings.Contains(out, "only you know where to go back to") {
		t.Errorf("%v %s", ok, out)
	}
}

// What ran before is not known, and a second try must not take the new version for it.
func TestUpdateNeverLeadsBackToTheNewVersion(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.write(t, "../running", "dev")
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `[ "$2" != restart ] || exit 1`}); ok || !strings.Contains(out, "the web server did not start again") {
		t.Fatalf("%v %s", ok, out)
	}
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || strings.Contains(out, "git checkout") || !strings.Contains(out, "only you know where to go back to") {
		t.Errorf("%v %s", ok, out)
	}
}

// The new files need a setting, and until ./setup.sh has added it, Docker says nothing about the app.
func TestUpdateAsksAgainAfterANewSetting(t *testing.T) {
	t.Parallel()
	const later = `case "$*" in *"/besfort-server version") grep -q ^setup "$ASKED" || exit 1;; esac`
	c := newCopy(t)
	c.release(t, "Show the devices faster", "b", "1")
	c.git(t, c.dir, "pull", "-q")
	ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": later})
	if !ok || !strings.Contains(out, "from before is "+c.name(t, c.first)) || !strings.Contains(out, c.goBackAlone(t, c.first)) {
		t.Errorf("after a git pull: %v %s", ok, out)
	}

	// The same, long after an update that was only slow. Its note and its backup are over.
	c = newCopy(t)
	slow := c.release(t, "Keep more records", "migrations/2.sql", "two")
	if ok, out, _ := c.update(t, "yes\n", sick(slow)); ok {
		t.Fatal(out)
	}
	for _, name := range c.backups(t) {
		_ = os.Remove(name) // a month ago
	}
	c.release(t, "Keep even more", "migrations/3.sql", "three")
	c.git(t, c.dir, "pull", "-q")
	ok, out, _ = c.update(t, "yes\n", map[string]string{"docker": later})
	if !ok || strings.Contains(out, "did not come to its end") || !strings.Contains(out, "from before is "+c.name(t, slow)) || !strings.Contains(out, c.goBack(t, slow, c.backups(t)[0])) {
		t.Errorf("after a slow update: %v %s", ok, out)
	}
}

// The update changed the database and then stopped, and the old version still answers. Only the backup from
// before the change fits it, not the one of the next try.
func TestTheOldVersionStillAnswersAfterAChange(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Keep more records", "migrations/2.sql", "two")
	const changes = `[ "$2" != up ] || { echo 2 > "$RUNNING.db"; exit 1; }`
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": changes}); ok {
		t.Fatal(out)
	}
	first, second := "besfort-2027-01-15-1830.dump", "besfort-2027-01-15-183001.dump"
	ok, out, _ := c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, "from before is "+c.name(t, c.first)) || !strings.Contains(out, c.goBack(t, c.first, first)) || !strings.Contains(out, "The backup from today, "+second+", has the database as it was just before this update.") {
		t.Errorf("%v %s", ok, out)
	}
}

func TestTheWayBackWithASilentDatabase(t *testing.T) {
	t.Parallel()
	const silent = `case "$*" in "compose up"*) : > "$RUNNING.silent"; exit 1;; *goose_db_version*) [ ! -e "$RUNNING.silent" ] || exit 1;; esac`
	c := newCopy(t)
	c.release(t, "Show the devices faster", "b", "1")
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": silent}); ok || !strings.Contains(out, c.goBackAlone(t, c.first)) {
		t.Errorf("the update does not change the database: %v %s", ok, out)
	}
	c = newCopy(t)
	c.release(t, "Keep more records", "migrations/2.sql", "two")
	ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": silent})
	for _, want := range []string{"nobody can say whether it was changed", "Up to 1, go back with: \"git checkout " + c.first[:12] + " && chmod", "restore " + filepath.Base(c.backups(t)[0])} {
		if ok || !strings.Contains(out, want) || strings.Contains(out, "To go back") {
			t.Errorf("it lacks %q: %v %s", want, ok, out)
		}
	}
}

// A failed update left a change in the database that the next version takes back. So the database had more
// changes than the newest version has, and the script saw that before it became silent.
func TestASilentDatabaseThatHadMoreChanges(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	broken := c.release(t, "Keep more records", "migrations/2.sql", "two")
	if ok, out, _ := c.update(t, "yes\n", sick(broken)); ok {
		t.Fatal(out)
	}
	c.git(t, c.github, "rm", "-q", "migrations/2.sql")
	c.release(t, "Take it back", "a", "1")
	more := sick(broken)
	more["docker"] = `case "$*" in "compose up"*) : > "$RUNNING.silent"; exit 1;; *goose_db_version*) [ ! -e "$RUNNING.silent" ] || exit 1;; esac`
	if ok, out, _ := c.update(t, "yes\n", more); ok || !strings.Contains(out, c.goBack(t, c.first, "besfort-2027-01-15-1830.dump")) || strings.Contains(out, "nothing is lost") {
		t.Errorf("%v %s", ok, out)
	}
}

// The tenth change comes after the ninth.
func TestUpdateCountsTheChangesOfTheDatabase(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	nine := c.release(t, "Nine", "migrations/00009_nine.sql", "9")
	c.git(t, c.dir, "pull", "-q")
	c.write(t, "../running", nine[:12])
	c.write(t, "../running.db", "9")
	c.release(t, "Eleven", "migrations/00011_eleven.sql", "11")
	ok, out, _ := c.update(t, "yes\n", nil)
	if !ok || !strings.Contains(out, c.goBack(t, nine, c.backups(t)[0])) {
		t.Errorf("%v %s", ok, out)
	}
	c.release(t, "Correct a word", "b", "1")
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "The database fits both versions") {
		t.Errorf("without a change: %v %s", ok, out)
	}
}

// Only what the person saw gets installed, also when somebody fetches something newer meanwhile.
func TestUpdateInstallsWhatItShowed(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	shown := c.release(t, "Show the devices faster", "b", "1")
	ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `case "$*" in *pg_dump*) git -C '` + c.github + `' -c user.name=A -c user.email=a@example.com commit -q --allow-empty -m later && git fetch -q origin main 2>/dev/null;; esac`})
	if is := c.git(t, c.dir, "rev-parse", "HEAD"); !ok || is != shown {
		t.Errorf("%v, it installed %s: %s", ok, is, out)
	}
	if later := c.git(t, c.dir, "rev-parse", "origin/main"); later == shown {
		t.Error("nothing newer came, so this test shows nothing")
	}
}

// setup.sh may add a setting already before the question. Nobody may miss that.
func TestUpdateSaysThatASettingWasAdded(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.write(t, "deploy/fail-added", "")
	c.release(t, "Show the devices faster", "b", "1")
	if _, out, _ := c.update(t, "no\n", nil); !strings.Contains(out, "Added a password. Keep a new copy of the file.\n") || strings.Contains(out, "Everything is ready") {
		t.Error(out)
	}
}

// setup.sh may also take a setting out, and that is said too.
func TestUpdateSaysThatASettingWasRemoved(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.write(t, "deploy/fail-added", "Removed the empty COMPOSE_FILE.")
	c.release(t, "Show the devices faster", "b", "1")
	if _, out, _ := c.update(t, "no\n", nil); !strings.Contains(out, "Removed the empty COMPOSE_FILE.\n") {
		t.Error(out)
	}
}

// Behind another web server, Besfort's own one says whether it is ready. The other one may listen elsewhere.
func TestUpdateBehindAnotherWebServer(t *testing.T) {
	t.Parallel()
	const behind = "COMPOSE_FILE='compose.yaml:compose.behind.yaml'\n"
	for port, line := range map[string]string{"8080": behind, "8081": "BESFORT_PORT=8081\n" + behind, "8082": "export BESFORT_PORT=8082 # ours\n export COMPOSE_FILE = compose.yaml:compose.behind.yaml # both\n",
		"8083": "COMPOSE_FILE=other.yaml\nCOMPOSE_FILE: \"compose.yaml:compose.behind.yaml\"\nBESFORT_PORT=\"8083\"\n", "8080 ": "BESFORT_PORT=${WEB_PORT:-8080}\n" + behind, " 8080": "BESFORT_PORT=\n" + behind} {
		port = strings.TrimSpace(port)
		c := newCopy(t)
		newest := c.release(t, "Show the devices faster", "a", "1")
		c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\n"+line)
		only := map[string]string{"curl": `case "$*" in *"X-Real-IP: 127.0.0.1 http://127.0.0.1:` + port + `/readyz") echo ready;; esac; exit`}
		if ok, out, _ := c.update(t, "yes\n", only); !ok || c.git(t, c.dir, "rev-parse", "HEAD") != newest {
			t.Errorf("port %s: %s", port, out)
		}
	}
}
