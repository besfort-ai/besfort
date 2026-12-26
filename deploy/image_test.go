package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const imageFile = "compose.yaml:compose.image.yaml"

// names is compose.image.yaml when it names the image of a version.
func names(t *testing.T, version string) string {
	t.Helper()
	b, err := os.ReadFile("compose.image.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`(?m)^# version: .*$`).ReplaceAllString(string(b), "# version: "+version)
}

// An update with ready-made images goes from one that is named on GitHub to the next one, and to nothing between.
func TestUpdateWithAReadyMadeImage(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	const file = "deploy/compose.image.yaml"
	before := c.release(t, "Name the first image", file, names(t, c.first))
	c.git(t, c.dir, "pull", "-q")
	env := "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='" + imageFile + "'\n"
	c.write(t, "deploy/.env", env)
	c.write(t, "../running.image", anImage)
	// What runs afterwards is the version in the file, not the one of the folder.
	loads := map[string]string{"docker": `[ "$*" != "compose up -d --build" ] || { sed -n 's/^# version: \(.\{12\}\).*/\1/p' compose.image.yaml > "$RUNNING"; ls ../migrations | tr -dc '0-9\n' | sort -n | tail -n 1 > "$RUNNING.db"; exit; }`,
		"df": `printf 'x\nx 1 1 2097152 1%% /\n'; exit`} // 2 GB are enough

	c.commit(t, "Show the devices faster", "a", "1")
	if ok, out, asked := c.update(t, "yes\n", loads); !ok || !strings.Contains(out, newestAlready+", "+c.name(t, before)) || slices.ContainsFunc(asked, changing.MatchString) {
		t.Fatalf("a newer version without an image: %v %s", ok, out)
	}
	second := c.commit(t, "Keep more records", "migrations/2.sql", "two")
	newest := c.release(t, "Name the second image", file, names(t, second))
	c.commit(t, "Not in an image yet", "b", "1")

	ok, out, _ := c.update(t, "no\n", loads)
	for _, want := range []string{"version from before is " + c.name(t, before), "newest is " + c.name(t, newest), "  - Show the devices faster\n", "It changes the database.", "Nothing that runs was changed."} {
		if ok || !strings.Contains(out, want) {
			t.Errorf("it does not say %q: %s", want, out)
		}
	}
	if strings.Contains(out, "Not in an image yet") {
		t.Errorf("it promises what the image does not have: %s", out)
	}
	c.write(t, "deploy/.env", strings.Replace(env, imageFile, "compose.yaml", 1))
	if ok, out, _ := c.update(t, "yes\n", map[string]string{"df": loads["df"]}); ok || !strings.Contains(out, "Only 2 GB of disk space are free, and an update needs 3") {
		t.Errorf("building with little space: %v %s", ok, out)
	}
	c.write(t, "deploy/.env", env)
	ok, out, _ = c.update(t, "yes\n", loads)
	if !ok || c.git(t, c.dir, "rev-parse", "HEAD") != newest || !strings.Contains(out, "Loading the new version.") || !strings.Contains(out, "The update to "+c.name(t, newest)+" is done.") || !strings.Contains(out, c.goBack(t, before, c.backups(t)[0])) {
		t.Fatalf("the update: %v %s", ok, out)
	}
	if ok, out, _ := c.update(t, "yes\n", loads); !ok || !strings.Contains(out, newestAlready+", "+c.name(t, newest)) {
		t.Errorf("a second time: %v %s", ok, out)
	}

	// Somebody wants to build it on the server again.
	c.write(t, "deploy/.env", strings.Replace(env, imageFile, "compose.yaml", 1))
	if ok, out, _ := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "from before is "+second[:12]) || !strings.Contains(out, "The update to "+c.name(t, newest)+" is done.") {
		t.Errorf("back to an own build: %v %s", ok, out)
	}
}

// What is new goes up to the version of the image. Other commits can stand between that version and the one that names
// the image, and after "git pull" there are commits that no image has.
func TestWhatIsNewInAReadyMadeImage(t *testing.T) {
	t.Parallel()
	const file = "deploy/compose.image.yaml"
	for name, is := range map[string]struct {
		pull  bool
		image string
	}{
		"as it is":                        {false, anImage},
		"after git pull":                  {true, anImage},
		"the name before":                 {false, "ghcr.io/besfort-ai/besfort@sha256:1"},
		"the name before, after git pull": {true, "ghcr.io/besfort-ai/besfort@sha256:1"},
	} {
		c := newCopy(t)
		first := c.release(t, "Name the first image", file, names(t, c.first))
		c.git(t, c.dir, "pull", "-q")
		c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='"+imageFile+"'\n")
		c.write(t, "../running.image", is.image)
		second := c.commit(t, "In the second image", "a", "1")
		c.commit(t, "Merged after it was built", "b", "1")
		newest := c.name(t, c.release(t, "Name the second image", file, names(t, second)))
		c.commit(t, "Only on main", "c", "1")
		if is.pull {
			c.git(t, c.dir, "pull", "-q")
			newest = second[:12] // the real setup.sh first puts the files back to the release
		}
		for range 2 { // the second try goes on with the first, and knows that the version from before was an image
			ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `[ "$*" != "compose up -d --build" ] || exit 1`})
			if ok || !strings.Contains(out, "from before is "+c.name(t, first)) || !strings.Contains(out, "What is new (2):") || strings.Contains(out, "sed -i") {
				t.Errorf("%s, stopped: %v %s", name, ok, out)
			}
		}
		_, out, _ := c.update(t, "no\n", nil)
		if !strings.Contains(out, "from before is "+c.name(t, first)) || !strings.Contains(out, " is "+newest) && !strings.Contains(out, " are "+newest) || !strings.Contains(out, "What is new (2):") || !strings.Contains(out, "  - In the second image\n") {
			t.Errorf("%s: %s", name, out)
		}
		for _, not := range []string{"Merged after it was built", "Only on main"} {
			if strings.Contains(out, not) {
				t.Errorf("%s: the image does not have %q: %s", name, not, out)
			}
		}
	}
}

// After "git pull", the files are newer than the release, but the image that runs is still the one of the release.
func TestTheImageOfTheReleaseWithNewerFiles(t *testing.T) {
	t.Parallel()
	const file = "deploy/compose.image.yaml"
	c := newCopy(t)
	c.release(t, "Name the image", file, names(t, c.first))
	c.commit(t, "Only on main", "c", "1")
	c.git(t, c.dir, "pull", "-q")
	c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='"+imageFile+"'\n")
	c.write(t, "../running.image", anImage)
	if ok, out, asked := c.update(t, "yes\n", nil); !ok || !strings.Contains(out, "You have the newest version, v0.8.0.") || slices.ContainsFunc(asked, changing.MatchString) {
		t.Errorf("%v %s", ok, out)
	}
}

// With an image, the command names the files that belong to it, and not the older commit that it was built from.
func TestUpdateNeverLeadsBackToAnOlderImage(t *testing.T) {
	t.Parallel()
	const file = "deploy/compose.image.yaml"
	c := newCopy(t)
	release := c.release(t, "Name the first image", file, names(t, c.first))
	built := c.commit(t, "Another table", "migrations/2.sql", "two")
	named := c.commit(t, "Name the second image", file, names(t, built))
	c.git(t, c.dir, "pull", "-q")
	c.git(t, c.dir, "reset", "-q", "--hard", release)
	c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='"+imageFile+"'\n")
	c.write(t, "../running", built[:12])
	c.write(t, "../running.db", "2")
	c.write(t, "../running.image", anImage)
	if ok, out, asked := c.update(t, "yes\n", nil); ok || !strings.Contains(out, `"git merge --ff-only `+named[:12]+`" brings`) || slices.ContainsFunc(asked, changing.MatchString) {
		t.Errorf("%v %s", ok, out)
	}
}

// The version was built here before it had an image. Now it runs, but the files here still name the image before.
func TestAnOwnBuildOfTheVersionInTheImage(t *testing.T) {
	t.Parallel()
	const file = "deploy/compose.image.yaml"
	c := newCopy(t)
	c.release(t, "Name the first image", file, names(t, c.first))
	second := c.release(t, "In the second image", "a", "1")
	c.git(t, c.dir, "pull", "-q")
	c.write(t, "../running", second[:12])
	named := c.release(t, "Name the second image", file, names(t, second))
	c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='"+imageFile+"'\n")
	loads := loadsImage(second)
	ok, out, _ := c.update(t, "yes\n", loads)
	if !ok || c.git(t, c.dir, "rev-parse", "HEAD") != named || strings.Contains(out, newestAlready) {
		t.Errorf("the files stay at the image before: %v %s", ok, out)
	}
	if ok, out, _ := c.update(t, "yes\n", loads); !ok || !strings.Contains(out, newestAlready) {
		t.Errorf("a second time: %v %s", ok, out)
	}
}

// Whoever changes over to the ready-made image may have files that are newer than it, but fit.
func TestTheFirstReadyMadeImageAfterAnOwnBuild(t *testing.T) {
	t.Parallel()
	c := newCopy(t)
	c.release(t, "Name an image", "deploy/compose.image.yaml", names(t, c.first))
	own := c.commit(t, "Correct a word", "docs/a.md", "1")
	c.git(t, c.dir, "pull", "-q")
	c.write(t, "../running", own[:12])
	c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='"+imageFile+"'\n")
	ok, out, _ := c.update(t, "yes\n", loadsImage(c.first))
	if !ok || !strings.Contains(out, "from before is "+own[:12]) || !strings.Contains(out, "The update to "+c.first[:12]+" is done.") || c.git(t, c.dir, "rev-parse", "HEAD") != own {
		t.Errorf("%v %s", ok, out)
	}
}

const anImage = "ghcr.io/besfort-ai/besfort-server@sha256:1"

// loadsImage starts the image of a version.
func loadsImage(version string) map[string]string {
	return map[string]string{"docker": `[ "$*" != "compose up -d --build" ] || { echo ` + version[:12] + ` > "$RUNNING"; echo ` + anImage + ` > "$RUNNING.image"; exit; }`}
}

// imageFolder is a clone with the real setup.sh, at the commit that names an image. change comes after it on GitHub too.
func imageFolder(t *testing.T, change ...string) (s *server, named string) {
	t.Helper()
	s = newServer(t)
	s.docker = `case "$*" in "compose config"*) echo db;; esac` // no database yet
	c := &copyOfBesfort{server: s}
	deploy := filepath.Join(s.dir, "deploy")
	if err := os.MkdirAll(deploy, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"setup.sh", "certificate.sh", "Caddyfile", "Caddyfile.behind", "Caddyfile.inside", "database.sh"} {
		if err := os.Rename(filepath.Join(s.dir, name), filepath.Join(deploy, name)); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(title string) string {
		c.git(t, s.dir, "add", ".")
		c.git(t, s.dir, "commit", "-q", "-m", title)
		return c.git(t, s.dir, "rev-parse", "HEAD")
	}
	c.git(t, s.dir, "init", "-q", "-b", "main")
	s.write(t, "migrations/1.sql", "one")
	s.write(t, "deploy/compose.image.yaml", names(t, strings.Repeat("0", 40)))
	made := commit("A version")
	s.write(t, "deploy/compose.image.yaml", names(t, made))
	named = commit("Name its image")
	for _, file := range change {
		old, _ := os.ReadFile(filepath.Join(s.dir, file))
		s.write(t, file, string(old)+"\necho changed later\n")
		commit("A newer version")
	}
	c.git(t, s.dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	s.write(t, ".git/info/exclude", "/deploy/.env\n/deploy/bin\n")
	s.dir = deploy
	return s, named
}

// Whoever clones Besfort gets the newest commit. The first ./setup.sh puts the folder on the newest release, once.
func TestSetupPutsAFreshCloneOnTheNewestRelease(t *testing.T) {
	t.Parallel()
	const moved = "This folder is on v0.10.0 now, the newest release that it knows. ./update.sh gets newer ones."
	volumes := func(name string) string { return `case "$*" in "volume ls -q") echo ` + name + `;; esac` }
	for name, x := range map[string]struct {
		change func(s *server, git func(args ...string) string)
		docker string
		args   []string
		stays  bool
	}{
		"a fresh clone":           {},
		"with a ready-made image": {args: []string{"--ready-made"}, docker: `case "$*" in "compose config"*) echo db;; esac`},
		"Docker does not answer":  {docker: `case "$1" in volume) exit 1;; esac`},
		"another database":        {docker: volumes("other")},
		"Besfort was here before": {docker: volumes("besfort-server_database"), stays: true},
		"settings are there": {change: func(s *server, _ func(...string) string) {
			s.write(t, ".env", "BESFORT_ADDRESS='besfort.example.com'\n")
		}, stays: true},
		"somebody changed a file":      {change: func(s *server, _ func(...string) string) { s.write(t, "Caddyfile", "mine") }, stays: true},
		"a commit of its own":          {change: func(_ *server, git func(...string) string) { git("commit", "-q", "--allow-empty", "-m", "mine") }, stays: true},
		"a version that somebody took": {change: func(_ *server, git func(...string) string) { git("checkout", "-q", "--detach") }, stays: true},
		"no release":                   {change: func(_ *server, git func(...string) string) { git("tag", "-d", "v0.9.0", "v0.10.0") }, stays: true},
		"a release that is not on main": {change: func(_ *server, git func(...string) string) {
			git("tag", "-d", "v0.9.0", "v0.10.0")
			git("tag", "v0.10.0", git("commit-tree", "-m", "not on main", "HEAD^{tree}"))
		}, stays: true},
	} {
		s, named := imageFolder(t, "deploy/setup.sh") // the newer setup.sh says "changed later" at its end
		git := func(args ...string) string { return (&copyOfBesfort{server: s}).git(t, s.dir, args...) }
		git("tag", "v0.9.0", named+"~1")
		git("tag", "v0.10.0", named)
		git("tag", "v0.11.0-rc1")
		s.docker = x.docker
		if x.change != nil {
			x.change(s, git)
		}
		before := git("rev-parse", "HEAD")
		_, out := s.setup(t, good, append(x.args, "--address-is-right")...)
		is := git("rev-parse", "HEAD")
		if x.stays && (is != before || strings.Contains(out, "newest release")) {
			t.Errorf("%s: it should stay: %s", name, out)
		}
		if !x.stays && (is != named || strings.Count(out, moved) != 1 || strings.Contains(out, "changed later") || git("symbolic-ref", "--short", "HEAD") != "main") {
			t.Errorf("%s: it should go to the release: %s", name, out)
		}
		if x.stays {
			continue
		}
		if !strings.Contains(s.env(t), "BESFORT_ADDRESS='besfort.example.com'") {
			t.Errorf("%s: the answers are not there: %s", name, out)
		}
		git("reset", "-q", "--hard", before) // somebody goes to a newer commit later, and that is their choice
		if _, out := s.setup(t, ""); git("rev-parse", "HEAD") != before && len(x.args) == 0 || strings.Contains(out, moved) {
			t.Errorf("%s, a second time: %s", name, out)
		}
	}
}

func TestSetupTakesAReadyMadeImage(t *testing.T) {
	t.Parallel()
	const line = "COMPOSE_FILE='" + imageFile + "'\n"
	head := func(s *server) string {
		return (&copyOfBesfort{server: s}).git(t, s.dir, "rev-parse", "HEAD")
	}
	const parts = `"compose config"*) printf 'app\ndb\n';; `
	database := func(is string) string { // a server with a database that says this
		return `case "$*" in ` + parts + `"volume ls -q") printf 'other\nbesfort-server_database\n';; *goose_db_version*) echo ` + is + `;; esac`
	}

	s, named := imageFolder(t, "migrations/2.sql", "deploy/setup.sh")
	if ok, out := s.setup(t, good, "--ready-made", "--address-is-right"); !ok || strings.Contains(out, "changed later") || head(s) != named || !strings.HasSuffix(s.env(t), line) {
		t.Errorf("a new server: %v %s, at the commit of the image: %v", ok, out, head(s) == named)
	}
	env := s.env(t)
	if ok, out := s.setup(t, "", "--ready-made"); !ok || s.env(t) != env {
		t.Errorf("once more: %v %s", ok, out)
	}
	s.docker = database("")
	if ok, out := s.setup(t, ""); !ok || s.env(t) != env {
		t.Errorf("once more while Besfort is stopped: %v %s", ok, out)
	}
	s.docker = database("2")
	if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "newer than the newest ready-made image") {
		t.Errorf("once more, and the database is newer: %v %s", ok, out)
	}
	settings := strings.TrimSuffix(env, line)

	// The files go back only when the database of this server is not newer than the image.
	for what, c := range map[string]struct {
		docker, change, refused string
	}{
		"no database yet":                    {`case "$*" in ` + parts + `*goose_db_version*) exit 1;; esac`, "migrations/2.sql", ""},
		"a first start that did not get far": {database(`'ERROR:  relation "goose_db_version" does not exist'; exit 1`), "migrations/2.sql", ""},
		"not even a database":                {database(`'FATAL:  database "besfort" does not exist'; exit 2`), "migrations/2.sql", ""},
		"an older database":                  {database("1"), "migrations/2.sql", ""},
		"a newer database":                   {database("2"), "migrations/2.sql", "newer than the newest ready-made image"},
		"a database that is silent":          {database(""), "deploy/Caddyfile", "does not answer, so nobody can say"},
		"Docker is silent":                   {`case "$*" in ` + parts + `volume*) echo context deadline exceeded >&2; exit 1;; esac`, "deploy/Caddyfile", "context deadline exceeded\nDocker does not answer, so nobody can say"},
		"Compose is silent":                  {`[ "$1 $2" != "compose config" ] || { echo no such file >&2; exit 1; }`, "deploy/Caddyfile", "no such file\nDocker can't say which parts"},
		"its own PostgreSQL":                 {`[ "$1 $2" != "compose config" ] || printf 'app\nmigrate\n'`, "deploy/Caddyfile", "This server has its own PostgreSQL"},
		"Compose stops at the settings":      {`case "$*" in ` + parts + `"volume ls -q") echo besfort-server_database;; *goose_db_version*) echo a setting is missing >&2; exit 1;; esac`, "deploy/Caddyfile", "a setting is missing\nThe database of this server does not answer"},
		"newer than all files in the folder": {database("2"), "docs/a.md", "newer than the newest ready-made image"},
	} {
		for _, already := range []string{"", line} { // built here so far, or with the line of the image
			if already != "" && c.change == "docs/a.md" {
				continue // the files fit, so nothing has to go back
			}
			s, named := imageFolder(t, c.change)
			s.write(t, ".env", settings+already)
			s.docker = c.docker
			at := head(s)
			var options []string
			if already == "" {
				options = []string{"--ready-made"}
			}
			ok, out := s.setup(t, "", options...)
			if c.refused == "" {
				if !ok || head(s) != named || !strings.HasSuffix(s.env(t), line) {
					t.Errorf("%s, %q: %v %s", what, already, ok, out)
				}
			} else if ok || !strings.Contains(out, c.refused) || head(s) != at || s.env(t) != settings+already {
				t.Errorf("%s, %q: %v %s", what, already, ok, out)
			}
		}
	}

	// A database in another place or under another name is asked too, and a silent one is not "no database".
	for what, c := range map[string]struct{ file, env, override string }{
		"a file of its own":    {"COMPOSE_FILE='compose.yaml:disk.yaml:compose.image.yaml'\n", "", ""},
		"a name of its own":    {"COMPOSE_PROJECT_NAME='mybesfort'\n" + line, "", ""},
		"a name with export":   {"export COMPOSE_PROJECT_NAME=mybesfort\n" + line, "", ""},
		"a name from outside":  {line, "COMPOSE_PROJECT_NAME=mybesfort", ""},
		"an override":          {"COMPOSE_FILE='compose.yaml:compose.override.yaml:compose.image.yaml'\n", "", "compose.override.yaml"},
		"an override by name":  {line, "", "docker-compose.override.yml"},
		"an override, not yet": {"", "", "compose.override.yml"},
	} {
		for answer, want := range map[string]string{"echo 2": "newer than the newest ready-made image", "exit 1": "The database of this server does not answer"} {
			s, _ := imageFolder(t, "migrations/2.sql")
			s.write(t, ".env", settings+c.file)
			s.docker = `case "$*" in ` + parts + `"volume ls -q") echo other;; *goose_db_version*) ` + answer + `;; esac`
			s.more = c.env
			if c.override != "" {
				s.write(t, c.override, "")
			}
			var options []string
			if c.file == "" {
				options, want = []string{"--ready-made"}, "Docker would not read it any more"
			}
			at := head(s)
			if ok, out := s.setup(t, "", options...); ok || !strings.Contains(out, want) || head(s) != at || s.env(t) != settings+c.file {
				t.Errorf("%s, %s: %v %s", what, answer, ok, out)
			}
		}
	}

	refuses := func(what, want string, s *server) {
		t.Helper()
		at, env := head(s), s.env(t)
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, want) || head(s) != at || s.env(t) != env {
			t.Errorf("%s: %v %s", what, ok, out)
		}
	}
	s, _ = imageFolder(t)
	s.write(t, ".env", env)
	s.write(t, "Caddyfile", "mine")
	c := &copyOfBesfort{server: s}
	c.git(t, s.dir, "commit", "-q", "-a", "-m", "Our own header")
	refuses("a commit of their own", "Our own header", s)

	s, _ = imageFolder(t, "deploy/Caddyfile")
	s.write(t, ".env", env)
	s.write(t, "Caddyfile", "mine")
	refuses("a file that somebody changed", "Caddyfile", s)
	if b, err := os.ReadFile(filepath.Join(s.dir, "Caddyfile")); err != nil || string(b) != "mine" {
		t.Errorf("their change is gone: %v %s", err, b)
	}

	s, _ = imageFolder(t, "migrations/2.sql")
	small := &server{dir: filepath.Join(t.TempDir(), "besfort"), dns: s.dns, addresses: s.addresses, docker: s.docker}
	c.git(t, t.TempDir(), "clone", "-q", "--depth", "1", "file://"+filepath.Dir(s.dir), small.dir)
	small.dir += "/deploy"
	small.write(t, ".env", env)
	refuses("without the history", "git fetch --unshallow", small)

	s, _ = imageFolder(t, "deploy/a_test.go", "docs/a.md")
	s.write(t, ".env", env)
	at := head(s)
	if ok, out := s.setup(t, ""); !ok || head(s) != at {
		t.Errorf("newer files that fit: %v %s", ok, out)
	}

	// The image was made before a change of the database that came with its name.
	s, _ = imageFolder(t)
	s.write(t, ".env", env)
	s.write(t, "../migrations/2.sql", "two")
	c = &copyOfBesfort{server: s}
	c.git(t, s.dir, "add", "..")
	c.git(t, s.dir, "commit", "-q", "--amend", "--no-edit")
	c.git(t, s.dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	refuses("an image that doesn't fit its files", "That is our mistake", s)

	// Between the image and its name only a test changed.
	s, _ = imageFolder(t)
	s.write(t, "a_test.go", "package deploy")
	c = &copyOfBesfort{server: s}
	c.git(t, s.dir, "add", ".")
	c.git(t, s.dir, "commit", "-q", "--amend", "--no-edit")
	c.git(t, s.dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	if ok, out := s.setup(t, good, "--ready-made"); !ok {
		t.Errorf("a test that came with the name: %s", out)
	}

	s, _ = imageFolder(t)
	s.write(t, "compose.image.yaml", names(t, strings.Repeat("0", 40)))
	c = &copyOfBesfort{server: s}
	c.git(t, s.dir, "commit", "-q", "-a", "-m", "No image")
	if ok, out := s.setup(t, good, "--ready-made"); ok || !strings.Contains(out, "There is no ready-made image") {
		t.Errorf("without an image: %v %s", ok, out)
	}
	if _, err := os.Stat(filepath.Join(s.dir, ".env")); err == nil {
		t.Error("without an image it wrote settings")
	}

	for _, options := range [][]string{{"--behind", "--ready-made"}, {"--ready-made", "--behind"}, {"--inside", "--ready-made"}, {"--ready-made", "--inside"}} {
		s, _ = imageFolder(t)
		file := "compose" + strings.NewReplacer("--ready-made", "", "--", ".").Replace(strings.Join(options, "")) + ".yaml"
		if file == "compose.inside.yaml" {
			s.dns = insideIP + " STREAM x"
			s.addresses = "2: eth0 inet " + insideIP + "/24 scope global eth0"
		}
		for _, option := range append([]string{"--address-is-right"}, options...) { // one after the other
			if ok, out := s.setup(t, good, option); !ok {
				t.Fatalf("%s: %s", option, out)
			}
		}
		for _, want := range []string{file, "compose.image.yaml", "'compose.yaml:"} {
			if strings.Count(s.env(t), want) != 1 || strings.Count(s.env(t), "COMPOSE_FILE=") != 1 {
				t.Errorf("%q: %s", options, s.env(t))
			}
		}
	}
	s, _ = imageFolder(t) // all at once, on a new server
	s.dns, s.addresses = insideIP+" STREAM x", "2: eth0 inet "+insideIP+"/24 scope global eth0"
	if ok, out := s.setup(t, strings.TrimPrefix(inside(insideName), "network\n"), "--inside", "--ready-made"); !ok || !strings.Contains(s.env(t), "\nCOMPOSE_FILE='compose.yaml:compose.inside.yaml:compose.image.yaml'\n") {
		t.Errorf("for the own network, with the image: %v %s", ok, out)
	}
	s, _ = imageFolder(t, "deploy/Caddyfile")
	s.setup(t, good)
	at, env = head(s), s.env(t)
	// Compose takes the last line, in every one of these forms.
	for _, own := range []string{"COMPOSE_FILE='compose.yaml:mine.yaml'\n", "COMPOSE_FILE='compose.yaml'\nexport COMPOSE_FILE='compose.yaml:mine.yaml'\n", "COMPOSE_FILE='compose.yaml'\n COMPOSE_FILE: compose.yaml:mine.yaml\n"} {
		s.write(t, ".env", env+own)
		for option, file := range map[string]string{"--ready-made": "image", "--behind": "behind"} {
			if ok, out := s.setup(t, "", option); ok || !strings.Contains(out, "Add :compose."+file+".yaml at its end") || head(s) != at || s.env(t) != env+own {
				t.Errorf("%s with a COMPOSE_FILE of their own, %q: %v %s", option, own, ok, out)
			}
		}
	}
}

// Only files that did not change since the image was built may name it.
func TestNamingAnImage(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../scripts/image.sh")
	if err != nil {
		t.Skip("only on Linux and macOS")
	}
	up := &copyOfBesfort{server: &server{dir: t.TempDir()}}
	up.github = up.dir
	up.write(t, "scripts/image.sh", string(script))
	up.git(t, up.dir, "init", "-q", "-b", "main")
	made := up.release(t, "A version", "deploy/compose.image.yaml", names(t, strings.Repeat("0", 40)))
	print := "sha256:" + strings.Repeat("b2", 32)
	bin, says := t.TempDir(), made[:12] // what the image answers
	run := func(args ...string) (bool, string) {
		(&server{dir: bin}).write(t, "docker", `#!/bin/sh
[ "$*" = "run --rm ghcr.io/besfort-ai/besfort-server@`+print+` version" ] && echo `+says)
		cmd := exec.CommandContext(t.Context(), "bash", append([]string{filepath.Join(up.dir, "scripts/image.sh")}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		b, err := cmd.CombinedOutput()
		return err == nil, string(b)
	}
	if ok, out := run("--check"); !ok || !strings.Contains(out, "No image is named yet") {
		t.Errorf("before the first image: %v %s", ok, out)
	}
	for _, args := range [][]string{nil, {made}, {made[:12], print}, {made, "latest"}, {strings.Repeat("a1", 20), print}} {
		if ok, out := run(args...); ok || up.git(t, up.dir, "status", "--short") != "" {
			t.Errorf("%q: %s", args, out)
		}
	}
	up.git(t, up.dir, "switch", "-q", "-c", "side")
	side := up.release(t, "Somewhere else", "docs/a.md", "2")
	up.git(t, up.dir, "switch", "-q", "main")
	if ok, out := run(side, print); ok || !strings.Contains(out, "is not part of this line") {
		t.Errorf("a commit from another line: %s", out)
	}
	up.release(t, "Correct a word", "docs/a.md", "1")
	up.release(t, "Another test", "deploy/a_test.go", "1")
	says = strings.Repeat("c3", 6)
	if ok, out := run(made, print); ok || !strings.Contains(out, "says that its version is") || up.git(t, up.dir, "status", "--short") != "" {
		t.Errorf("the image of another version: %v %s", ok, out)
	}
	says = made[:12]
	if ok, out := run(made, print); !ok {
		t.Fatal(out)
	}
	b, _ := os.ReadFile(filepath.Join(up.dir, "deploy/compose.image.yaml"))
	if s := string(b); !strings.Contains(s, "\n# version: "+made+"\n") || !strings.Contains(s, "image: ghcr.io/besfort-ai/besfort-server@"+print+"\n") {
		t.Error(s)
	}
	up.release(t, "Name it", "b", "1")
	if ok, out := run("--check"); !ok || !strings.Contains(out, "fits") {
		t.Errorf("a named image that fits: %v %s", ok, out)
	}
	if ok, out := run(made, print); ok || !strings.Contains(out, "was named before") {
		t.Errorf("the same version once more: %v %s", ok, out)
	}
	const file = "deploy/compose.image.yaml"
	good, _ := os.ReadFile(filepath.Join(up.dir, file))
	up.release(t, "Another fingerprint", file, strings.ReplaceAll(string(good), "b2b2", "c3c3"))
	if ok, out := run("--check"); ok || !strings.Contains(out, "was named with another fingerprint before") {
		t.Errorf("a fingerprint that somebody changed: %v %s", ok, out)
	}
	up.release(t, "The right one again", file, string(good))
	other := t.TempDir()
	up.git(t, other, "clone", "-q", "--depth", "1", "file://"+up.dir, ".")
	if b, err := exec.CommandContext(t.Context(), "bash", filepath.Join(other, "scripts/image.sh"), "--check").CombinedOutput(); err == nil || !strings.Contains(string(b), "the whole history") {
		t.Errorf("without the history: %v %s", err, b)
	}
	up.release(t, "Change the database", "migrations/2.sql", "two")
	if ok, out := run("--check"); !ok {
		t.Errorf("a later change has no part in the image that is named: %s", out)
	}
	if ok, out := run(made, print); ok || !strings.Contains(out, "migrations/2.sql") {
		t.Errorf("the database changed: %s", out)
	}
	up.release(t, "Another setting", "deploy/compose.yaml", "1")
	if ok, out := run(made, print); ok || !strings.Contains(out, "deploy/compose.yaml") {
		t.Errorf("the files don't fit any more: %s", out)
	}
}

// With a ready-made image, the files name the version that has to run, and the release is the commit that names it.
func TestHealthyWithAReadyMadeImage(t *testing.T) {
	t.Parallel()
	runs, next := "abc1234def56"+strings.Repeat("0", 28), strings.Repeat("b2", 20)
	files := strings.Repeat("1", 40)
	for name, c := range map[string]struct {
		here, tags, df, want, not string
		fine                      bool
	}{
		"the newest":             {here: runs, tags: files + " refs/tags/v0.2.0", want: "Version v0.2.0 runs. It is the newest.", fine: true},
		"a newer image":          {here: runs, tags: files + " refs/tags/v0.2.0\n" + next + " refs/tags/v0.10.0", want: "Version v0.2.0 runs. There is a newer one, v0.10.0: ./update.sh", fine: true},
		"an update that stopped": {here: next, tags: files + " refs/tags/v0.2.0", want: "the files in this folder are b2b2b2b2b2b2. An update probably stopped"},
		"no answer from GitHub":  {here: runs, want: "GitHub did not say"},
		"2 GB are enough":        {here: runs, tags: files + " refs/tags/v0.2.0", df: "2097152", want: "  ok       2 GB of disk space", fine: true},
		"less than 1 GB":         {here: runs, tags: files + " refs/tags/v0.2.0", df: "1000000", want: "Only 0 GB of disk space are free", not: "builder prune"},
	} {
		more := map[string]string{
			"git": `case "$1" in rev-parse) echo ` + files + `; exit;; ls-remote) [ -n "` + c.tags + `" ] || exit 128; printf '` + c.tags + `\n'; exit;; esac; exit 128`,
		}
		if c.df != "" {
			more["df"] = `printf 'x\nx 1 1 ` + c.df + ` 1%% /\n'; exit`
		}
		ok, out := healthy(t, more, func(s *server) {
			s.write(t, "compose.image.yaml", names(t, c.here))
			b, _ := os.ReadFile(filepath.Join(s.dir, ".env"))
			s.write(t, ".env", string(b)+"COMPOSE_FILE='"+imageFile+"'\n")
		})
		if ok != c.fine || !strings.Contains(out, c.want) || c.not != "" && strings.Contains(out, c.not) {
			t.Errorf("%s: %v %s", name, ok, out)
		}
	}
}

// While the image waited for its name, the database changed. Then the two don't fit, also when both came at once.
func TestAnImageThatIsNamedTooLate(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../scripts/image.sh")
	if err != nil {
		t.Skip("only on Linux and macOS")
	}
	up := &copyOfBesfort{server: &server{dir: t.TempDir()}}
	up.github = up.dir
	up.write(t, "scripts/image.sh", string(script))
	up.git(t, up.dir, "init", "-q", "-b", "main")
	made := up.release(t, "A version", "deploy/compose.image.yaml", names(t, strings.Repeat("0", 40)))
	up.release(t, "Change the database", "migrations/2.sql", "two")
	up.release(t, "Name the image", "deploy/compose.image.yaml", names(t, made))
	if b, err := exec.CommandContext(t.Context(), "bash", filepath.Join(up.dir, "scripts/image.sh"), "--check").CombinedOutput(); err == nil || !strings.Contains(string(b), "migrations/2.sql") {
		t.Errorf("%v %s", err, b)
	}
}

// The version from before was built on the server, so the way back must not end with the image.
func TestTheWayBackToAnOwnBuild(t *testing.T) {
	t.Parallel()
	const file = "deploy/compose.image.yaml"
	for name, again := range map[string]bool{"the first try": false, "the second try": true} {
		for _, what := range []string{"a commit before all images", "the commit that names an image", "the version that an image was made from"} {
			c := newCopy(t)
			own := c.first
			if what != "a commit before all images" {
				named := c.release(t, "Name the first image", file, names(t, c.first))
				if what == "the commit that names an image" { // built here, and that is another version than the image that it names
					own = named
					c.git(t, c.dir, "pull", "-q")
					c.write(t, "../running", own[:12])
				}
			}
			second := c.release(t, "Show the devices faster", "a", "1")
			c.release(t, "Name the next image", file, names(t, second))
			c.write(t, "deploy/.env", "BESFORT_ADDRESS='besfort.example.com'\nCOMPOSE_FILE='"+imageFile+"'\n")
			loads := loadsImage(second)
			if again { // it loads the new version, but that one is not ready
				if ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `[ "$*" != "compose up -d --build" ] || { echo > "$RUNNING"; exit 1; }`}); ok {
					t.Fatalf("%s, %s: %s", name, what, out)
				}
			}
			ok, out, _ := c.update(t, "yes\n", loads)
			want := c.back(t, own) + `: "sed -i 's/:compose.image.yaml//' .env && git checkout ` + own[:12]
			if !ok || !strings.Contains(out, want) || !strings.Contains(out, "from before is "+c.name(t, own)) {
				t.Fatalf("%s, %s: %v %s", name, what, ok, out)
			}
			_, line, _ := strings.Cut(out, c.back(t, own)+": \"")
			line, _, _ = strings.Cut(line, "\". The database fits")
			cmd := exec.CommandContext(t.Context(), "sh", "-c", line)
			cmd.Dir, cmd.Env = filepath.Join(c.dir, "deploy"), append(os.Environ(), "PATH="+filepath.Join(c.dir, "../bin")+":"+os.Getenv("PATH"), "ASKED=/dev/null", "RUNNING="+filepath.Join(c.dir, "../running"))
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%q: %v %s", line, err, b)
			}
			if b, err := os.ReadFile(filepath.Join(c.dir, "deploy/.env")); err != nil || !strings.Contains(string(b), "COMPOSE_FILE='compose.yaml'\n") || c.git(t, c.dir, "rev-parse", "HEAD") != own {
				t.Errorf("%s, %s, after the way back: %v %s", name, what, err, b)
			}
		}
	}
}

// Somebody ran "git pull", so the files here are newer than the newest image. The real setup.sh puts them back first,
// and the update speaks only of what the image has.
func TestUpdateToAnImageAfterAPullByHand(t *testing.T) {
	t.Parallel()
	s, _ := imageFolder(t)
	if ok, out := s.setup(t, good, "--ready-made"); !ok {
		t.Fatal(out)
	}
	c := &copyOfBesfort{server: s, github: filepath.Join(t.TempDir(), "up")}
	script, err := os.ReadFile("update.sh")
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Dir(s.dir)
	s.write(t, "update.sh", string(script))
	s.write(t, "healthy.sh", "#!/bin/sh\n")
	c.git(t, folder, "add", ".")
	c.git(t, folder, "commit", "-q", "-m", "The scripts")
	first := c.git(t, folder, "rev-parse", "HEAD")
	c.git(t, t.TempDir(), "clone", "-q", folder, c.github)
	c.git(t, folder, "remote", "add", "origin", c.github)
	c.release(t, "Name the first image", "deploy/compose.image.yaml", names(t, first))
	second := c.commit(t, "Show the devices faster", "a", "1")
	named := c.release(t, "Name the second image", "deploy/compose.image.yaml", names(t, second))
	c.commit(t, "Not in any image", "migrations/2.sql", "two")
	c.git(t, folder, "fetch", "-q", "origin", "main")
	c.git(t, folder, "reset", "-q", "--keep", "origin/main")

	for _, name := range []string{"docker", "getent", "ip", "ss"} { // the update looks for them next to the folder
		b, err := os.ReadFile(filepath.Join(s.dir, "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		s.write(t, "../../bin/"+name, string(b))
	}
	s.dir = folder
	s.write(t, "../running", first[:12])
	s.write(t, "../running.db", "1")
	ok, out, _ := c.update(t, "yes\n", map[string]string{"docker": `case "$*" in "compose version" | version) exit;; "compose config"*) echo db; exit;; "volume ls"*) echo besfort-server_database; exit;; "compose up -d --build") echo ` + second[:12] + ` > "$RUNNING"; exit;; esac`})
	if !ok || strings.Contains(out, "Not in any image") || strings.Contains(out, "It changes the database") || !strings.Contains(out, "  - Show the devices faster\n") || c.git(t, folder, "rev-parse", "HEAD") != named {
		t.Errorf("%v %s", ok, out)
	}
}
