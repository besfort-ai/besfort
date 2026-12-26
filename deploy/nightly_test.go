package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// night is a folder for the backups, with stand-ins for the database's programs and the clock.
type night struct {
	*server
	now  string // the day and the hour
	free string // in MB
	dump string // what pg_dump does
	has  string // how many organizations, and how large the database is in MB
	away int    // how often the database is not ready yet
}

func newNight(t *testing.T) *night {
	t.Helper()
	n := &night{server: newServer(t), now: "2027-01-15 03", free: "4000", dump: "echo a backup", has: "echo 1 900"}
	script, err := os.ReadFile("nightly/backup.sh")
	if err != nil {
		t.Fatal(err)
	}
	n.write(t, "backup.sh", strings.Replace(string(script), "cd /backups", "cd '"+n.dir+"/backups'", 1))
	if err := os.Mkdir(filepath.Join(n.dir, "backups"), 0o700); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *night) run(t *testing.T) (ok bool, out string) {
	t.Helper()
	day, hour, _ := strings.Cut(n.now, " ")
	n.write(t, "bin/date", "#!/bin/sh\ncase \"$*\" in *%H) echo "+hour+";; *%T) echo '"+day+" "+hour+":00:00';; *) echo "+day+";; esac")
	// Half a backup from before takes 500 MB.
	n.write(t, "bin/df", "#!/bin/sh\nfree="+n.free+"; [ ! -e unfinished-nightly.dump ] || free=$((free - 500)); echo x; echo \"x 1 1 $((free * 1024)) 1% /\"")
	n.write(t, "bin/psql", "#!/bin/sh\n"+n.has)
	n.write(t, "bin/sync", "#!/bin/sh\n")
	n.write(t, "away", strings.Repeat("x", n.away))
	n.write(t, "bin/pg_isready", "#!/bin/sh\n[ \"$*\" = \"-q -U postgres\" ] && [ ! -s '"+n.dir+"/away' ]")
	n.write(t, "bin/sleep", "#!/bin/sh\n[ \"$1\" = 5 ] && [ -s '"+n.dir+"/away' ] || echo a wait for nothing\ntruncate -s -1 '"+n.dir+"/away'")
	n.write(t, "bin/pg_dump", "#!/bin/sh\n"+n.dump)
	n.write(t, "bin/pg_restore", "#!/bin/sh\n[ \"$1 $2\" = \"-f /dev/null\" ] && grep -q \"a backup\" \"$3\"")
	cmd := exec.CommandContext(t.Context(), "sh", filepath.Join(n.dir, "backup.sh"))
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(n.dir, "bin")+":"+os.Getenv("PATH"))
	b, err := cmd.CombinedOutput()
	if strings.Contains(string(b), "a wait for nothing") {
		t.Errorf("it waits for a database that is ready: %s", b)
	}
	return err == nil, string(b)
}

func (n *night) files(t *testing.T) (names []string) {
	t.Helper()
	list, err := os.ReadDir(filepath.Join(n.dir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		names = append(names, f.Name())
	}
	return names
}

func TestABackupEveryNight(t *testing.T) {
	t.Parallel()
	n := newNight(t)
	n.now = "2027-01-15 00"
	if ok, out := n.run(t); !ok || out != "" || n.files(t) != nil {
		t.Errorf("before 1 o'clock: %v %s %q", ok, out, n.files(t))
	}
	// 08 and 09 are no numbers for a shell that takes a leading zero for something else.
	n.now = "2027-01-15 08"
	const first = "besfort-nightly-2027-01-15.dump"
	if ok, out := n.run(t); !ok || !strings.Contains(out, "The backup "+first+" is ready.") || !slices.Equal(n.files(t), []string{first, first + ".sha256"}) {
		t.Fatalf("the first one: %v %s %q", ok, out, n.files(t))
	}
	check := exec.CommandContext(t.Context(), "sha256sum", "-c", first+".sha256")
	check.Dir = filepath.Join(n.dir, "backups")
	if b, err := check.CombinedOutput(); err != nil {
		t.Errorf("the checksum: %s", b)
	}
	if info, err := os.Stat(filepath.Join(check.Dir, first)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the backup: %v %v", info, err)
	}
	n.dump = "echo another; exit 1"
	if ok, out := n.run(t); !ok || out != "" {
		t.Errorf("a second time on the same day: %v %s", ok, out)
	}

	// The newest seven stay, and what is not from here stays anyway.
	n.dump = "echo a backup"
	n.write(t, "backups/besfort-2026-12-01-1200.dump", "by hand")
	n.write(t, "backups/besfort-nightly-2026-12-01.dump.old", "somebody's copy")
	for day := 16; day <= 23; day++ {
		n.now = fmt.Sprintf("2027-01-%d 01", day)
		if ok, out := n.run(t); !ok {
			t.Fatal(out)
		}
	}
	want := []string{"besfort-2026-12-01-1200.dump", "besfort-nightly-2026-12-01.dump.old"}
	for day := 17; day <= 23; day++ {
		name := fmt.Sprintf("besfort-nightly-2027-01-%d.dump", day)
		want = append(want, name, name+".sha256")
	}
	if got := n.files(t); !slices.Equal(got, want) {
		t.Errorf("after nine nights: %q", got)
	}

	// Without a good new one, no old one goes and no half one stays.
	n.now = "2027-01-24 03"
	for what, x := range map[string]struct{ free, dump, has, want string }{
		"a dump that stops":         {"4000", "echo a backup; echo no connection >&2; exit 1", "echo 1 900", "no connection\n"},
		"a dump that lies":          {"4000", "echo half", "echo 1 900", "There is no new backup. The line above says why."},
		"too little space":          {"3971", "echo a backup", "echo 1 900", "only 3971 MB of disk space are free, and it needs 3972 MB."},
		"no organization":           {"4000", "echo a backup", "echo 0 8", "the database has no organization"},
		"a database without tables": {"4000", "echo a backup", "echo no such table >&2; exit 1", "no such table\n"},
	} {
		n.free, n.dump, n.has = x.free, x.dump, x.has
		if ok, out := n.run(t); ok || !strings.Contains(out, x.want) || !slices.Equal(n.files(t), want) {
			t.Errorf("%s: %v %s %q", what, ok, out, n.files(t))
		}
	}
	// What a stop in the middle left behind is no backup, and the next one works.
	n.free, n.dump, n.has = "3972", "echo a backup", "echo 12 900"
	n.write(t, "backups/unfinished-nightly.dump", "half")
	if ok, out := n.run(t); !ok || slices.Contains(n.files(t), "unfinished-nightly.dump") || !slices.Contains(n.files(t), "besfort-nightly-2027-01-24.dump") {
		t.Errorf("after a stop: %v %s", ok, out)
	}

	// After a power cut, the database needs a while. It gets 60 tries.
	n.now, n.away = "2027-01-25 03", 60
	if ok, out := n.run(t); !ok || !slices.Contains(n.files(t), "besfort-nightly-2027-01-25.dump") {
		t.Errorf("a database that starts slowly: %v %s", ok, out)
	}
	n.now, n.away, n.has = "2027-01-26 03", 100, "echo not ready >&2; exit 1"
	if ok, out := n.run(t); ok || !strings.Contains(out, "not ready\n") {
		t.Errorf("a database that stays away: %v %s", ok, out)
	}
	if left, err := os.ReadFile(filepath.Join(n.dir, "away")); err != nil || len(left) != 40 {
		t.Errorf("it waited %d times and not 60 times 5 seconds: %v", 100-len(left), err)
	}
}

func TestSetupTurnsOnTheBackupEveryNight(t *testing.T) {
	t.Parallel()
	const line = "COMPOSE_PROFILES='backup'\n"
	is := func(s *server) os.FileMode {
		info, err := os.Stat(filepath.Join(s.dir, "backups"))
		if err != nil {
			return 0
		}
		return info.Mode().Perm()
	}
	user := fmt.Sprintf("BESFORT_BACKUP_USER='%d:%d'\n", os.Getuid(), os.Getgid())
	yes := newServer(t)
	if ok, out := yes.setup(t, good+"yes\n"); !ok || !strings.Contains(out, "Added COMPOSE_PROFILES") || !strings.HasSuffix(yes.env(t), line+user) || is(yes) != 0o700 {
		t.Errorf("a yes: %s", out)
	}
	before := yes.env(t)
	if err := os.Remove(filepath.Join(yes.dir, "backups")); err != nil {
		t.Fatal(err)
	}
	if ok, out := yes.setup(t, ""); !ok || yes.env(t) != before || is(yes) != 0o700 {
		t.Errorf("a second run: %s", out)
	}
	if ok, out := yes.setup(t, "", "--backup-every-night"); !ok || yes.env(t) != before {
		t.Errorf("the option when it is on already: %s", out)
	}
	for what, answer := range map[string]string{"a no": "no\n", "no answer": "", "only Enter": "\n"} {
		s := newServer(t)
		if ok, out := s.setup(t, good+answer); !ok || strings.Contains(s.env(t), "BACKUP") || strings.Contains(s.env(t), "PROFILES") || is(s) != 0 {
			t.Errorf("%s: %s", what, out)
		}
		// Later, with the option.
		if ok, out := s.setup(t, "", "--backup-every-night"); !ok || !strings.HasSuffix(s.env(t), line+user) || is(s) != 0o700 {
			t.Errorf("%s, and the option later: %s", what, out)
		}
	}
	hand := newServer(t) // the last line has no end
	hand.setup(t, good)
	hand.write(t, ".env", hand.env(t)+"BESFORT_DB_CONNECTIONS=10")
	if ok, out := hand.setup(t, "", "--backup-every-night"); !ok || !strings.HasSuffix(hand.env(t), "\nBESFORT_DB_CONNECTIONS=10\n"+line+user) {
		t.Errorf("a last line without an end: %s", out)
	}
	// After a move, .env can name an account of the old server.
	moved := newServer(t)
	moved.setup(t, good+"yes\n")
	before = moved.env(t)
	moved.write(t, ".env", strings.Replace(before, user, "BESFORT_BACKUP_USER='4711:4711'\n", 1))
	if ok, out := moved.setup(t, ""); !ok || !strings.Contains(out, "Changed BESFORT_BACKUP_USER") || moved.env(t) != before {
		t.Errorf("after a move: %s", out)
	}
	// The folder can be a link to another disk. Whose link it is says nothing.
	linked := newServer(t)
	linked.setup(t, good)
	if err := os.Symlink(t.TempDir(), filepath.Join(linked.dir, "backups")); err != nil {
		t.Fatal(err)
	}
	linked.write(t, "bin/stat", "#!/bin/sh\ncase \"$*\" in -Lc*|*.env*) exec /usr/bin/stat \"$@\";; *) echo 4711:4711;; esac")
	if ok, out := linked.setup(t, "", "--backup-every-night"); !ok || !strings.HasSuffix(linked.env(t), line+user) {
		t.Errorf("a link to another disk: %s %s", out, linked.env(t))
	}
	for _, profiles := range []string{"'mine'", "'my-backup'", "'backups,mine'", "mine # ,backup", "backup# both", "backup\t# both", "'backup'\nCOMPOSE_PROFILES='mine'"} {
		own := newServer(t)
		own.setup(t, good)
		own.write(t, ".env", own.env(t)+"COMPOSE_PROFILES="+profiles+"\n")
		before = own.env(t)
		if ok, out := own.setup(t, "", "--backup-every-night"); ok || !strings.Contains(out, "Add ,backup at its end") || own.env(t) != before {
			t.Errorf("a COMPOSE_PROFILES of their own, %s: %s", profiles, out)
		}
	}
	export := newServer(t)
	export.setup(t, good)
	export.write(t, ".env", export.env(t)+"export COMPOSE_PROFILES='mine'\n")
	if ok, out := export.setup(t, "", "--backup-every-night"); ok || !strings.Contains(out, "Add ,backup at its end") {
		t.Errorf("a COMPOSE_PROFILES of their own with export: %s", out)
	}
	for _, profiles := range []string{"'mine,backup'", "backup", `"backup,mine"`, "'mine,backup' # both", "backup # every night", "backup,mine# both", "backup# both,backup", "'mine'\nCOMPOSE_PROFILES='backup'"} {
		own := newServer(t)
		own.setup(t, good)
		own.write(t, ".env", own.env(t)+"COMPOSE_PROFILES="+profiles+"\n")
		if ok, out := own.setup(t, ""); !ok || !strings.HasSuffix(own.env(t), profiles+"\n"+user) {
			t.Errorf("turned on by hand, %s: %s", profiles, out)
		}
	}
}

// Compose, setup.sh and healthy.sh read the same line, so all three have to understand it in the same way.
func TestTheBackupEveryNightIsOnForAll(t *testing.T) {
	t.Parallel()
	compose := exec.CommandContext(t.Context(), "docker", "compose", "version").Run() == nil
	for line, on := range map[string]bool{
		"COMPOSE_PROFILES='mine, backup'": true, "COMPOSE_PROFILES=' backup '": true, `COMPOSE_PROFILES="mine ,backup"`: true, "COMPOSE_PROFILES='*'": true,
		"export COMPOSE_PROFILES=backup": true, " COMPOSE_PROFILES = backup": true, "COMPOSE_PROFILES: backup": true, "COMPOSE_PROFILES='mine'\nexport COMPOSE_PROFILES='backup'": true,
		"COMPOSE_PROFILES=backup\t# both": false, "COMPOSE_PROFILES=backup# both": false, "COMPOSE_PROFILES='mine backup'": false, "#COMPOSE_PROFILES=backup": false,
	} {
		s := newServer(t)
		s.setup(t, good)
		s.write(t, ".env", s.env(t)+line+"\n")
		_, err := os.Stat(filepath.Join(s.dir, "backups"))
		if err == nil {
			t.Fatal("it was on before")
		}
		_, out := s.setup(t, "")
		if _, err = os.Stat(filepath.Join(s.dir, "backups")); (err == nil) != on {
			t.Errorf("setup.sh, %q: %s", line, out)
		}
		_, out = healthy(t, map[string]string{"docker": `case "$*" in *"ps -a"*" backup") echo "exited "; exit;; esac`}, func(s *server) {
			s.write(t, ".env", "BESFORT_ADDRESS='besfort.example.com'\n"+line+"\n")
		})
		if strings.Contains(out, `"backup" is exited`) != on {
			t.Errorf("healthy.sh, %q: %s", line, out)
		}
		if !compose {
			continue
		}
		dir := t.TempDir()
		if err := errors.Join(os.WriteFile(filepath.Join(dir, ".env"), []byte(line+"\n"), 0o600),
			os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services: {a: {image: x}, night: {image: x, profiles: [backup]}}\n"), 0o600)); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "docker", "compose", "config", "--services")
		cmd.Dir = dir
		if b, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(b), "night") != on {
			t.Errorf("Compose, %q: %v %s", line, err, b)
		}
	}
}

// Compose itself says what it would start.
func TestTheBackupSeesOnlyTheDatabase(t *testing.T) {
	t.Parallel()
	if exec.CommandContext(t.Context(), "docker", "compose", "version").Run() != nil {
		t.Skip("needs Docker Compose")
	}
	s := newServer(t)
	services := func() map[string]any {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "docker", "compose", "--env-file", filepath.Join(s.dir, ".env"), "config", "--format", "json").Output()
		var config struct{ Services map[string]any }
		if err == nil {
			err = json.Unmarshal(out, &config)
		}
		if err != nil {
			t.Fatal(err)
		}
		return config.Services
	}
	s.setup(t, good)
	if _, on := services()["backup"]; on {
		t.Error("it runs although nobody turned it on")
	}
	s.setup(t, "", "--backup-every-night")
	b, err := json.Marshal(services()["backup"])
	if err != nil {
		t.Fatal(err)
	}
	var backup struct {
		User     string
		Networks map[string]any
		Volumes  []struct {
			Source, Target string
			ReadOnly       bool `json:"read_only"`
		}
		Environment map[string]string
		ReadOnly    bool     `json:"read_only"`
		CapDrop     []string `json:"cap_drop"`
		SecurityOpt []string `json:"security_opt"`
		Entrypoint  []string
		DependsOn   map[string]struct{ Condition string } `json:"depends_on"`
	}
	if err := json.Unmarshal(b, &backup); err != nil {
		t.Fatal(err)
	}
	if _, data := backup.Networks["data"]; !data || len(backup.Networks) != 1 {
		t.Errorf("its networks: %v", backup.Networks)
	}
	if len(backup.Volumes) != 2 || filepath.Base(backup.Volumes[0].Source) != "nightly" || !backup.Volumes[0].ReadOnly || filepath.Base(backup.Volumes[1].Source) != "backups" || backup.Volumes[1].Target != "/backups" {
		t.Errorf("its folders: %+v", backup.Volumes)
	}
	if backup.User != fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()) || !backup.ReadOnly || !slices.Equal(backup.CapDrop, []string{"ALL"}) || !slices.Equal(backup.SecurityOpt, []string{"no-new-privileges:true"}) || len(backup.Environment) != 2 {
		t.Errorf("it has more rights than it needs, or not the right account: %s", backup.User)
	}
	if len(backup.DependsOn) != 1 || backup.DependsOn["migrate"].Condition != "service_completed_successfully" {
		t.Errorf("it starts before there are tables: %v", backup.DependsOn)
	}

	// The part looks every five minutes, and an hour after something went wrong. The stand-in for sleep ends it.
	const loop = "sh /nightly/backup.sh"
	if len(backup.Entrypoint) != 3 || backup.Entrypoint[0] != "sh" || !strings.Contains(backup.Entrypoint[2], loop) {
		t.Fatalf("what it runs: %q", backup.Entrypoint)
	}
	s.write(t, "bin/sleep", "#!/bin/sh\necho \"sleep $1\" >> '"+s.dir+"/did'\n[ \"$(grep -c sleep '"+s.dir+"/did')\" -lt 3 ] || kill $PPID\n")
	s.write(t, "night.sh", "echo backup >> '"+s.dir+"/did'\n[ \"$(grep -c backup '"+s.dir+"/did')\" != 2 ]\n")
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "sh", "-c", strings.Replace(strings.ReplaceAll(backup.Entrypoint[2], "$$", "$"), loop, "sh '"+s.dir+"/night.sh'", 1))
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"))
	_ = cmd.Run() // it ends with a signal
	if did, _ := os.ReadFile(filepath.Join(s.dir, "did")); string(did) != "backup\nsleep 300\nbackup\nsleep 3600\nbackup\nsleep 300\n" {
		t.Errorf("what it does: %q", did)
	}
}
