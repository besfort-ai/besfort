package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// block returns the first block of commands below a heading of the guide.
func block(t *testing.T, heading string) string {
	t.Helper()
	guide, err := os.ReadFile("../docs/setup.md")
	if err != nil {
		t.Fatal(err)
	}
	_, below, _ := strings.Cut(string(guide), "\n## "+heading+"\n")
	_, below, _ = strings.Cut(below, "```sh\n")
	commands, _, found := strings.Cut(below, "```")
	if !found {
		t.Fatalf("no commands below %q", heading)
	}
	return commands
}

// The commands of the guide for a restore delete the database. They must find a damaged backup before that.
func TestRestoreChecksTheBackupFirst(t *testing.T) {
	for name, c := range map[string]struct {
		damage  func(s *server, backup string)
		cannot  string // the command of Docker that fails
		deletes bool
		none    bool // no organization came back
	}{
		"a good backup":     {deletes: true},
		"nothing came back": {deletes: true, none: true},
		"one other byte": {damage: func(s *server, backup string) {
			_ = os.WriteFile(filepath.Join(s.dir, backup), []byte("the bbckup"), 0o600)
		}},
		"no checksum":      {damage: func(s *server, backup string) { _ = os.Remove(filepath.Join(s.dir, backup+".sha256")) }},
		"no backup":        {damage: func(s *server, backup string) { _ = os.Remove(filepath.Join(s.dir, backup)) }},
		"it can't be read": {cannot: "compose run --rm -T --no-deps --entrypoint pg_restore"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServer(t)
			asked := filepath.Join(s.dir, "asked")
			s.write(t, "bin/docker", "#!/bin/sh\necho \"$*\" >> '"+asked+"'\ncase \"$*\" in *pg_dump*) printf 'the backup';; *'count(*) FROM tenants'*) echo "+map[bool]string{false: "1", true: "0"}[c.none]+";; '"+c.cannot+"'*) [ -z '"+c.cannot+"' ];; esac")
			run := func(commands string) (string, error) {
				cmd := exec.CommandContext(t.Context(), "bash", "-c", commands)
				cmd.Dir = s.dir
				cmd.Env = append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			out, err := run(block(t, "Back up"))
			backup := regexp.MustCompile(`besfort-[0-9-]+\.dump`).FindString(out)
			if err != nil || backup == "" || !strings.Contains(out, "is ready") {
				t.Fatalf("no backup: %v %s", err, out)
			}
			if c.damage != nil {
				c.damage(s, backup)
			}
			if err := os.Remove(asked); err != nil {
				t.Fatal(err)
			}
			out, err = run(strings.Replace(block(t, "Restore"), "besfort-2027-01-15-1830.dump", backup, 1))
			did, _ := os.ReadFile(asked)
			deleted := strings.Contains(string(did), "volume rm -f besfort-server_database") || strings.Contains(string(did), "compose down")
			starts := c.deletes && !c.none
			if deleted != c.deletes || (err == nil) != starts || strings.Contains(string(did), "up -d") != starts {
				t.Errorf("it ended with %v after\n%s\n%s", err, did, out)
			}
		})
	}
}
