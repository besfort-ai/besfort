// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/config"
)

// Two real users of this computer: the one of the service, and a person with an AI client. The person can neither read
// the key nor approve. The built program runs in a folder of its own, as the root of the file system.
func TestAnotherUserOfThisComputer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can start a program as somebody else")
	}
	const service, person = 64711, 64712
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	root := t.TempDir()
	for _, p := range []string{root, filepath.Dir(root)} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(name, text string, mode os.FileMode, uid, gid int) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{os.Chown(path, uid, gid), os.Chmod(path, mode)} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	folder := func(name string, mode os.FileMode, uid int) {
		t.Helper()
		path := filepath.Join(root, name)
		for _, err := range []error{os.MkdirAll(path, 0o755), os.Chown(path, uid, uid), os.Chmod(path, mode)} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, from := range map[string]string{"besfort": ".", "peek": "./testdata/peek"} {
		build := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(root, name), from)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	config1 := strings.Replace(strings.ReplaceAll(string(b), "env:FGT_READ", "systemd:read"), `{`, `{"audit_file":"/var/lib/besfort/audit.jsonl",`, 1)
	const changes1 = `{"fortigate":[{"name":"edge","credential":"systemd:change"}]}`
	put("etc/passwd", fmt.Sprintf("root:x:0:0::/:\nbesfort:x:%d:%[1]d::/:\nann:x:%d:%[2]d::/home/ann:\n", service, person), 0o644, 0, 0)
	put("etc/besfort/relay/config.json", config1, 0o640, 0, service)
	put("etc/besfort/relay/changes.json", changes1, 0o640, 0, service)
	folder("run/keys", 0o700, service) // as systemd makes it for a service
	put("run/keys/read", "read-key", 0o400, service, service)
	put("run/keys/change", "change-key", 0o400, service, service)
	folder("var/lib/besfort", 0o700, service)
	folder("home/ann", 0o700, person)

	// The preview, as the service writes it.
	c, err := config.Load(filepath.Join(root, "etc/besfort/relay/config.json"))
	if err != nil {
		t.Fatal(err)
	}
	c.AuditFile = filepath.Join(root, c.AuditFile)
	t.Setenv("CREDENTIALS_DIRECTORY", filepath.Join(root, "run/keys"))
	log, err := audit.Open(c.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	r, err := loadChanges(t.Context(), filepath.Join(root, "etc/besfort/relay/config.json"), c, log)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Comment, Rule: "5", After: "new text", For: audit.Party{ID: "u1", Name: "Ann"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(filepath.Join(root, "var/lib/besfort"), func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, service, service)
	}); err != nil {
		t.Fatal(err)
	}

	// as starts a program as this user, at a terminal of its own, and types the code shown at the prompt.
	as := func(uid uint32, args ...string) (int, string) {
		t.Helper()
		screen, tty := terminal(t)
		cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
		cmd.Dir, cmd.Env = "/", []string{"CREDENTIALS_DIRECTORY=/run/keys", "HOME=/home/ann"}
		cmd.Stdin = tty
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout, cmd.Stderr = pw, pw
		cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: root, Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		cmd.WaitDelay = 30 * time.Second
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = pw.Close()
		var out bytes.Buffer
		tmp := make([]byte, 256)
		var typed bool
		for {
			n, rerr := pr.Read(tmp)
			if n > 0 {
				out.Write(tmp[:n])
				if !typed {
					if _, rest, ok := strings.Cut(out.String(), "To do this, type "); ok {
						if code, _, ok := strings.Cut(rest, ". Anything else"); ok {
							typed = true
							if _, werr := screen.WriteString(code + "\n"); werr != nil {
								t.Fatal(werr)
							}
						}
					}
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = pr.Close()
		err = cmd.Wait()
		if cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), out.String()
	}
	const theirs = "/etc/besfort/relay/config.json"
	secret := []string{theirs, "/etc/besfort/relay/changes.json", "/run/keys/change", "/run/keys/read", "/var/lib/besfort/audit.jsonl", "/var/lib/besfort/changes/" + p.ID + ".json", "/var/lib/besfort/changes", "/besfort"}
	if _, out := as(person, append([]string{"/peek"}, secret...)...); out != "reads /besfort\n" {
		t.Errorf("the person: %s", out)
	}
	if code, out := as(person, "/besfort", "--config", theirs, "approve", p.ID); code != 1 || !strings.Contains(out, "permission denied") {
		t.Errorf("the person approves: %d %s", code, out)
	}
	// A relay of their own, with the folders of the service.
	put("home/ann/config.json", config1, 0o600, person, person)
	put("home/ann/changes.json", changes1, 0o600, person, person)
	if code, out := as(person, "/besfort", "--config", "/home/ann/config.json", "approve", p.ID); code != 1 || !strings.Contains(out, "permission denied") {
		t.Errorf("their own config: %d %s", code, out)
	}
	// And with a folder and keys of their own: the config has to belong to root.
	put("home/ann/config.json", strings.ReplaceAll(strings.Replace(config1, "/var/lib/besfort", "/home/ann", 1), "systemd:read", "env:HOME"), 0o600, person, person)
	put("home/ann/changes.json", strings.Replace(changes1, "systemd:change", "env:PATH", 1), 0o600, person, person)
	if code, out := as(person, "/besfort", "--config", "/home/ann/config.json", "approve"); code != 1 || !strings.Contains(out, "has to belong to root") {
		t.Errorf("their own relay: %d %s", code, out)
	}
	if n := len(fgt.Changes()); n != 0 {
		t.Fatalf("%d changes by the person", n)
	}
	if code, out := as(0, "/besfort", "--config", theirs, "approve", p.ID); code != 1 || !strings.Contains(out, "not as root") {
		t.Errorf("root itself: %d %s", code, out)
	}
	if code, out := as(service, "/besfort", "--config", theirs, "approve", p.ID); code != 0 || !strings.Contains(out, "Done.") || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("the user of the service: %d %s", code, out)
	}
	if _, out := as(service, append([]string{"/peek"}, secret[:2]...)...); strings.Contains(out, "writes") || strings.Contains(out, "moves") {
		t.Errorf("the service changes its own config: %s", out)
	}
}

// terminal makes a new one for the test.
func terminal(t *testing.T) (screen, tty *os.File) {
	t.Helper()
	screen, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = screen.Close() })
	fd := int(screen.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return screen, tty
}

// Text queued on a terminal before the prompt is discarded by flushTerminal.
func TestApproveFlushesTerminal(t *testing.T) {
	wasCode := approvalCode
	approvalCode = func() string { return testApprovalCode }
	t.Cleanup(func() { approvalCode = wasCode })
	cfg, fgt, prepare := changeable(t)
	p := prepare("new text")
	screen, tty := terminal(t)
	if _, err := screen.WriteString(testApprovalCode + "\n"); err != nil {
		t.Fatal(err)
	}
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		defer outW.Close()
		done <- run([]string{"--config", cfg, "approve", p.ID}, tty, outW, outW)
	}()
	var buf bytes.Buffer
	tmp := make([]byte, 256)
	var prompted bool
	for {
		n, err := outR.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if !prompted && strings.Contains(buf.String(), ". Anything else does nothing: ") {
				prompted = true
				select {
				case code := <-done:
					t.Fatalf("approved from pre-buffered input: %d %s", code, buf.String())
				case <-time.After(100 * time.Millisecond):
				}
				if _, werr := screen.WriteString("no\n"); werr != nil {
					t.Fatal(werr)
				}
			}
		}
		if err != nil {
			break
		}
	}
	if code := <-done; code != 0 || !strings.Contains(buf.String(), "Nothing was done.") || len(fgt.Changes()) != 0 {
		t.Fatalf("%d %s", code, buf.String())
	}
}
