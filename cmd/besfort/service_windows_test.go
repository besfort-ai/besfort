// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/link"
)

const (
	serviceToken = "Vt5wqz83kfnrb1xj"
	otherPerson  = "besfort-other"
)

// TestWindowsService goes through the guide as an Administrator: connect, run as a service, update, go
// back, remove. The commands for PowerShell come out of the guides themselves. It installs
// programs, a task and a user, so it runs only on the computers that GitHub throws away afterwards.
func TestWindowsService(t *testing.T) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || testing.Short() {
		t.Skip("it changes the computer, so it runs only on one of GitHub's own")
	}
	if admin, err := connectortest.IsAdmin(); err != nil || !admin {
		t.Fatalf("not an Administrator: %v", err)
	}
	programs := filepath.Join(os.Getenv("ProgramFiles"), "Besfort")
	data := filepath.Join(os.Getenv("ProgramData"), "Besfort")
	relay := filepath.Join(data, "relay")
	program := filepath.Join(programs, "besfort.exe")
	if _, err := os.Lstat(programs); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s is there already, so nothing was done: %v", programs, err)
	}
	const task = `Get-ScheduledTask | Where-Object TaskName -eq "Besfort relay"`
	if out, err := powershell(t, `(`+task+` | Measure-Object).Count`); err != nil || strings.TrimSpace(out) != "0" {
		t.Fatalf("the task is there already, or nobody can say, so nothing was done: %v %s", err, out)
	}
	removeEmpty(t, data)
	t.Cleanup(func() {
		out, err := powershell(t, task+` | Stop-ScheduledTask`)
		if err != nil {
			t.Errorf("the relay may still run: %v\n%s", err, out)
		}
		if out, err := powershell(t, task+` | Unregister-ScheduledTask -Confirm:$false`); err != nil {
			t.Errorf("the task stays: %v\n%s", err, out)
		}
		if t.Failed() {
			b, err := os.ReadFile(filepath.Join(relay, "relay.log"))
			t.Logf("task: %s\nrelay.log: %s %v", out, b[max(0, len(b)-4000):], err)
		}
		for _, path := range []string{programs, data} {
			if err := eventually(func() error { return os.RemoveAll(path) }); err != nil {
				t.Errorf("%s stays: %v", path, err)
			}
		}
	})

	first, second := build(t, "v0.0.1"), build(t, "v0.0.2")
	if err := os.Mkdir(programs, 0o700); err != nil {
		t.Fatal(err)
	}
	copyFile(t, first, program)
	besfort := func(stdin string, args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), program, args...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(want, stdin string, args ...string) {
		t.Helper()
		if out, err := besfort(stdin, args...); err != nil || !strings.Contains(out, want) {
			t.Fatalf("besfort %s: %v, want %q\n%s", args[0], err, want, out)
		}
	}
	connected := func() {
		t.Helper()
		if err := eventually(func() error {
			out, err := besfort("", "status")
			if err == nil && !strings.Contains(out, "Connected since") {
				err = errors.New("not connected")
			}
			if err != nil {
				return fmt.Errorf("status: %w\n%s", err, out)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Connect, as in docs/connect.md.
	device, pin := simulatedFortiGate(t)
	server, answers := smallServer(t)
	must("config.json", "", "init")
	config := filepath.Join(relay, "config.json")
	text, err := json.Marshal(map[string]any{"fortigate": []map[string]string{{"name": "fw1", "url": device, "vdom": "root", "credential": "dpapi:fortigate-fw1", "pin_sha256": pin}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, text, 0o600); err != nil { // the file stays the one of init, with its rights
		t.Fatal(err)
	}
	must("Stored for", serviceToken+"\n", "secret", "set", "dpapi:fortigate-fw1")
	must("fw1: ok", "", "check")
	must("", "", "connect", "--name", "office", server, "good-code")

	install := guide(t, "../../docs/connect.md", "### Windows", 1)
	if out, err := powershell(t, install[0]); err != nil {
		t.Fatalf("the task: %v\n%s", err, out)
	}
	answers.want(t, 1)
	connected()

	// A normal user of the computer gets nothing of it, and can't change the program.
	asSomebodyElse(t, func() {
		if _, err := os.ReadFile(program); err != nil {
			t.Errorf("a normal user can't even read the program, so this test shows nothing: %v", err)
		}
		for _, path := range []string{config, filepath.Join(relay, "relay.log"), filepath.Join(relay, "audit.jsonl")} {
			if f, err := os.Open(path); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("a normal user can read %s, or: %v", path, err)
				_ = f.Close()
			}
		}
		if _, err := os.ReadDir(relay); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("a normal user can look into the folder, or: %v", err)
		}
		if f, err := os.OpenFile(program, os.O_WRONLY, 0); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("a normal user can change the program, or: %v", err)
			_ = f.Close()
		}
		if f, err := os.Create(filepath.Join(programs, "version.dll")); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("a normal user can put a file beside the program, or: %v", err)
			_ = f.Close()
		}
	})
	if out := everything(t, relay); strings.Contains(out, serviceToken) {
		t.Error("the key of the device is in a file as it is")
	}

	// A second Start does no harm, as every five minutes, and after an end the task starts again.
	if out, err := powershell(t, `Start-ScheduledTask -TaskName "Besfort relay"; Start-Sleep 3; (Get-Process besfort | Measure-Object).Count`); err != nil || strings.TrimSpace(out) != "1" {
		t.Errorf("after a second start there are %q relays, want 1: %v", out, err)
	}
	if out, err := powershell(t, `Stop-Process -Name besfort -Force; Start-Sleep 2; Start-ScheduledTask -TaskName "Besfort relay"`); err != nil {
		t.Fatalf("end and start: %v\n%s", err, out)
	}
	answers.want(t, 2)
	connected()

	// Update, as in docs/update.md. The person stays in one PowerShell.
	update := guide(t, "../../docs/update.md", "## 3. Windows, as a service", 2)
	unpacked := filepath.Dir(second)
	if strings.Count(update[0], "cd FOLDER\n") != 1 {
		t.Fatalf("the guide begins the update in another way: %s", update[0])
	}
	out, err := powershell(t, strings.Replace(update[0], "cd FOLDER", `cd "`+unpacked+`"`, 1)+"\n"+update[1])
	if err != nil || !strings.Contains(out, "fw1: ok") || !strings.Contains(out, "besfort v0.0.2 ") {
		t.Fatalf("the update: %v\n%s", err, out)
	}
	answers.want(t, 3)
	connected()

	// Somebody who saw an error runs all lines again. A line that fails doesn't stop the next one then.
	const goOn = "$ErrorActionPreference = 'Continue'\n"
	folder := `cd "` + programs + "\"\n"
	if out, err := powershell(t, goOn+folder+update[1]); err != nil || !strings.Contains(out, "besfort v0.0.2 ") {
		t.Fatalf("the update once more: %v\n%s", err, out)
	}
	answers.want(t, 4)
	connected()

	// Back to the old version, with the record of the calls put aside, as in docs/update.md.
	back := guide(t, "../../docs/update.md", "## 5. Go back", 1)[0]
	for i, first := range []string{"", goOn} {
		if out, err := powershell(t, first+back); err != nil {
			t.Fatalf("the way back: %v\n%s", err, out)
		}
		answers.want(t, 5+i)
		connected()
		must("besfort v0.0.1 ", "", "--version")
	}
	aside, err := filepath.Glob(filepath.Join(relay, "audit-*.jsonl"))
	if err != nil || len(aside) != 2 {
		t.Fatalf("files put aside: %v %v, want two", aside, err)
	}
	must("4 events, chain intact", "", "audit", "verify", aside[0])
	must("1 events, chain intact", "", "audit", "verify", aside[1])
	must("1 events, chain intact", "", "audit", "verify", filepath.Join(relay, "audit.jsonl"))

	// Remove it, as in docs/connect.md. Nothing stays.
	for _, lines := range guide(t, "../../docs/connect.md", "## 5. Remove it from Windows", 2) {
		if out, err := powershell(t, lines); err != nil {
			t.Fatalf("remove it: %v\n%s", err, out)
		}
	}
	for _, path := range []string{programs, data} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s stays: %v", path, err)
		}
	}
	if out, err := powershell(t, `(`+task+` | Measure-Object).Count; (Get-Process | Where-Object Name -eq "besfort" | Measure-Object).Count`); err != nil || strings.Join(strings.Fields(out), " ") != "0 0" {
		t.Errorf("tasks and relays that stay: %q, want 0 0: %v", out, err)
	}
}

// removeEmpty removes what other tests of this package leave behind when they start a relay as an
// Administrator: folders, and the status file of a relay that was killed. It touches nothing else.
func removeEmpty(t *testing.T, folder string) {
	t.Helper()
	var all []string
	if err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if status, _ := filepath.Match("status-*.json*", d.Name()); !d.IsDir() && !status {
			return fmt.Errorf("%s is there already, so nothing was done", path)
		}
		all = append(all, path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := len(all) - 1; i >= 0; i-- { // what is in a folder comes after it
		if err := os.Remove(all[i]); err != nil {
			t.Fatal(err)
		}
	}
}

// guide returns the PowerShell blocks of one part of a guide.
func guide(t *testing.T, path, heading string, number int) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, part, found := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"+heading+"\n")
	if !found {
		t.Fatalf("%s has no part %q", path, heading)
	}
	if next := regexp.MustCompile(`(?m)^##+ `).FindStringIndex(part); next != nil {
		part = part[:next[0]]
	}
	var blocks []string
	for _, m := range regexp.MustCompile("(?s)```powershell\n(.*?)```").FindAllStringSubmatch(part, -1) {
		blocks = append(blocks, m[1])
	}
	if len(blocks) != number {
		t.Fatalf("%s, %q: %d blocks for PowerShell, want %d", path, heading, len(blocks), number)
	}
	return blocks
}

// powershell runs lines as a person would type them, but ends at the first one that fails.
func powershell(t *testing.T, lines string) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "typed.ps1")
	if err := os.WriteFile(path, []byte("$ErrorActionPreference = 'Stop'\r\n"+lines), 0o600); err != nil {
		t.Fatal(err)
	}
	// Not the context of the test: that one has ended when it cleans up.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	// GitHub starts this test out of a newer PowerShell, whose modules the one of Windows can't use.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return strings.EqualFold(name, "PSModulePath")
	})
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func eventually(try func() error) error {
	end := time.Now().Add(time.Minute)
	for {
		err := try()
		if err == nil || time.Now().After(end) {
			return err
		}
		time.Sleep(time.Second)
	}
}

func build(t *testing.T, number string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "besfort.exe")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-ldflags", "-s -w -X main.number="+number, "-o", path, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return path
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o700); err != nil {
		t.Fatal(err)
	}
}

func everything(t *testing.T, folder string) string {
	t.Helper()
	var all bytes.Buffer
	if err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) { // the relay takes a new status file all the time
			return nil
		}
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		all.Write(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all.String()
}

func simulatedFortiGate(t *testing.T) (address, pin string) {
	t.Helper()
	m, err := fortios.New(serviceToken)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(m)
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	return ts.URL, devicetls.FormatPin(sum[:])
}

// oneRelay is the directory of a server that takes one relay, with the code "good-code".
type oneRelay struct {
	mu  sync.Mutex
	key ed25519.PublicKey
}

func (d *oneRelay) Enroll(_ context.Context, code string, key ed25519.PublicKey, _ string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if code != "good-code" || d.key != nil {
		return "", link.ErrBadCode
	}
	d.key = key
	return "relay-1", nil
}

func (d *oneRelay) Key(_ context.Context, relay string) (ed25519.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if relay != "relay-1" || d.key == nil {
		return nil, link.ErrUnknownRelay
	}
	return d.key, nil
}

// answersOf collects what the server got. It asks once for each connection.
type answersOf chan error

func (a answersOf) want(t *testing.T, number int) {
	t.Helper()
	select {
	case err := <-a:
		if err != nil {
			t.Fatalf("call %d through the server: %v", number, err)
		}
	case <-time.After(time.Minute):
		t.Fatalf("connection %d didn't come", number)
	}
}

func smallServer(t *testing.T) (address string, answers answersOf) {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	address = fmt.Sprintf("http://localhost:%d", l.Addr().(*net.TCPAddr).Port)
	answers = make(answersOf, 20)
	server := &link.Server{Address: address, Directory: &oneRelay{}, Connected: func(ctx context.Context, c *link.Conn) {
		who := link.Party{ID: "1", Name: "Test"}
		res, err := c.Call(ctx, link.Call{Tool: "get_device_status", Args: json.RawMessage(`{}`), Person: who, Connection: who})
		if err == nil && (res.Failed || !strings.Contains(strings.Join(res.Texts, ""), "fw1")) {
			err = fmt.Errorf("answer: %+v", res)
		}
		answers <- err
		<-ctx.Done()
	}}
	h, err := server.Handler()
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = s.Close() })
	return address, answers
}

// asSomebodyElse makes a new normal user of this computer and runs f as that person.
func asSomebodyElse(t *testing.T, f func()) {
	t.Helper()
	asPerson(t, newPerson(t, otherPerson), f)
}

// newPerson makes a normal user of this computer, for as long as the test runs, and signs in as that one.
func newPerson(t *testing.T, name string) windows.Token {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	password := "aA1!" + hex.EncodeToString(b)[:10] // net asks a question above 14 signs
	if out, err := exec.CommandContext(t.Context(), "net", "user", name, password, "/add").CombinedOutput(); err != nil {
		t.Fatalf("a new user: %v\n%s", err, bytes.ReplaceAll(out, []byte(password), []byte("...")))
	}
	t.Cleanup(func() {
		if out, err := exec.Command("net", "user", name, "/delete").CombinedOutput(); err != nil {
			t.Errorf("the user stays: %v\n%s", err, out)
		}
	})

	var words [3]*uint16
	for i, s := range []string{name, ".", password} {
		var err error
		if words[i], err = windows.UTF16PtrFromString(s); err != nil {
			t.Fatal(err)
		}
	}
	const network, standard = 3, 0 // the kind of sign-in that every user may do
	var person windows.Token
	if ok, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW").Call(uintptr(unsafe.Pointer(words[0])), uintptr(unsafe.Pointer(words[1])), uintptr(unsafe.Pointer(words[2])),
		network, standard, uintptr(unsafe.Pointer(&person))); ok == 0 {
		t.Fatalf("sign in as the new user: %v", err)
	}
	t.Cleanup(func() { _ = person.Close() })
	return person
}

// asPerson runs f on this thread with the rights of person.
func asPerson(t *testing.T, person windows.Token, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ok, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateLoggedOnUser").Call(uintptr(person)); ok == 0 {
		t.Fatal(err)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			panic(err) // the rest would run as somebody else
		}
	}()
	f()
}
