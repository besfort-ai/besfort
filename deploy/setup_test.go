// Package deploy tests the setup for a server.
package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	tenant = "11111111-2222-3333-4444-555555555555"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	secret = "abc8Q~not.a-real_$ecret"
)

// server is a folder with setup.sh and stand-ins for the commands that look at the computer.
type server struct{ dir, dns, hosts, addresses, ports, docker, more string }

func newServer(t *testing.T) *server {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("setup.sh is for Linux servers")
	}
	s := &server{dir: t.TempDir(), dns: "203.0.113.7 STREAM x\n203.0.113.7 DGRAM", addresses: "2: eth0 inet 203.0.113.7/24 scope global eth0", docker: "exit 0"}
	for _, name := range []string{"setup.sh", "certificate.sh"} {
		script, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		s.write(t, name, string(script))
	}
	s.write(t, "Caddyfile", "")
	s.write(t, "Caddyfile.behind", "")
	s.write(t, "Caddyfile.inside", "")
	s.write(t, "database.sh", "")
	return s
}

func (s *server) write(t *testing.T, name, text string) {
	t.Helper()
	path := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// Some of these are programs. A test beside this one that starts something just now would take the open file along, and
	// then nobody could run it: "text file busy".
	syscall.ForkLock.RLock()
	err := os.WriteFile(path, []byte(text), 0o700)
	syscall.ForkLock.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
}

func (s *server) setup(t *testing.T, answers string, args ...string) (ok bool, out string) {
	t.Helper()
	s.write(t, "bin/docker", "#!/bin/sh\n"+s.docker)
	s.write(t, "bin/getent", "#!/bin/sh\n[ \"$1\" != -s ] || { echo '"+s.hosts+"'; exit; }\ncat <<'E'\n"+s.dns+"\nE")
	s.write(t, "bin/ip", "#!/bin/sh\ncat <<'E'\n"+s.addresses+"\nE")
	s.write(t, "bin/ss", "#!/bin/sh\ncase \"$*\" in *\":"+s.ports+"\") echo LISTEN;; esac")
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{"setup.sh"}, args...)...)
	cmd.Dir, cmd.Stdin = s.dir, strings.NewReader(answers)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"))
	if s.more != "" {
		cmd.Env = append(cmd.Env, s.more)
	}
	b, err := cmd.CombinedOutput()
	if strings.Contains(string(b), secret) {
		t.Errorf("the client secret is on the screen: %s", b)
	}
	return err == nil, string(b)
}

func (s *server) env(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (s *server) containersCanRead(t *testing.T, after string) {
	t.Helper()
	for _, name := range []string{"Caddyfile", "Caddyfile.behind", "Caddyfile.inside", "database.sh"} {
		if info, err := os.Stat(filepath.Join(s.dir, name)); err != nil || info.Mode().Perm()&0o044 != 0o044 {
			t.Errorf("the containers cannot read %s after %s: %v", name, after, err)
		}
	}
}

func answers(address, tenant, client, secret string) string {
	return strings.Join([]string{"internet", address, tenant, client, secret, ""}, "\n")
}

var good = answers("besfort.example.com", tenant, client, secret)

func TestSetupWritesTheSettingsOnce(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	if ok, out := s.setup(t, good); !ok || !strings.Contains(out, "Everything is ready") || !strings.Contains(out, "the claims amr and acct") {
		t.Fatal(out)
	}
	s.containersCanRead(t, "the first run")
	info, err := os.Stat(filepath.Join(s.dir, ".env"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the settings: %v %v", info.Mode(), err)
	}
	first := s.env(t)
	passwords := regexp.MustCompile(`(?m)^BESFORT_DB_(?:ADMIN_|APP_)?PASSWORD='([0-9a-f]{48})'$`).FindAllStringSubmatch(first, -1)
	if len(passwords) != 3 || passwords[0][1] == passwords[1][1] || passwords[1][1] == passwords[2][1] || passwords[0][1] == passwords[2][1] {
		t.Errorf("want three different passwords")
	}
	if err := os.Chmod(filepath.Join(s.dir, ".env"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An update writes files again that only their owner can read.
	for _, name := range []string{"Caddyfile", "Caddyfile.behind", "Caddyfile.inside", "database.sh"} {
		if err := os.Chmod(filepath.Join(s.dir, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Running it again must not lock Besfort out of its own database.
	if ok, out := s.setup(t, ""); !ok || s.env(t) != first || strings.Contains(out, "acct") {
		t.Errorf("the second run changed the settings, or asks for the claims again: %s", out)
	}
	s.containersCanRead(t, "the second run")
	if info, err := os.Stat(filepath.Join(s.dir, ".env")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can still read the settings: %v %v", info.Mode(), err)
	}
	other := newServer(t)
	other.setup(t, good)
	if other.env(t) == first {
		t.Error("two servers have the same passwords")
	}
}

// only stands for no answer: the text before it has to come, and that is all.
const only = "only"

// noEnter at the end of an answer stands for a line without an end, as after pasting.
const noEnter = "\x00"

// typed runs setup.sh as somebody at a terminal does. Each answer waits for its question.
func (s *server) typed(t *testing.T, command string, steps [][2]string) (ok bool, out string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	s.setup(t, "") // the stand-ins. It writes no settings without an answer
	cmd := exec.CommandContext(ctx, "script", "-qec", command, "/dev/null")
	cmd.Dir, cmd.Env = s.dir, append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"))
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	screen, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	read := func(until string) bool { // from where the last one ended
		var part strings.Builder
		b := make([]byte, 1)
		for until == "" || !strings.HasSuffix(part.String(), until) {
			if _, err := screen.Read(b); err != nil {
				return false
			}
			part.Write(b)
			all.Write(b)
		}
		return true
	}
	for _, step := range steps {
		if !read(step[0]) {
			t.Fatalf("no question %q: %s", step[0], all.String())
		}
		if step[1] != only {
			if _, err := io.WriteString(in, strings.TrimSuffix(step[1]+"\n", noEnter+"\n")); err != nil {
				t.Fatal(err)
			}
		}
	}
	read("")
	err = cmd.Wait()
	return err == nil, all.String()
}

// The questions of setup.sh, by how they end.
const askWho, askAddress, askDirectory, askApp, askSecret, askBackup, askDay = "(internet/network) ", "besfort.example.com: ", "Directory (tenant) ID: ",
	"Application (client) ID: ", "(it stays invisible): ", "(yes/no) ", "no warning): "

// One typing mistake costs one answer and not all of them.
func TestSetupAsksAgain(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	const wrong = "a wrong secret-7"
	ok, out := s.typed(t, "bash setup.sh", [][2]string{
		{askWho, "inet"}, {`Type "internet" or "network".`, only}, {askWho, "internet"},
		{askAddress, "https://besfort.example.com"}, {"No https://, no port and no IP address.", only}, {askAddress, "besfort.example.com"},
		{askDirectory, "1111"}, {"Directory (tenant) ID: it looks like", only}, {askDirectory, tenant + ",22"}, {"One of the directory (tenant) IDs: each looks like", only},
		{askDirectory, tenant}, {askApp, tenant}, {"are the same here", only}, {askDirectory, tenant}, {askApp, client},
		{askSecret, wrong}, {"has a space", only}, {askSecret, tenant}, {"looks like the ID of the secret", only}, {askSecret, secret},
		{askBackup, "no"}, {askDay, ""},
	})
	if !ok || !strings.Contains(out, "Everything is ready") || strings.Contains(out, secret) || strings.Contains(out, wrong) {
		t.Error(out)
	}
	s.hasSettings(t)
}

func (s *server) hasSettings(t *testing.T) {
	t.Helper()
	env := s.env(t)
	for _, want := range []string{"BESFORT_ADDRESS='besfort.example.com'", "BESFORT_ALLOWED_TENANT_IDS='" + tenant + "'", "BESFORT_ENTRA_CLIENT_ID='" + client + "'", "BESFORT_ENTRA_CLIENT_SECRET='" + secret + "'"} {
		if !strings.Contains(env, want+"\n") {
			t.Errorf("no %s", want)
		}
	}
}

// Somebody pastes all answers at once, and the first one is wrong. The others must not slip into the wrong questions: then
// the secret would come into a message, and from there into a log. The terminal shows pasted lines in any case.
func TestSetupWithPastedLines(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ok, out := s.typed(t, "bash -o pipefail -c 'bash setup.sh 2>&1 | tee log'", [][2]string{
		{askWho, "inet\nnetwork\n" + secret + noEnter}, {`Type "internet" or "network".`, only}, {askWho, "internet"},
		{askAddress, "https://x\nrest" + noEnter}, {"No https://", only}, {askAddress, "besfort.example.com"},
		{askDirectory, "1111\n" + client + "\n" + secret + "\nno\n"}, {"it looks like", only},
		{askDirectory, tenant}, {askApp, tenant + "\n" + secret + "\nno\n"}, {"are the same here", only},
		{askDirectory, tenant}, {askApp, client}, {askSecret, "Besfort secret\n" + secret + noEnter}, {"has a space", only},
		{askSecret, secret}, {askBackup, "no"}, {askDay, ""},
	})
	if !ok {
		t.Error(out)
	}
	s.hasSettings(t)
	if log, err := os.ReadFile(filepath.Join(s.dir, "log")); err != nil || strings.Contains(string(log), secret) || !strings.Contains(string(log), "Everything is ready") {
		t.Errorf("%v: %s", err, log)
	}
}

// The end of all answers, with Ctrl+D, ends the script too, also after a wrong one.
func TestSetupEndsWithoutAnswers(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	if ok, out := s.typed(t, "bash setup.sh", [][2]string{{askWho, "internet"}, {askAddress, "wrong"}, {askAddress, "\x04"}}); ok || strings.Count(out, askAddress) != 2 {
		t.Errorf("%v %s", ok, out)
	}
	if _, err := os.Stat(filepath.Join(s.dir, ".env")); err == nil {
		t.Error("it wrote settings")
	}
}

// Settings that worked before go on working: next to the right directory, one more ID does no harm.
func TestSetupKeepsAListThatWorks(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	if ok, out := s.setup(t, good); !ok {
		t.Fatal(out)
	}
	s.write(t, ".env", strings.Replace(s.env(t), "IDS='"+tenant+"'", "IDS='"+tenant+", "+client+"'", 1))
	if ok, out := s.setup(t, ""); !ok || !strings.Contains(s.env(t), tenant+", "+client) || !strings.Contains(out, "Everything is ready") {
		t.Error(out)
	}
}

func TestSetupSaysWhatIsWrong(t *testing.T) {
	t.Parallel()
	const wrote = true
	for name, c := range map[string]struct {
		answers string
		server  func(*server)
		want    string
		wrote   bool
	}{
		"address with https":  {answers("https://besfort.example.com", tenant, client, secret), nil, "No https://", !wrote},
		"IP address":          {answers("203.0.113.7", tenant, client, secret), nil, "An IP address works only for a server that nobody can reach from the internet", !wrote},
		"no directory":        {answers("besfort.example.com", "", client, secret), nil, "directory (tenant) ID is missing", !wrote},
		"any directory":       {answers("besfort.example.com", "*", client, secret), nil, `Directory (tenant) ID "*"`, !wrote},
		"two without a comma": {answers("besfort.example.com", tenant+" "+client, client, secret), nil, "put a comma between them", !wrote},
		"name for the client": {answers("besfort.example.com", tenant, "Besfort", secret), nil, `Application (client) ID "Besfort"`, !wrote},
		"the same ID twice":   {answers("besfort.example.com", tenant, tenant, secret), nil, "are the same here", !wrote},
		"one of several IDs":  {answers("besfort.example.com", tenant+",\t"+client, strings.ToUpper(client), secret), nil, "are the same here", !wrote},
		"no secret":           {answers("besfort.example.com", tenant, client, ""), nil, "client secret is missing", !wrote},
		"ID of the secret":    {answers("besfort.example.com", tenant, client, tenant), nil, `Copy the column "Value"`, !wrote},
		"secret with a quote": {answers("besfort.example.com", tenant, client, "it's"), nil, "a quote", !wrote},
		"no Docker":           {good, func(s *server) { s.docker = "exit 1" }, "Docker with Compose is missing", wrote},
		"Docker is off":       {good, func(s *server) { s.docker = `[ "$1" = compose ]` }, "does not answer", wrote},
		"no right to Docker":  {good, func(s *server) { s.docker = `echo "permission denied" >&2; [ "$1" = compose ]` }, "may not use Docker yet", wrote},
		"name in /etc/hosts":  {good, func(s *server) { s.hosts, s.dns = "203.0.113.7 STREAM x", "203.0.113.7 STREAM x" }, "leads to 203.0.113.7 because of its own settings", wrote},
		"name of the server":  {good, func(s *server) { s.dns = "127.0.1.1 STREAM x" }, "leads to 127.0.1.1 because of its own settings", wrote},
		"port 80 taken":       {good, func(s *server) { s.ports = "80" }, "Port 80 is in use", wrote},
		"port 443 taken":      {good, func(s *server) { s.ports = "443" }, "Port 443 is in use", wrote},
		"not in DNS":          {good, func(s *server) { s.dns = "" }, "has no address in DNS", wrote},
		"Docker's address":    {good, func(s *server) { s.dns = "203.0.113.9 STREAM"; s.addresses += "\n3: docker0 inet 172.17.0.1/16" }, "this server has 203.0.113.7. Correct", wrote},
		"a second record":     {good, func(s *server) { s.dns += "\n203.0.113.9 STREAM" }, "points to 203.0.113.9, and this server has 203.0.113.7", wrote},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t)
			if c.server != nil {
				c.server(s)
			}
			ok, out := s.setup(t, c.answers)
			if ok || !strings.Contains(out, c.want) || strings.Contains(out, "Everything is ready") {
				t.Errorf("want %q: %s", c.want, out)
			}
			if _, err := os.Stat(filepath.Join(s.dir, ".env")); (err == nil) != c.wrote {
				t.Errorf("settings written: %v, want %v", err == nil, c.wrote)
			}
		})
	}
	t.Run("a password is gone", func(t *testing.T) {
		t.Parallel()
		s := newServer(t)
		s.setup(t, good)
		s.write(t, ".env", regexp.MustCompile(`(?m)^BESFORT_DB_PASSWORD=.*\n`).ReplaceAllString(s.env(t), ""))
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "BESFORT_DB_PASSWORD is missing") {
			t.Error(out)
		}
	})
	t.Run("from a version with one role", func(t *testing.T) {
		t.Parallel()
		s := newServer(t)
		s.setup(t, good)
		old := strings.TrimSpace(regexp.MustCompile(`(?m)^BESFORT_DB_APP_PASSWORD=.*\n`).ReplaceAllString(s.env(t), ""))
		s.write(t, ".env", old)
		if ok, out := s.setup(t, ""); !ok || !strings.Contains(out, "Keep a new copy") {
			t.Error(out)
		}
		first := s.env(t)
		if !regexp.MustCompile(`^` + regexp.QuoteMeta(old) + `\nBESFORT_DB_APP_PASSWORD='[0-9a-f]{48}'\n$`).MatchString(first) {
			t.Error("the settings are not the old ones and the new password")
		}
		if ok, out := s.setup(t, ""); !ok || s.env(t) != first {
			t.Errorf("the password changed again: %s", out)
		}
	})
	t.Run("behind NAT", func(t *testing.T) {
		t.Parallel()
		s := newServer(t)
		s.addresses = "2: eth0 inet 10.0.0.4/24 scope global eth0"
		id := func(says string) { // what the script reads from /etc/machine-id
			s.write(t, "bin/cat", "#!/bin/sh\n[ \"$*\" != /etc/machine-id ] || exec "+says+"\nexec /usr/bin/cat \"$@\"")
		}
		id("echo this-one")
		if ok, out := s.setup(t, good); ok || !strings.Contains(out, "If that is 203.0.113.7, run ./setup.sh --address-is-right") {
			t.Error(out)
		}
		if out, err := exec.CommandContext(t.Context(), "git", "init", "-q", s.dir).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		for _, args := range [][]string{{"--address-is-right"}, nil, {"--backup-every-night"}} { // it keeps the answer
			if ok, out := s.setup(t, "", args...); !ok {
				t.Errorf("%v: %s", args, out)
			} else if said := "leads to 203.0.113.7. You said that this is right."; strings.Contains(out, said) != (args == nil || args[0] != "--address-is-right") {
				t.Errorf("%v: it says %s", args, out)
			}
		}
		// A copy of the whole folder does not take the answer to another server.
		id("echo another")
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "run ./setup.sh --address-is-right") {
			t.Errorf("a copy of the folder on another server: %s", out)
		}
		// Without an id nobody knows which server it is, so it asks each time.
		id("false")
		if ok, out := s.setup(t, "", "--address-is-right"); !ok {
			t.Errorf("a server without an id: %s", out)
		}
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "run ./setup.sh --address-is-right") {
			t.Errorf("a server without an id, the next time: %s", out)
		}
		id("echo this-one")
		// An answer from the server's own files would hide each change in DNS.
		public := s.dns
		for _, own := range [][2]string{{public, public}, {"127.0.1.1 STREAM", ""}} { // the second one without a line in the file
			s.dns, s.hosts = own[0], own[1]
			s.setup(t, "", "--address-is-right")
			if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "because of its own settings") {
				t.Errorf("%q from the server itself: %s", own[0], out)
			}
		}
		s.dns, s.hosts = "", ""
		s.setup(t, "", "--address-is-right")
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "has no address in DNS") {
			t.Errorf("no address: %s", out)
		}
		s.dns, s.hosts = public, ""
		private := s.addresses
		s.addresses = "2: eth0 inet 198.51.100.20/24 scope global eth0"
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "this server has 198.51.100.20") {
			t.Errorf("the server got a public address: %s", out)
		}
		s.addresses = private
		before := s.dns
		s.dns += "\n203.0.113.9 STREAM"
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "If that is 203.0.113.9, run") {
			t.Errorf("the name got another address: %s", out)
		}
		// Another server has another copy of Besfort, also with the same .env.
		moved := newServer(t)
		moved.dns, moved.addresses = before, s.addresses
		moved.write(t, ".env", s.env(t))
		if ok, out := moved.setup(t, ""); ok || !strings.Contains(out, "run ./setup.sh --address-is-right") {
			t.Errorf("on another server: %s", out)
		}
	})
	t.Run("Besfort already runs", func(t *testing.T) {
		t.Parallel()
		s := newServer(t)
		s.ports, s.docker = "443", `[ "$2" != ps ] || echo 1234`
		if ok, out := s.setup(t, good); !ok {
			t.Error(out)
		}
	})
}

// Both roles must be normal ones: an administrator skips the rules that keep
// organizations apart.
func TestBesfortIsNoAdministrator(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.write(t, "bin/psql", "#!/bin/sh\ncat")
	cmd := exec.CommandContext(t.Context(), "sh", "database.sh")
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var did []string
	for line := range strings.Lines(string(out)) {
		if !strings.HasPrefix(line, `\getenv`) {
			did = append(did, strings.TrimSpace(line))
		}
	}
	want := []string{
		"SELECT 'CREATE ROLE besfort' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'besfort') \\gexec",
		"SELECT 'CREATE ROLE besfort_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'besfort_app') \\gexec",
		"ALTER ROLE besfort LOGIN PASSWORD :'password';",
		"ALTER ROLE besfort_app LOGIN PASSWORD :'app_password';",
		"SELECT 'CREATE DATABASE besfort OWNER besfort' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'besfort') \\gexec",
	}
	if !slices.Equal(did, want) {
		t.Errorf("the database script does %q, want %q", did, want)
	}
}

// A sign-in code stands in the address, and the web server logs an address when the app is away.
func TestTheWebServerLogsNoCodes(t *testing.T) {
	if _, err := exec.LookPath("caddy"); err != nil {
		t.Skip("needs Caddy")
	}
	text, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t)
	s.write(t, "Caddyfile", strings.Replace(string(text), "app:8080", "127.0.0.1:1", 1)) // nobody is there
	cmd := exec.CommandContext(t.Context(), "caddy", "run", "--config", filepath.Join(s.dir, "Caddyfile"))
	cmd.Env = append(os.Environ(), "BESFORT_ADDRESS=http://127.0.0.1:18099", "HOME="+s.dir, "XDG_DATA_HOME="+s.dir, "XDG_CONFIG_HOME="+s.dir)
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	status := 0
	for end := time.Now().Add(10 * time.Second); status == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://127.0.0.1:18099/auth/callback/microsoft?code=canary", nil)
		req.Header.Set("Referer", "https://besfort.example.com/?code=canary")
		if r, err := http.DefaultClient.Do(req); err == nil {
			status = r.StatusCode
			_ = r.Body.Close()
		}
	}
	_ = cmd.Process.Signal(os.Interrupt)
	_ = cmd.Wait()
	if status != http.StatusBadGateway || !strings.Contains(log.String(), "/auth/callback/microsoft") || strings.Contains(log.String(), "canary") {
		t.Errorf("status %d, log: %s", status, &log)
	}
}

// With a web server that has the ports already, setup.sh turns on the second file for Compose.
func TestSetupBehindAnotherWebServer(t *testing.T) {
	t.Parallel()
	const line = "COMPOSE_FILE='compose.yaml:compose.behind.yaml'\n"
	s := newServer(t)
	s.ports = "443"
	if ok, out := s.setup(t, good); ok || !strings.Contains(out, "let Besfort go behind it: ./setup.sh --behind") || strings.Contains(s.env(t), "COMPOSE_FILE") {
		t.Errorf("without the option: %s", out)
	}
	before := s.env(t)
	for _, args := range [][]string{{"--behind"}, {"--behind", "--address-is-right"}, nil} { // later, without the option, it stays so
		if ok, out := s.setup(t, "", args...); !ok || s.env(t) != before+line {
			t.Errorf("%q: %s", args, out)
		}
	}
	s.ports = "8080"
	if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "Port 8080 is in use") || !strings.Contains(out, "BESFORT_PORT='8081'") {
		t.Errorf("the port that Besfort wants is in use: %s", out)
	}
	s.write(t, ".env", s.env(t)+"BESFORT_PORT='8081'\n")
	if ok, out := s.setup(t, ""); !ok {
		t.Errorf("another port: %s", out)
	}

	// Somebody wrote the port by hand, without quotes, and the last line has no end.
	hand := newServer(t)
	hand.setup(t, good)
	hand.write(t, ".env", hand.env(t)+"BESFORT_PORT=8081")
	hand.ports = "8080"
	if ok, out := hand.setup(t, "", "--behind"); !ok || !strings.HasSuffix(hand.env(t), "\nBESFORT_PORT=8081\n"+line) {
		t.Errorf("a last line without an end: %s", out)
	}
	hand.ports = "8081"
	if ok, out := hand.setup(t, ""); ok || !strings.Contains(out, "Port 8081 is in use") {
		t.Errorf("a port without quotes: %s", out)
	}

	// An older Docker opens the port for the neighbors too. Without another web server that does not matter.
	for version, old := range map[string]bool{"27.5.1": true, "9.0.0": true, "28.0.0": false, "29.1.2-ce": false, "": false, "strange": false} {
		s := newServer(t)
		s.docker = `case "$*" in *Server.Version*) echo '` + version + `';; esac`
		if ok, out := s.setup(t, good); !ok {
			t.Errorf("Docker %q without the option: %s", version, out)
		}
		if ok, out := s.setup(t, "", "--behind"); ok == old || strings.Contains(out, "Docker here is version "+version+". ") != old {
			t.Errorf("Docker %q: %s", version, out)
		}
		// Later runs don't need the option, also those of update.sh.
		if ok, out := s.setup(t, ""); ok == old || strings.Contains(out, "Docker here is version "+version+". ") != old {
			t.Errorf("Docker %q, once more: %s", version, out)
		}
	}

	own := newServer(t)
	own.setup(t, good)
	own.write(t, ".env", own.env(t)+"COMPOSE_FILE='compose.yaml:mine.yaml'\n")
	before = own.env(t)
	if ok, out := own.setup(t, "", "--behind"); ok || !strings.Contains(out, "Add :compose.behind.yaml at its end") || own.env(t) != before {
		t.Errorf("a COMPOSE_FILE of their own: %s", out)
	}
	// Compose reads all of these. A second line of ours would take the place of theirs, and the next start would come
	// without their file, for example with a new and empty database.
	without := strings.TrimSuffix(before, "COMPOSE_FILE='compose.yaml:mine.yaml'\n")
	for _, form := range []string{"export COMPOSE_FILE=%s", " COMPOSE_FILE=%s", "COMPOSE_FILE =%s", "COMPOSE_FILE: %s", "\texport  COMPOSE_FILE = '%s'", `COMPOSE_FILE="%s"`, "COMPOSE_FILE=%s # mine"} {
		own.write(t, ".env", without+strings.Replace(form, "%s", "compose.yaml:mine.yaml", 1)+"\n")
		was := own.env(t)
		if ok, out := own.setup(t, "", "--behind"); ok || !strings.Contains(out, "Add :compose.behind.yaml at its end") || own.env(t) != was {
			t.Errorf("%s: %s", form, out)
		}
		// With both files in it, it is behind another web server, and only its own port counts.
		own.write(t, ".env", without+strings.Replace(form, "%s", "compose.yaml:mine.yaml:compose.behind.yaml", 1)+"\nexport BESFORT_PORT = 8081\n")
		was, own.ports = own.env(t), "443"
		for _, option := range [][]string{{"--behind"}, nil} {
			if ok, out := own.setup(t, "", option...); !ok || own.env(t) != was {
				t.Errorf("%s with both files, %q: %s", form, option, out)
			}
		}
		own.ports = "8081"
		if ok, out := own.setup(t, ""); ok || !strings.Contains(out, "Port 8081 is in use") {
			t.Errorf("%s with a port: %s", form, out)
		}
		own.ports = ""
	}
	// Compose reads these too, the first one with a mark at the start of the file. Nothing is added. Whoever does what
	// the message says is done, also when the old line stays.
	for _, theirs := range []string{"\ufeffCOMPOSE_FILE='compose.yaml:mine.yaml'\n" + without, without + "\u00a0COMPOSE_FILE=compose.yaml:mine.yaml\n", without + "COMPOSE_FILE\u00a0=compose.yaml:mine.yaml\n", without + "export COMPOSE_PROFILES='mine' COMPOSE_FILE='compose.yaml:mine.yaml'\n"} {
		own.write(t, ".env", theirs)
		if ok, out := own.setup(t, "", "--behind"); ok || !strings.Contains(out, "write it once more, as a new last line of the file: COMPOSE_FILE='…'") || own.env(t) != theirs {
			t.Errorf("%q: %s", theirs, out)
		}
		theirs += "COMPOSE_FILE='compose.yaml:mine.yaml:compose.behind.yaml'\n"
		own.write(t, ".env", theirs)
		if ok, out := own.setup(t, "", "--behind"); !ok || !strings.Contains(out, "Everything is ready") || own.env(t) != theirs {
			t.Errorf("%q: %s", theirs, out)
		}
	}
	// These are no setting for Compose.
	for _, other := range []string{"# COMPOSE_FILE=mine.yaml", "  # COMPOSE_FILE=mine.yaml", "MY_COMPOSE_FILE=mine.yaml", "COMPOSE_FILES=mine.yaml", "MINE=${COMPOSE_FILE:-mine.yaml}"} {
		own.write(t, ".env", without+other+"\n")
		if ok, out := own.setup(t, "", "--behind"); !ok || own.env(t) != without+other+"\n"+line {
			t.Errorf("%s: %s", other, out)
		}
	}
	own.write(t, ".env", without+"BESFORT_PORT=${WEB_PORT:-8080}\n"+line)
	own.ports = "8080"
	if ok, out := own.setup(t, ""); ok || !strings.Contains(out, "Port 8080 is in use") {
		t.Errorf("a port with a variable: %s", out)
	}
	if ok, out := own.setup(t, "", "--below"); ok || !strings.Contains(out, "Usage:") {
		t.Errorf("an unknown option: %s", out)
	}
}

// Docker stops at a COMPOSE_FILE without a value, so setup.sh takes it out. With another one beside it, only the person
// knows which files are right.
func TestSetupWithAnEmptyComposeFile(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.setup(t, good)
	before := s.env(t)
	const removed, behind = "Removed the empty COMPOSE_FILE", "COMPOSE_FILE='compose.yaml:compose.behind.yaml'\n"
	for _, form := range []string{"COMPOSE_FILE=", "COMPOSE_FILE=''", `COMPOSE_FILE=""`, "COMPOSE_FILE:", "\texport COMPOSE_FILE = ", "COMPOSE_FILE= # none", "COMPOSE_FILE=\nCOMPOSE_FILE=''", "# COMPOSE_FILE=mine.yaml\nCOMPOSE_FILE="} {
		without := before
		if strings.HasPrefix(form, "#") {
			without += "# COMPOSE_FILE=mine.yaml\n"
		}
		s.write(t, ".env", before+form+"\n")
		if ok, out := s.setup(t, ""); !ok || !strings.Contains(out, removed) || s.env(t) != without {
			t.Errorf("%q: %s", form, out)
		}
		s.write(t, ".env", before+form+"\nBESFORT_PORT=\n")
		if ok, out := s.setup(t, "", "--behind"); !ok || !strings.Contains(out, removed) || s.env(t) != without+"BESFORT_PORT=\n"+behind {
			t.Errorf("%q behind another web server: %s", form, out)
		}
	}
	s.ports = "8080" // the one without a value in BESFORT_PORT
	if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "Port 8080 is in use") {
		t.Errorf("a port without a value: %s", out)
	}
	s.ports = ""
	// With the line ends of Windows, or without an end of the last line, only this line goes too.
	for form, left := range map[string]string{"COMPOSE_FILE=\r\n": "", "COMPOSE_FILE=": "", "COMPOSE_FILE=\r\nOTHER='x'": "OTHER='x'"} {
		s.write(t, ".env", before+form)
		if ok, out := s.setup(t, ""); !ok || !strings.Contains(out, removed) || s.env(t) != before+left {
			t.Errorf("%q: %s", form, out)
		}
	}
	if i, err := os.Stat(filepath.Join(s.dir, ".env")); err != nil || i.Mode().Perm()&0o077 != 0 {
		t.Errorf("others can read .env: %v %v", i.Mode(), err)
	}
	// What only looks like it stays, whatever setup.sh says about the rest.
	for _, form := range []string{"MY_COMPOSE_FILE=", "COMPOSE_FILE_2=", "COMPOSE_FILES=", "#COMPOSE_FILE=", "COMPOSE_FILE=#x", "COMPOSE_FILE='", `COMPOSE_FILE="`, `COMPOSE_FILE="'`, "OTHER='a COMPOSE_FILE='", "COMPOSE_FILE= x", "COMPOSE_FILE=\\", "compose_file="} {
		s.write(t, ".env", before+form+"\n")
		if _, out := s.setup(t, ""); strings.Contains(out, removed) || !strings.HasPrefix(s.env(t), before+form+"\n") {
			t.Errorf("%q: %s", form, out)
		}
	}
	for theirs, fine := range map[string]bool{"COMPOSE_FILE='compose.yaml:mine.yaml'\nCOMPOSE_FILE=\n": false, "\ufeffCOMPOSE_FILE=mine.yaml\nCOMPOSE_FILE=\n": false, "COMPOSE_FILE=\nCOMPOSE_FILE='compose.yaml:mine.yaml'\n": true} {
		env := before + theirs
		if strings.HasPrefix(theirs, "\ufeff") {
			env = theirs + before + "COMPOSE_FILE=\n"
		}
		s.write(t, ".env", env)
		if ok, out := s.setup(t, ""); ok != fine || strings.Contains(out, "the last COMPOSE_FILE is empty") == fine || s.env(t) != env {
			t.Errorf("%q: %s", theirs, out)
		}
	}
}

// Behind another web server, the address of the visitor comes from one header, and nothing else counts.
func TestBehindAnotherWebServerTheVisitorIsKnown(t *testing.T) {
	if _, err := exec.LookPath("caddy"); err != nil {
		t.Skip("needs Caddy")
	}
	var seen atomic.Value
	app := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen.Store(strings.Join(r.Header.Values("X-Forwarded-For"), " and "))
	}))
	defer app.Close()
	text, err := os.ReadFile("Caddyfile.behind")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t)
	s.write(t, "Caddyfile", strings.NewReplacer("app:8080", app.Listener.Addr().String(), "\n:80 {", "\nhttp://127.0.0.1:18098 {").Replace(string(text)))
	cmd := exec.CommandContext(t.Context(), "caddy", "run", "--config", filepath.Join(s.dir, "Caddyfile"))
	cmd.Env = append(os.Environ(), "HOME="+s.dir, "XDG_DATA_HOME="+s.dir, "XDG_CONFIG_HOME="+s.dir)
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	get := func(headers map[string]string) (status int, body string) {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://127.0.0.1:18098/auth/callback/microsoft?code=canary", nil)
			for name, value := range headers {
				req.Header.Set(name, value)
			}
			if r, err := http.DefaultClient.Do(req); err == nil {
				b, _ := io.ReadAll(r.Body)
				_ = r.Body.Close()
				return r.StatusCode, string(b)
			}
		}
		return 0, "no answer"
	}
	if status, body := get(map[string]string{"X-Forwarded-For": "203.0.113.9"}); status != http.StatusBadGateway || !strings.Contains(body, "does not send X-Real-IP") || seen.Load() != nil {
		t.Errorf("a web server that does not say who the visitor is: %d %s", status, body)
	}
	for _, visitor := range []string{"198.51.100.4", "10.1.2.3", "2001:db8::7"} {
		if status, _ := get(map[string]string{"X-Real-IP": visitor, "X-Forwarded-For": "203.0.113.9"}); status != http.StatusOK || seen.Load() != visitor {
			t.Errorf("the visitor %s reaches the app as %v, status %d", visitor, seen.Load(), status)
		}
	}
	app.Close() // it logs an address when the app is away
	if status, _ := get(map[string]string{"X-Real-IP": "198.51.100.4", "Referer": "https://besfort.example.com/?code=canary"}); status != http.StatusBadGateway {
		t.Errorf("without the app: %d", status)
	}
	_ = cmd.Process.Signal(os.Interrupt)
	_ = cmd.Wait()
	if !strings.Contains(log.String(), "/auth/callback/microsoft") || strings.Contains(log.String(), "canary") {
		t.Errorf("the log: %s", &log)
	}
}

// Compose itself says what it would start.
func TestOnlyTheWebServerCanBeReached(t *testing.T) {
	t.Parallel()
	if exec.CommandContext(t.Context(), "docker", "compose", "version").Run() != nil {
		t.Skip("needs Docker Compose")
	}
	s := newServer(t)
	s.setup(t, good+"no\n2098-12-24\n")
	settings := s.env(t) + "BESFORT_STAGE='local'\nBESFORT_DEV_SIGNIN='1'\n" + // somebody tries to turn it on
		"BESFORT_GOOGLE_CLIENT_ID='id'\nBESFORT_GOOGLE_CLIENT_SECRET='secret'\nBESFORT_GOOGLE_DOMAINS='example.com'\n"
	env := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(env, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "docker", "compose", "--env-file", env, "config", "--format", "json")
	cmd.Env = append(os.Environ(), "BESFORT_STAGE=local", "BESFORT_DEV_SIGNIN=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Services map[string]struct {
			DependsOn   map[string]struct{ Condition string } `json:"depends_on"`
			Environment map[string]string
			Ports       []struct {
				Published string
				HostIP    string `json:"host_ip"`
			}
			ReadOnly    bool     `json:"read_only"`
			CapDrop     []string `json:"cap_drop"`
			SecurityOpt []string `json:"security_opt"`
			Memory      string   `json:"mem_limit"`
			WithSwap    string   `json:"memswap_limit"`
			Networks    map[string]any
			Logging     struct{ Options map[string]string }
			Tmpfs       []string
		}
		Networks map[string]struct{ Internal bool }
	}
	if err := json.Unmarshal(out, &config); err != nil {
		t.Fatal(err)
	}
	for name, service := range config.Services {
		if service.Logging.Options["max-size"] == "" {
			t.Errorf("the log of %s grows until the disk is full", name)
		}
		if name == "roles" && !slices.Contains(service.Tmpfs, "/var/lib/postgresql") {
			t.Error("each start leaves an empty volume behind")
		}
	}
	for service, before := range map[string]string{"app": "migrate", "migrate": "roles"} {
		if config.Services[service].DependsOn[before].Condition != "service_completed_successfully" {
			t.Errorf("%s does not wait for %s", service, before)
		}
	}
	// With the settings of a version that had one role, nothing starts, and the old version goes on.
	old := regexp.MustCompile(`(?m)^BESFORT_DB_APP_PASSWORD=.*\n`).ReplaceAllString(settings, "")
	if err := os.WriteFile(env, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "docker", "compose", "--env-file", env, "config", "--quiet").CombinedOutput(); err == nil || !strings.Contains(string(out), "run ./setup.sh first") {
		t.Errorf("without the password of the app: %v %s", err, out)
	}
	app := config.Services["app"]
	if _, dev := app.Environment["BESFORT_DEV_SIGNIN"]; dev || app.Environment["BESFORT_STAGE"] != "prod" {
		t.Error("the sign-in for local runs can be turned on")
	}
	// Compose prints a dollar sign twice, so that its output can be used as a file again.
	if app.Environment["BESFORT_ENTRA_CLIENT_SECRET"] != strings.ReplaceAll(secret, "$", "$$") {
		t.Error("the client secret does not reach the app as it was entered")
	}
	if app.Environment["BESFORT_ENTRA_SECRET_ENDS"] != "2098-12-24" {
		t.Errorf("the app does not learn the last day of the secret: %q", app.Environment["BESFORT_ENTRA_SECRET_ENDS"])
	}
	owner := regexp.MustCompile(`(?m)^BESFORT_DB_PASSWORD='(.+)'$`).FindStringSubmatch(settings)[1]
	admin := regexp.MustCompile(`(?m)^BESFORT_DB_ADMIN_PASSWORD='(.+)'$`).FindStringSubmatch(settings)[1]
	for name, value := range app.Environment {
		if strings.Contains(value, owner) || strings.Contains(value, admin) {
			t.Errorf("the app gets the password of a role that can change the tables in %s", name)
		}
	}
	if !strings.Contains(config.Services["migrate"].Environment["BESFORT_MIGRATE_DATABASE_URL"], owner) {
		t.Error("nothing can bring the tables up to date")
	}
	if e := app.Environment; e["BESFORT_GOOGLE_CLIENT_ID"] != "id" || e["BESFORT_GOOGLE_CLIENT_SECRET"] != "secret" || e["BESFORT_GOOGLE_DOMAINS"] != "example.com" {
		t.Error("the settings for Google do not reach the app")
	}
	if !app.ReadOnly || len(app.CapDrop) != 1 || app.CapDrop[0] != "ALL" || !slices.Contains(app.SecurityOpt, "no-new-privileges:true") {
		t.Error("the app has more rights than it needs")
	}
	if app.Memory != "1073741824" || app.WithSwap != app.Memory || app.Environment["GOMEMLIMIT"] != "900MiB" {
		t.Errorf("the app can take all memory of the server: %q, with swap %q, and it knows of %q", app.Memory, app.WithSwap, app.Environment["GOMEMLIMIT"])
	}
	db := config.Services["db"]
	if _, data := db.Networks["data"]; len(app.Ports)+len(db.Ports) != 0 || !data || len(db.Networks) != 1 || !config.Networks["data"].Internal {
		t.Error("the app or the database can be reached from outside")
	}
	var open []string
	for _, p := range config.Services["web"].Ports {
		open = append(open, p.Published)
	}
	if strings.Join(open, " ") != "80 443" {
		t.Errorf("open ports: %v", open)
	}

	// Behind another web server, only programs on the same computer reach it.
	for port, line := range map[string]string{"8080": "", "8081": "BESFORT_PORT='8081'\n"} {
		if err := os.WriteFile(env, []byte(settings+line), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err = exec.CommandContext(t.Context(), "docker", "compose", "--env-file", env, "-f", "compose.yaml", "-f", "compose.behind.yaml", "config", "--format", "json").Output()
		if err != nil {
			t.Fatal(err)
		}
		config.Services = nil
		if err := json.Unmarshal(out, &config); err != nil {
			t.Fatal(err)
		}
		for name, service := range config.Services {
			if name != "web" && len(service.Ports) != 0 {
				t.Errorf("%s has open ports", name)
			}
		}
		if p := config.Services["web"].Ports; len(p) != 1 || p[0].HostIP != "127.0.0.1" || p[0].Published != port {
			t.Errorf("behind another web server, open ports: %+v, want %s", p, port)
		}
	}
}
