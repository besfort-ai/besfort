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

// mark stands wherever a name, an address or a secret can stand. None of it may get into the file.
const mark = "Zq7mark"

const running = "running healthy 2027-01-15T10:20:30.5Z 0 0 false"

// helped is what the stand-ins of one run answer.
type helped struct {
	*server
	logs  map[string]string // of each part, without the time in front
	state map[string]string // of each part, "running" for the others
	more  map[string]string // what a stand-in does first, or a stand-in of its own
	asked string            // the commands of the last run
}

func newHelped(t *testing.T) *helped {
	t.Helper()
	h := &helped{server: newServer(t), logs: map[string]string{}, state: map[string]string{}, more: map[string]string{}}
	for _, name := range []string{"support.sh", "healthy.sh"} {
		h.write(t, name, read(t, name))
	}
	// The script reads the texts of the app's log in the source beside its folder.
	for _, name := range []string{"cmd", "internal"} {
		from, err := filepath.Abs(filepath.Join("..", name))
		if err == nil {
			err = os.Symlink(from, filepath.Join(h.dir, "..", name))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	h.write(t, ".env", "BESFORT_ADDRESS='besfort.example.com'\nBESFORT_ENTRA_CLIENT_ID='"+client+"'\nBESFORT_ENTRA_CLIENT_SECRET='"+secret+"'\nBESFORT_DB_CONNECTIONS='7'\nBESFORT_GOOGLE_CLIENT_ID=\n")
	h.write(t, "besfort-2027-01-15-1830.dump", strings.Repeat("a backup", 1024))
	return h
}

// run returns what is in the file, and what stood on the screen.
func (h *helped) run(t *testing.T) (text, out string) {
	t.Helper()
	parts := map[string]string{"app": "a", "db": "b", "web": "c", "migrate": "d", "roles": "e", "backup": "f"}
	docker := `case "$*" in
"version --format "*) echo "WARNING: 9.9.9 is old" >&2; echo ==29.1.3;; "compose version --short") echo 2.40.0;; "compose ps -a"*) echo "running healthy";;
*server_version*) echo 18.1;; *goose_db_version*) echo 16;; *"FROM tenants"*) echo 3;; *"FROM users"*) echo 42;; *"FROM relays"*) echo 2;; *"/ 1048576"*) echo 60;;
*"/besfort-server version") echo abc1234def56;; *" df "*) df;; *pg_size_pretty*) echo "60 MB";; "inspect -f {{.State.Running}} "*) echo true;;
`
	ps := ""
	for part, letter := range parts {
		id, state, log := strings.Repeat(letter, 64), h.state[part], ""
		if state == "" {
			state = running
		}
		for line := range strings.Lines(h.logs[part]) {
			log += "2027-01-15T10:20:30.123456789Z " + line
		}
		h.write(t, "logs/"+part, log)
		if state != "none" {
			ps += part + " " + id + "\n"
		}
		docker += "\"inspect \"*" + id + ") echo '" + state + "';;\n\"logs -t --tail 200000 " + id + "\") cat '" + filepath.Join(h.dir, "logs", part) + "';;\n"
	}
	for name, does := range map[string]string{
		"docker":      docker + "\"ps \"*) echo '" + ps + "';;\nesac",
		"git":         `case "$*" in "rev-parse HEAD") echo abc1234def56abc1234def56abc1234def56abcd;; describe*) echo v0.2.0;; *status*) echo " M compose.yaml";; merge-base*) exit 1;; esac`,
		"df":          `printf 'Filesystem 1024-blocks Used Available Capacity Mounted\nx 52428800 1 41943040 20%% /\n'`,
		"curl":        "echo ready",
		"openssl":     "",
		"timedatectl": "echo yes",
		"timeout":     `[ "$1 $2" = "-k 5" ] || exit 1; shift 3; LIMIT=yes exec "$@"`,
	} {
		if d, there := h.more[name]; there {
			does = d + "\n" + does
		}
		h.write(t, "bin/"+name, "#!/bin/sh\necho \"${LIMIT:-no limit:} "+name+" $*\" >> \"$ASKED\"\n"+does)
	}
	for name, does := range h.more {
		if _, err := os.Stat(filepath.Join(h.dir, "bin", name)); err != nil {
			h.write(t, "bin/"+name, "#!/bin/sh\n"+does)
		}
	}
	before := h.files(t)
	asked := filepath.Join(t.TempDir(), "asked")
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(h.dir, "support.sh"))
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(h.dir, "bin")+":"+os.Getenv("PATH"), "ASKED="+asked)
	b, err := cmd.CombinedOutput()
	out = string(b)
	file := regexp.MustCompile(`(?m)^The file is (/.*/besfort-help-[0-9-]+-\w{6}\.txt)$`).FindStringSubmatch(out)
	if err != nil || file == nil {
		t.Fatalf("no file: %v %s", err, out)
	}
	if !strings.HasPrefix(file[1], h.dir) {
		t.Cleanup(func() { _ = os.Remove(file[1]) })
	}
	info, err := os.Stat(file[1])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the file: %v %v", info, err)
	}
	text = read(t, file[1])
	after := slices.DeleteFunc(h.files(t), func(name string) bool { return name == filepath.Base(file[1]) })
	if !slices.Equal(before, after) {
		t.Errorf("it changed the folder from %q to %q", before, after)
	}
	all, _ := os.ReadFile(asked)
	h.asked = string(all)
	for line := range strings.Lines(string(all)) {
		if strings.HasPrefix(line, "no limit: ") && !strings.HasPrefix(line, "no limit: timeout ") {
			t.Errorf("this could wait forever: %s", line)
		}
		if regexp.MustCompile(`docker .*\b(up|down|run|rm|start|stop|restart|kill|prune|build|pull|cp|create)\b|git (fetch|pull|checkout|reset|status)`).MatchString(line) {
			t.Errorf("this could change something: %s", line)
		}
	}
	for _, part := range []string{"Version", "How it is set up", "System", "Parts", "What ./healthy.sh says", "Settings in .env", "Backup", "Database"} {
		has(t, text, "\n== "+part+" ==\n")
	}
	return text, out
}

func (h *helped) files(t *testing.T) (names []string) {
	t.Helper()
	list, err := os.ReadDir(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		names = append(names, f.Name())
	}
	return names
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func has(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%q is missing in: %s", w, text)
		}
	}
}

func TestSupportSaysHowTheServerIs(t *testing.T) {
	t.Parallel()
	h := newHelped(t)
	h.state["migrate"] = "exited - 2027-01-15T10:20:30.5Z 0 1 false"
	h.state["app"] = "restarting - 2027-01-15T10:20:30.5Z 12 137 true"
	h.state["backup"], h.state["roles"] = "none", "created - 0001-01-01T00:00:00Z 0 0 false"
	h.logs["app"] = `{"time":"x","level":"INFO","msg":"request","path":"/","ip":"203.0.113.9"}
{"time":"x","level":"WARN","msg":"not ready yet","stage":"prod","waiting_for":"database and migrations","try":1,"err":"dial tcp 172.18.0.2:5432: connect: connection refused"}
{"time":"x","level":"WARN","msg":"not ready yet","stage":"prod","waiting_for":"database and migrations","try":2,"err":"dial tcp 172.18.0.2:5432: connect: connection refused"}
{"time":"x","level":"ERROR","msg":"save user failed","err":"ERROR: duplicate key (SQLSTATE 23505)"}
{"time":"x","level":"ERROR","msg":"sign-in failed","provider":"microsoft","err":"auth: code exchange: oauth2: \"invalid_client\" \"AADSTS7000222: The provided client secret keys for app 'x' are expired.\""}
{"time":"x","level":"WARN","msg":"token refused","reason":"invalid_grant"}
{"time":"x","level":"ERROR","msg":"stopped","err":"BESFORT_DB_CONNECTIONS must be a number from 2 to 100, got \"x\""}
panic: something
`
	h.logs["web"] = `{"level":"info","ts":1798.1,"msg":"serving initial configuration"}
{"level":"error","ts":1798.1,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"besfort.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - 203.0.113.7: Timeout"}
{"level":"error","ts":1.7e9,"logger":"http.log.error.log0","msg":"dial tcp 172.18.0.3:8080: connect: connection refused","request":{"remote_ip":"203.0.113.9"},"status":502,"err_id":"x"}
`
	h.logs["db"] = "2027-01-15 10:20:30.123 UTC [1] LOG:  database system is ready to accept connections\n2027-01-15 10:20:30.123 UTC [77] ERROR:  duplicate key value\n2027-01-15 10:20:30.123 UTC [77] DETAIL:  Key (email)=(a@example.com) already exists.\n"
	h.logs["roles"] = "psql: error: connection to server at \"db\" (172.18.0.2), port 5432 failed: FATAL:  password authentication failed\nALTER ROLE\n"
	text, out := h.run(t)
	has(t, out, "Read it before you send it to anybody.")
	has(t, text, "Not in this file: passwords", "Please read it before you send it",
		"Commit of the files: abc1234def56abc1234def56abc1234def56abcd\nRelease of the files: v0.2.0\nChanged files of Besfort: 1\nCommit of the app that runs: abc1234def56\n",
		"Compose file: compose.yaml\nBehind another web server: no\nOnly for the own network: no\nApp: built on this server\n",
		"Free disk space in this folder: 40960 MB, 20% used\nFree disk space for the database: 40960 MB, 20% used\nDocker: 29.1.3\nDocker Compose: 2.40.0\nThe clock is set by itself: yes\n",
		"web: running (healthy), last start 2027-01-15 10:20 UTC, restarts by Docker: 0\n",
		"app: restarting, ended with 137, because the memory was full, last start 2027-01-15 10:20 UTC, restarts by Docker: 12\n", "migrate: exited, ended with 1, last start", "backup: not there\n", "roles: never started\n",
		"  ok       40 GB of disk space are free in this folder.\n", "  ok       The address answers, and the app reaches its database.\n", "  look at  The newest backup, [...], is not what it was, or its checksum is missing. Make a new one.\n",
		"BESFORT_ADDRESS: set\n", "BESFORT_ENTRA_CLIENT_SECRET: set\n", "BESFORT_DB_CONNECTIONS: 7\n", "BESFORT_GOOGLE_CLIENT_ID: not set\n",
		" and has 8 kB. Backups here: 1\n",
		"Version of PostgreSQL: 18.1\nSize in MB: 60\nNumber of its last change by Besfort: 16\nOrganizations: 3\nPeople: 42\nRelays: 2\n",
		"2027-01-15 10:20:30 UTC, 2x: WARN not ready yet (database and migrations, connection refused)\n",
		"1x: ERROR save user failed (SQLSTATE 23505)\n", "1x: ERROR sign-in failed (AADSTS7000222)\n", "1x: WARN token refused\n", "1x: ERROR stopped (BESFORT_DB_CONNECTIONS)\n",
		"\nLines without a problem: 1. Other lines left out: 1.\n",
		"1x: ERROR could not get certificate from issuer (acme:error:connection)\n", "1x: ERROR a request ended with 502 (connection refused)\n",
		"1x: ERROR of the database\nLines without a problem: 1. Other lines left out: 1.\n", "1x: FATAL of the database\nLines without a problem: 0. Other lines left out: 1.\n")
	if strings.Contains(text, "could not be read") {
		t.Errorf("something could not be read: %s", text)
	}
	h.run(t) // a second one takes another name, and the first one stays
	if files, _ := filepath.Glob(filepath.Join(h.dir, "besfort-help-*")); len(files) != 2 {
		t.Errorf("two runs left %q", files)
	}
}

// Whatever is somebody's own stays out, wherever it stands.
func TestSupportGivesNothingAway(t *testing.T) {
	t.Parallel()
	const own = mark + " anna@example.com 203.0.113.99 fw-" + mark + ".example.com " + tenant
	settings := func(value string) (env string) {
		for _, name := range knownSettings(t) {
			env += name + "='" + value + "'\n"
		}
		return env
	}
	odd := "MUSTER_METALLBAU=1\nMY_" + strings.ToUpper(mark) + "=1\nBESFORT_" + mark + "=1\n" + mark + "\n" + mark + "==\n  " + mark + " = x\nBESFORT_OWN_THING='" + own + "'\n"
	logs := func(h *helped) {
		app := ""
		for _, msg := range []string{"not ready yet", "stopped", "sign-in failed", mark, "AI client " + mark, "not ready yet " + mark, `not ready yet\"` + mark} {
			for _, level := range []string{"INFO", "WARN", "ERROR", mark} {
				app += `{"time":"x","level":"` + level + `","msg":"` + msg + `","stage":"` + own + `","waiting_for":"` + own + `","tenant":"` + own + `","err":"connection refused ` + own + ` (SQLSTATE ` + mark + `) AADSTS` + mark + ` BESFORT_` + mark + `"}` + "\n"
			}
		}
		h.logs["app"], h.logs["migrate"] = app+own+"\n", app
		h.logs["web"] = `{"level":"error","ts":1.1,"logger":"tls","msg":"will retry","identifier":"` + own + `","error":"acme:error:` + mark + " " + own + `"}
{"level":"error","ts":1.1,"logger":"http.log.error.` + own + `","msg":"` + own + `","status":502}
{"level":"warn","ts":1.1,"logger":"` + own + `","msg":"` + own + `"}
` + own + "\n"
		for _, part := range []string{"db", "roles", "backup"} {
			h.logs[part] = "2027-01-15 10:20:30.123 UTC [7] ERROR:  " + own + "\n2027-01-15 10:20:30.123 UTC [7] STATEMENT:  " + own + "\n\t" + own + "\npsql: error: " + own + ": FATAL:  " + own + "\n2027-01-15 10:20:30 There is no new backup. " + own + "\n"
		}
	}
	say := "echo '" + own + "'; echo '" + own + "' >&2; "
	for name, change := range map[string]func(h *helped){
		"in texts": func(h *helped) {
			h.write(t, ".env", settings(own)+odd)
			h.write(t, "besfort-"+mark+".dump", "x")
			h.more["curl"] = "echo 'curl: (6) Could not resolve host: " + own + "'; exit 6"
			h.more["df"] = say
		},
		"in the list of files": func(h *helped) {
			h.write(t, ".env", settings("compose.yaml:compose*:"+mark+".yaml:compose.inside.yaml")+odd)
			h.write(t, "backups/besfort-"+mark+".dump", "x")
			h.write(t, "compose.behind.yaml", "")
		},
		"in every answer": func(h *helped) {
			for _, name := range []string{"docker", "git", "curl", "openssl", "df", "timedatectl", "uname", "nproc", "hostname"} {
				h.more[name] = say + "exit 0"
			}
			// The containers are there, and only then does somebody ask about them.
			h.more["docker"] = `case "$*" in "ps "* | "logs "* | "inspect -f {{.State.Running}} "*) ;; *) ` + h.more["docker"] + `;; esac`
		},
		"in every error": func(h *helped) {
			for _, name := range []string{"git", "curl", "openssl", "df", "timedatectl", "uname", "nproc", "docker"} {
				h.more[name] = say + "exit 1"
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHelped(t)
			logs(h)
			change(h)
			text, out := h.run(t)
			host, _ := os.Hostname()
			for _, not := range []string{mark, "metallbau", "OWN_THING", "@", "203.0.113", "example.com", tenant, client, secret, h.dir, filepath.Base(filepath.Dir(h.dir)), host} {
				if strings.Contains(strings.ToLower(text), strings.ToLower(not)) {
					t.Errorf("%q is in the file: %s", not, text)
				}
			}
			if strings.Contains(out, mark) {
				t.Errorf("it is on the screen: %s", out)
			}
			switch name {
			case "in texts":
				has(t, text, "BESFORT_DB_CONNECTIONS: set, but no number\n", "BESFORT_ENTRA_SECRET_ENDS: set, but no day\n", "BESFORT_PORT: set, but no number\n", "\nOther lines left out: 7\n", "Compose files of your own: 1\n",
					"  look at  From this server, the address does not answer as it should: [curl error 6]. Try it from another computer too", "1x: WARN stopped (connection refused)\n", "1x: ERROR will retry\n")
			case "in the list of files":
				has(t, text, "Compose file: compose.yaml\nCompose file: compose.inside.yaml\nCompose files of your own: 2\nBehind another web server: no\nOnly for the own network: yes\n")
			case "in every answer":
				has(t, text, "Docker: could not be read: no usual answer\n", "People: could not be read: the database gave no answer\n", "app: could not be read: Docker gave no usual answer\n", "Commit of the files: could not be read: Git gave no answer\n")
			}
		})
	}
}

// Whoever opens the address can write into the logs. None of it gets into the file, and it pushes nothing out of it.
func TestSupportWithTheRequestsOfAStranger(t *testing.T) {
	t.Parallel()
	h := newHelped(t)
	h.logs["app"] = `{"time":"x","level":"ERROR","msg":"save user failed","err":"db: ERROR: could not extend file (SQLSTATE 53100)"}` + "\n"
	h.logs["web"] = `{"level":"error","ts":1.1,"logger":"tls.obtain","msg":"could not get certificate from issuer","error":"[x] Obtain: HTTP 403 urn:ietf:params:acme:error:unauthorized - <p>HTTP 400 urn:ietf:params:acme:error:dns no such host"}
{"level":"error","ts":1.1,"logger":"tls.obtain","msg":"will retry","error":"HTTP 400 urn:ietf:params:acme:error:other - HTTP 400 urn:ietf:params:acme:error:dns no such host"}
{"level":"panic","ts":1.1,"msg":"will retry"}
`
	h.logs["app"] += `{"time":"x","level":"ERROR","msg":"sign-in failed","err":"auth: code exchange: oauth2: \"invalid_grant\" \"AADSTS9002313: x\""}` + "\n"
	h.logs["app"] += `{"time":"x","level":"ERROR","msg":"save user failed","err":"ERROR: x (SQLSTATE Anna1)"}` + "\n"
	for _, err := range []string{"connection refused", "no such host", "i/o timeout", "no route to host"} {
		h.logs["app"] += `{"time":"x","level":"WARN","msg":"database not ready","err":"` + err + `"}` + "\n"
	}
	var app, web strings.Builder
	for n := range 1000 {
		words := fmt.Sprintf(`no such host AADSTS7%06d: (SQLSTATE 42P%02d) BESFORT_PORT acme:error:dns`, n, n%100)
		all := words + `\",\"err\":\"` + words + `\\\",\"status\":504,\"waiting_for\":\"google sign-in\",\"err\":\"ERROR: x (SQLSTATE 42P01)`
		fmt.Fprintf(&app, `{"time":"x","level":"INFO","msg":"request","path":"%[1]s"}
{"time":"x","level":"WARN","msg":"identity provider returned an error","provider":"microsoft","error":"%[1]s"}
{"time":"x","level":"ERROR","msg":"sign-in failed","provider":"microsoft","err":"auth: code exchange: oauth2: \"%[1]s\" \"AADSTS7000222: x"}
{"time":"x","level":"WARN","msg":"a relay could not stay connected","tenant":"%[1]s","err":"ERROR: %[2]s (SQLSTATE 42P01)"}
{"time":"x","level":"WARN","msg":"not ready yet","stage":"%[1]s","waiting_for":"microsoft sign-in","err":"auth: entra discovery: 404 Not Found: %[1]s"}
{"time":"x","level":"ERROR","msg":"session lookup failed","stage":"%[1]s","err":"ERROR: invalid input: \"%[1]s\" (SQLSTATE 22P02)"}
{"time":"x","level":"FATAL","msg":"stopped","err":"%[1]s"}
`, all, words)
		fmt.Fprintf(&web, `{"level":"error","ts":1.1,"logger":"http.log.error","msg":"dial tcp 172.18.0.3:8080: connect: connection refused","request":{"host":"%[1]s","uri":"/%[1]s","headers":{"User-Agent":["%[1]s"]}},"status":502}
{"level":"error","ts":1.1,"logger":"http.log.error","msg":"%[1]s","request":{"host":"%[1]s"}}
{"level":"error","ts":1.1,"logger":"tls","msg":"tls-alpn challenge","server_name":"%[1]s","error":"%[1]s"}
`, all)
	}
	h.logs["app"] += app.String()
	h.logs["web"] += web.String()
	text, _ := h.run(t)
	const at = "2027-01-15 10:20:30 UTC, "
	has(t, text, "in the log of app ==\n"+at+"2x: ERROR save user failed (SQLSTATE 53100)\n"+at+"1001x: ERROR sign-in failed\n"+at+"1000x: ERROR session lookup failed (SQLSTATE 22P02)\n"+
		at+"4x: WARN database not ready (no such host; no route to host; i/o timeout; and others)\n"+at+"1000x: WARN not ready yet (microsoft sign-in)\n"+
		at+"1000x: WARN identity provider returned an error\n"+at+"1000x: WARN a relay could not stay connected\nLines without a problem: 1000. Other lines left out: 1000.\n",
		"in the log of web ==\n"+at+"1x: ERROR will retry\n"+at+"1x: ERROR could not get certificate from issuer (acme:error:unauthorized)\n"+
			at+"1000x: ERROR tls-alpn challenge\n"+at+"1000x: ERROR a request ended with an error\n"+at+"1000x: ERROR a request ended with 502 (connection refused)\nLines without a problem: 0. Other lines left out: 1.\n")
}

func TestSupportWithPartsDown(t *testing.T) {
	t.Parallel()
	unknown := []string{"app: could not be read: Docker did not answer\n", "People: could not be read: Docker did not answer\n", "Commit of the app that runs: could not be read: Docker did not answer\n", "in the log of db ==\ncould not be read: Docker did not answer\n", "Docker: 29.1.3\n"}
	for name, c := range map[string]struct {
		change func(h *helped)
		want   []string
	}{
		"the database is stopped": {func(h *helped) {
			h.state["db"] = "exited - 2027-01-15T10:20:30.5Z 0 0 false"
			h.more["docker"] = `case "$*" in "inspect -f {{.State.Running}} bbb"*) echo false; exit;; esac`
			h.logs["db"] = "2027-01-15 10:20:30.123 UTC [1] FATAL:  x\n"
		}, []string{"People: could not be read: the database does not run\n", "db: exited, ended with 0", "1x: FATAL of the database\n", "Commit of the app that runs: abc1234def56\n"}},
		"there is no container": {func(h *helped) { h.more["docker"] = `case "$1" in ps) exit 0;; esac` },
			[]string{"app: not there\n", "Commit of the app that runs: could not be read: the app is not there\n", "Size in MB: could not be read: the database is not there\n", "Docker: 29.1.3\n"}},
		"Docker is not running": {func(h *helped) {
			h.more["docker"] = "echo 'Cannot connect to the Docker daemon at tcp://" + mark + "' >&2; exit 1"
		}, []string{"Docker: could not be read: Docker does not run\n", "app: could not be read: Docker does not run\n", "Relays: could not be read: Docker does not run\n", "BESFORT_DB_CONNECTIONS: 7\n", "Docker does not answer. Is it running, and may your account use it?\n"}},
		"the account may not use Docker": {func(h *helped) { h.more["docker"] = "echo 'permission denied while trying to connect' >&2; exit 1" },
			[]string{"Docker: could not be read: this account may not use Docker\n"}},
		"Docker hangs":                          {func(h *helped) { h.more["docker"] = "exit 124" }, []string{"web: could not be read: Docker did not answer in time\n"}},
		"the containers can't be listed":        {func(h *helped) { h.more["docker"] = `case "$1" in ps) echo ` + mark + ` >&2; exit 1;; esac` }, unknown},
		"the list of the containers hangs":      {func(h *helped) { h.more["docker"] = `case "$1" in ps) exit 124;; esac` }, unknown},
		"Docker says nothing about a container": {func(h *helped) { h.more["docker"] = `case "$1" in inspect) exit 1;; esac` }, append(unknown[1:3:3], "db: could not be read: Docker did not answer\n")},
		"a log hangs": {func(h *helped) { h.more["docker"] = `case "$1" in logs) exit 124;; esac` },
			[]string{"could not be read: Docker gave no log, or not all of it\n", "People: 42\n"}},
		"healthy.sh hangs": {func(h *helped) { h.more["timeout"] = `case "$*" in *healthy.sh) exit 124;; esac` },
			[]string{"It did not come to its end.\n", "People: 42\n"}},
		"no .env": {func(h *helped) { _ = os.Remove(filepath.Join(h.dir, ".env")) },
			[]string{"== Settings in .env ==\ncould not be read: there is no .env\n", "== How it is set up ==\ncould not be read: there is no .env\n", "There is no [...]/.env. Run ./setup.sh first.\n", "People: 42\n"}},
		"a damaged .env": {func(h *helped) {
			h.write(t, ".env", "\x00\xff"+mark+"\nBESFORT_ADDRESS\nBESFORT_DB_CONNECTIONS='5\r\nBESFORT_SHOW_VERSION=yes\r\n")
		}, []string{"BESFORT_ADDRESS: not set\n", "BESFORT_DB_CONNECTIONS: set, but no number\nBESFORT_SHOW_VERSION: yes\n", "\nOther lines left out: 2\n", "People: 42\n"}},
		"no backup": {func(h *helped) { _ = os.Remove(filepath.Join(h.dir, "besfort-2027-01-15-1830.dump")) }, []string{"There is none in this folder.\n"}},
		// A link to a device that is always full stands for the disk.
		"the disk is full": {func(h *helped) {
			h.more["mktemp"] = `case "$1" in /dev/shm/* | /tmp/besfort-help*) PATH=${PATH#*:} exec mktemp "$@";; esac; ln -s /dev/full "` + h.dir + `/full"; echo "` + h.dir + `/full"`
		}, []string{"People: 42\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHelped(t)
			c.change(h)
			text, out := h.run(t)
			has(t, text, c.want...)
			if n := strings.Count(h.asked, "yes docker ps "); n > 1 {
				t.Errorf("it asked %d times for the containers", n)
			}
			if strings.Contains(text+out, mark) {
				t.Errorf("a name is in the file or on the screen: %s %s", text, out)
			}
			if full := strings.Contains(out, "Copy the file before a restart deletes it."); full != (name == "the disk is full") {
				t.Errorf("where it lies: %s", out)
			}
		})
	}
}

func knownSettings(t *testing.T) []string {
	t.Helper()
	list := regexp.MustCompile(`(?s)\nnames=\((.*?)\)`).FindStringSubmatch(read(t, "support.sh"))
	if list == nil {
		t.Fatal("no list of the settings")
	}
	return strings.Fields(list[1])
}

// Every setting of the setup is on the list, so that the file names it also when it is missing in .env.
func TestSupportKnowsEverySetting(t *testing.T) {
	t.Parallel()
	known := knownSettings(t)
	for _, file := range []string{"compose.yaml", "compose.behind.yaml", "compose.image.yaml", "compose.inside.yaml"} {
		for _, m := range regexp.MustCompile(`\$\{([A-Z_]+)`).FindAllStringSubmatch(read(t, file), -1) {
			if !slices.Contains(known, m[1]) {
				t.Errorf("%s has %s, and support.sh does not know it", file, m[1])
			}
		}
	}
}
