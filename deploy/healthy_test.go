package deploy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// healthy runs healthy.sh with stand-ins for everything it asks. more is what is different: the
// name of a stand-in and what it does.
func healthy(t *testing.T, more map[string]string, change func(s *server)) (ok bool, out string) {
	t.Helper()
	s := newServer(t)
	script, err := os.ReadFile("healthy.sh")
	if err != nil {
		t.Fatal(err)
	}
	s.write(t, "healthy.sh", string(script))
	s.write(t, ".env", "BESFORT_ADDRESS='besfort.example.com'\nBESFORT_ENTRA_CLIENT_ID='"+client+"'\nBESFORT_ENTRA_CLIENT_SECRET='"+secret+"'\n")
	s.write(t, "besfort-2027-01-15-1830.dump", "a backup")
	s.write(t, "besfort-2027-01-15-1830.dump.sha256", "a968d5c50a922d27bb0b3bd6ae2a844277ecaf681d1ca081fd5306603cdb5111  besfort-2027-01-15-1830.dump\n")
	const df = `printf 'Filesystem 1024-blocks Used Available Capacity Mounted\nx 52428800 1 41943040 20%% /\n'`
	for name, does := range map[string]string{
		"docker": `case "$*" in *"ps -a"*) echo "running healthy";; *" version") echo abc1234def56;; *pg_size_pretty*) echo "12 MB";; *"FROM relays"*) echo "1|1";;
			*"pg_restore -l") cat >/dev/null; echo ";"; echo "; Archive created at $(LC_ALL=C date -u -d "${MADE:-1 hour ago}" '+%F %T UTC')";; *pg_restore*) cat >/dev/null;; *" df "*) ` + df + `;; esac`,
		"curl":    `case "$*" in */readyz*) echo ready;; *"-D - "*) case "$*" in *--suppress-connect-headers*) ;; *) printf 'HTTP/1.1 200 Connection established\r\nDate: Fri, 01 Jan 2021 00:00:00 GMT\r\n\r\n';; esac; printf 'HTTP/2 200\r\n%s: %s\r\n%s\r\n\r\n' "${DATE:-date}" "$(LC_ALL=C date -u -d "${CLOCK:-now}" '+%a, %d %b %Y %T GMT')" "$AGE";; esac`,
		"openssl": `case "$1" in x509) echo "notAfter=$(LC_ALL=C date -u -d '+60 days +12 hours' '+%b %e %T %Y GMT')";; esac`,
		"git":     `case "$1" in ls-remote) printf 'aaa111\trefs/tags/v0.2.0\nabc1234def567890\trefs/tags/v0.2.0^{}\nccc333\trefs/tags/v0.1.0\n';; rev-parse) echo abc1234def567890;; merge-base) exit 1;; esac`,
		"df":      df,
		"timeout": `[ "$1 $2" = "-k 5" ] || exit 1; shift 3; LIMIT=yes exec "$@"`,
	} {
		if d, there := more[name]; there {
			does = d + "\n" + does
		}
		s.write(t, "bin/"+name, "#!/bin/sh\necho \"${LIMIT:-no limit:} "+name+" $*\" >> \"$ASKED\"\n"+does)
	}
	if change != nil {
		change(s)
	}
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(s.dir, "healthy.sh"))
	cmd.Dir = t.TempDir()
	list := filepath.Join(cmd.Dir, "asked")
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"), "ASKED="+list)
	if s.more != "" {
		cmd.Env = append(cmd.Env, s.more)
	}
	s.write(t, "input", "a list that the monitoring still needs")
	input, inErr := os.Open(filepath.Join(s.dir, "input"))
	if inErr != nil {
		t.Fatal(inErr)
	}
	defer func() { _ = input.Close() }()
	cmd.Stdin = input
	b, err := cmd.CombinedOutput()
	if at, _ := input.Seek(0, io.SeekCurrent); at != 0 {
		t.Errorf("it read %d bytes that were for whoever called it", at)
	}
	if strings.Contains(string(b), secret) {
		t.Errorf("the client secret is on the screen: %s", b)
	}
	all, _ := os.ReadFile(list)
	for line := range strings.Lines(string(all)) {
		onlyLooks(t, strings.TrimSpace(line))
	}
	return err == nil, string(b)
}

// secretEnds writes a last day of the client secret into .env, and lastDay the one in some days.
func secretEnds(day string) func(*server) {
	return func(s *server) {
		f, err := os.OpenFile(filepath.Join(s.dir, ".env"), os.O_APPEND|os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteString("BESFORT_ENTRA_SECRET_ENDS='" + day + "'\n")
			_ = f.Close()
		}
		if err != nil {
			panic(err)
		}
	}
}

func lastDay(in int) func(*server) {
	return secretEnds(time.Now().AddDate(0, 0, in).Format(time.DateOnly))
}

// onlyLooks fails when a command could change something, or could wait forever.
func onlyLooks(t *testing.T, line string) {
	t.Helper()
	limit, command, _ := strings.Cut(strings.TrimPrefix(line, "no limit: "), " ")
	if strings.HasPrefix(line, "no limit: ") {
		limit, command = "", strings.TrimPrefix(line, "no limit: ")
	}
	name, args, _ := strings.Cut(command, " ")
	switch name {
	case "docker":
		if !slices.Contains([]string{"version", "compose ps -q", "compose exec -T app /besfort-server version", "compose exec -T db df -Pk /var/lib/postgresql",
			"compose exec -T db pg_restore -l", "compose exec -T db pg_restore -f /dev/null"}, args) &&
			!strings.HasPrefix(args, "compose ps -a --format ") && !strings.HasPrefix(args, "compose exec -T db psql -U postgres -qAtX besfort -c SELECT ") {
			t.Errorf("it runs docker %s", args)
		}
	case "git":
		if args == "rev-parse HEAD" || args == "rev-parse --git-path besfort-update" || args == "rev-parse --is-shallow-repository" || strings.HasPrefix(args, "merge-base --is-ancestor ") {
			return // reads only what is here
		}
		if args != "ls-remote --tags origin v*" {
			t.Errorf("it runs git %s", args)
		}
	case "curl":
		if !strings.Contains(args, "--max-time 10 ") {
			t.Errorf("without a limit: curl %s", args)
		}
		return
	case "openssl":
		if strings.HasPrefix(args, "x509 ") {
			return // reads what the other one said
		}
	case "timeout":
		return
	}
	if limit == "" {
		t.Errorf("without a limit: %s", command)
	}
}

// refused gives a curl that is the real one, with a proxy that lets nobody through.
func refused(t *testing.T, code int) string {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
	t.Cleanup(proxy.Close)
	return `case "$*" in *microsoftonline*) https_proxy=` + proxy.URL + ` no_proxy= exec ` + curl + ` "$@";; esac`
}

func TestHealthyWhenAllIsWell(t *testing.T) {
	t.Parallel()
	ok, out := healthy(t, nil, nil)
	if !ok || strings.Contains(out, "look at") {
		t.Fatal(out)
	}
	for _, want := range []string{
		"Version v0.2.0 runs. It is the newest.", "All three parts are running", "The address answers", "good for 60 more days",
		"40 GB of disk space are free in this folder", "40 GB of disk space are free for the database", "The database has 12 MB", "besfort-2027-01-15-1830.dump, was made in the last 24 hours and can be read",
		"The relay is connected", "The sign-in service of Microsoft answers", "The clock of this server is right", "All is well.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

func TestHealthySaysWhatIsWrong(t *testing.T) {
	t.Parallel()
	env := func(text string) func(*server) {
		return func(s *server) { s.write(t, ".env", "BESFORT_ADDRESS='besfort.example.com'\n"+text) }
	}
	docker := func(part, does string) map[string]string {
		return map[string]string{"docker": `case "$*" in ` + part + `) ` + does + `; exit;; esac`}
	}
	tags := func(list ...string) string {
		return `[ "$1" != ls-remote ] || { echo "` + strings.ReplaceAll(strings.Join(list, "\n"), " ", " refs/tags/") + `"; exit; }
`
	}
	made := func(ago string) map[string]string { return map[string]string{"docker": `MADE="` + ago + `"`} }
	ends := func(in string) map[string]string {
		return map[string]string{"openssl": `[ "$1" != x509 ] || { echo "notAfter=$(LC_ALL=C date -u -d '` + in + `' '+%b %e %T %Y GMT')"; exit; }`}
	}
	for name, c := range map[string]struct {
		more   map[string]string
		change func(*server)
		want   string
		fine   bool // it says so, but nothing is wrong
	}{
		"the secret has long":                          {change: lastDay(31), want: "The client secret for Microsoft is good for 31 more days", fine: true},
		"the secret ends soon":                         {change: lastDay(30), want: "The client secret for Microsoft ends on 20"},
		"the last day of it":                           {change: lastDay(0), want: "The client secret for Microsoft ends on 20"},
		"the secret is over":                           {change: lastDay(-1), want: "The client secret for Microsoft ended on 20"},
		"no midnight on that day":                      {change: func(s *server) { secretEnds("2098-03-30")(s); s.more = "TZ=Asia/Beirut" }, want: "The client secret for Microsoft is good for ", fine: true},
		"nobody wrote the day":                         {want: "With its last day behind BESFORT_ENTRA_SECRET_ENDS in .env", fine: true},
		"the day is no day":                            {change: secretEnds("24.12.2028"), want: "BESFORT_ENTRA_SECRET_ENDS in .env is no day"},
		"a day that there is not":                      {change: secretEnds("2028-02-30"), want: "BESFORT_ENTRA_SECRET_ENDS in .env is no day"},
		"a newer version":                              {more: map[string]string{"git": tags("abc1234def567890 v0.9.0", "def5678 v0.10.0", "eee v0.11.0-rc1", "fff vnext")}, want: "Version v0.9.0 runs. There is a newer one, v0.10.0: ./update.sh shows", fine: true},
		"older than a release":                         {more: map[string]string{"git": tags("def5678 v0.1.0")}, want: "Version abc1234def56 runs. There is a newer one, v0.1.0: ./update.sh shows", fine: true},
		"after a release":                              {more: map[string]string{"git": tags("def5678 v0.1.0") + `[ "$1 $3 $4" != "merge-base def5678 abc1234def567890" ] || exit 0`}, want: "Version abc1234def56 runs. It is a little newer than the newest release, v0.1.0.", fine: true},
		"a part of the history":                        {more: map[string]string{"git": `[ "$2" != --is-shallow-repository ] || { echo true; exit; }; ` + tags("def5678 v0.1.0")}, want: `nobody can say whether v0.1.0 is newer. "git fetch --unshallow" gets it.`, fine: true},
		"no release":                                   {more: map[string]string{"git": tags()}, want: "There is no release yet where this folder comes from.", fine: true},
		"no answer from GitHub":                        {more: map[string]string{"git": `[ "$1" != ls-remote ] || exit 128`}, want: "GitHub did not say"},
		"the app is down":                              {more: map[string]string{"docker": `case "$*" in *"ps -a"*" app") echo "exited "; exit;; esac`}, want: `"app" is exited. "docker compose logs --tail 50 app roles migrate"`},
		"no database":                                  {more: map[string]string{"docker": `case "$*" in *"ps -a"*" db") exit;; *exec*) exit 1;; esac`}, want: `"db" is not there`},
		"a sick database":                              {more: map[string]string{"docker": `case "$*" in *"ps -a"*" db") echo "running unhealthy"; exit;; esac`}, want: `"db" is running unhealthy`},
		"a stopped database that Docker calls running": {more: map[string]string{"docker": `case "$*" in *"ps -a"*" db") echo "running "; exit;; esac`}, want: `Try "docker compose restart db"`},
		"just started":                                 {more: map[string]string{"docker": `case "$*" in *"ps -a"*" db") echo "running starting"; exit;; esac`}, want: `"db" is still starting`},
		"without the database":                         {more: map[string]string{"docker": `case "$*" in *exec*) exit 1;; esac`}, want: "nobody can say whether the newest backup"},
		"another backup": {change: func(s *server) {
			_ = os.WriteFile(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump"), []byte("b backup"), 0o600)
		}, want: "is not what it was"},
		"no checksum": {change: func(s *server) { _ = os.Remove(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump.sha256")) }, want: "its checksum is missing"},
		"a renamed backup": {change: func(s *server) {
			_ = os.Rename(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump"), filepath.Join(s.dir, "besfort-before.dump"))
			_ = os.Rename(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump.sha256"), filepath.Join(s.dir, "besfort-before.dump.sha256"))
		}, want: "besfort-before.dump, was made in the last 24 hours and can be read", fine: true},
		"another answer":                           {more: map[string]string{"curl": `case "$*" in */readyz*) echo "database not reachable"; exit;; esac`}, want: "does not answer as it should: database not reachable"},
		"no certificate":                           {more: map[string]string{"openssl": "exit 1"}, want: "The certificate could not be looked at"},
		"an old certificate":                       {more: ends("+5 days +12 hours"), want: "ends in 5 days"},
		"a certificate that the page names too":    {more: ends("+14 days +12 hours"), want: "ends in 14 days and should have been renewed by now"},
		"a full disk":                              {more: map[string]string{"df": `printf 'Filesystem\nx 52428800 1 1048576 98%% /\n'; exit`}, want: "Only 1 GB of disk space are free in this folder (98% are used)"},
		"a broken backup":                          {more: map[string]string{"docker": `case "$*" in *pg_restore*) exit 139;; esac`}, want: "can't be read to the end"},
		"an old backup":                            {more: made("9 days ago 1 hour ago"), want: "was made 9 days ago."},
		"no backup":                                {change: func(s *server) { _ = os.Remove(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump")) }, want: "There is no backup in this folder"},
		"the relay is away":                        {more: map[string]string{"docker": `case "$*" in *"FROM relays"*) echo "1|0"; exit;; esac`}, want: "The relay is not connected"},
		"no relay yet":                             {more: map[string]string{"docker": `case "$*" in *"FROM relays"*) echo "0|0"; exit;; esac`}, want: "No relay is set up yet", fine: true},
		"Microsoft has a bad day":                  {more: map[string]string{"curl": `case "$*" in *microsoftonline*) exit 22;; esac`}, want: "can be reached, but it answers with an error"},
		"no list of certificates":                  {more: map[string]string{"curl": `case "$*" in *microsoftonline*) exit 77;; esac`}, want: "can't read its own list of trusted certificates"},
		"a proxy says no":                          {more: map[string]string{"curl": refused(t, 403)}, want: "refuses the way to the sign-in service of Microsoft (answer 403). Allow login.microsoftonline.com there."},
		"a proxy wants a password":                 {more: map[string]string{"curl": refused(t, 407)}, want: "wants a user name and a password (answer 407)"},
		"a proxy with a login page":                {more: map[string]string{"curl": refused(t, 302)}, want: "refuses the way to the sign-in service of Microsoft (answer 302)"},
		"a proxy whose own way is down":            {more: map[string]string{"curl": refused(t, 503)}, want: "could not reach the sign-in service of Microsoft (answer 503)"},
		"no way to Microsoft":                      {more: map[string]string{"curl": `case "$*" in *microsoftonline*) exit 28;; esac`}, want: "Microsoft does not answer from this server"},
		"an older app runs":                        {more: docker(`*" version"`, "echo 0123456789ab"), want: "Version 0123456789ab runs, but the files in this folder are abc1234def56"},
		"an update that stopped":                   {more: map[string]string{"git": `case "$*" in *besfort-update) echo besfort-update; exit;; esac`}, change: func(s *server) { s.write(t, "besfort-update", "") }, want: "the last update did not come to its end"},
		"back on purpose after a stop":             {more: map[string]string{"git": `case "$*" in *besfort-update) echo besfort-update; exit;; ls-remote*) echo "def5678 refs/tags/v0.3.0"; exit;; esac`}, change: func(s *server) { s.write(t, "besfort-update", "abc1234def567890\ndef5678\n\n") }, want: "There is a newer one", fine: true},
		"an app without a version":                 {more: docker(`*" version"`, "echo dev"), want: "The app does not know its version"},
		"an app that does not answer":              {more: docker(`*"server version"`, "exit 1"), want: "The app does not say which version it is"},
		"a folder of another account":              {more: map[string]string{"git": "exit 128"}, want: "Git can't read which version is in this folder"},
		"a Docker that stops answering":            {more: docker(`*"ps -a"*" db"`, "exit 124"), want: `Docker did not say how "db" is.`},
		"no web server":                            {more: docker(`*"ps -a"*" web"`, `echo "exited "`), want: `"web" is exited. "docker compose logs --tail 50 web"`},
		"a clock that is weeks off":                {more: map[string]string{"curl": `case "$*" in *microsoftonline*) exit 60;; esac`}, want: "Is its clock far off? \"timedatectl\" shows it."},
		"nobody answers":                           {more: map[string]string{"curl": `case "$*" in */readyz*) exit 28;; esac`}, want: "as it should: no answer"},
		"an ended certificate":                     {more: ends("2026-01-02 12:00"), want: "The certificate ended on 2026-01-02"},
		"a strange date":                           {more: map[string]string{"openssl": `[ "$1" != x509 ] || { echo "notAfter=soon"; exit; }`}, want: "The certificate could not be looked at"},
		"a full disk of Docker":                    {more: docker(`*" df "*`, `printf 'Filesystem\nx 52428800 1 1048576 98%% /\n'`), want: "Only 1 GB of disk space are free for the database"},
		"no size of a disk":                        {more: map[string]string{"df": "exit 1"}, want: "in this folder could not be measured"},
		"a df that says something else":            {more: map[string]string{"df": `printf 'one\ntwo words here and more\n'; exit`}, want: "in this folder could not be measured"},
		"a backup copied today":                    {more: made("400 days ago"), want: "was made 400 days ago"},
		"a backup without a date":                  {more: docker(`*"pg_restore -l"`, "cat >/dev/null"), want: "does not say when it was made"},
		"a backup that takes too long":             {more: docker(`*"pg_restore -f"*`, "cat >/dev/null; exit 124"), want: "takes longer than 5 minutes"},
		"some relays are away":                     {more: docker(`*"FROM relays"*`, `echo "3|2"`), want: "Only 2 of 3 relays are connected"},
		"several relays":                           {more: docker(`*"FROM relays"*`, `echo "3|3"`), want: "All 3 relays are connected", fine: true},
		"the relays are not known":                 {more: docker(`*"FROM relays"*`, "exit 1"), want: "did not say whether a relay is connected"},
		"the ID in double quotes":                  {change: env(`BESFORT_ENTRA_CLIENT_ID="` + client + `" # ours` + "\n"), more: map[string]string{"curl": `case "$*" in *microsoftonline*) exit 28;; esac`}, want: "Microsoft does not answer"},
		"the ID without quotes":                    {change: env("BESFORT_ENTRA_CLIENT_ID=" + client + "\n"), more: map[string]string{"curl": `case "$*" in *microsoftonline*) exit 28;; esac`}, want: "Microsoft does not answer"},
		"the address in double quotes":             {change: env(`BESFORT_ADDRESS="besfort.example.org" # new` + "\nBESFORT_ENTRA_CLIENT_ID='" + client + "'\n"), want: "Besfort at https://besfort.example.org\n", fine: true},
		"a clock 3 hours ahead":                    {more: map[string]string{"curl": "CLOCK='3 hours ago'"}, want: "is 180 minutes ahead. Sign-in can fail"},
		"a clock 10 minutes behind":                {more: map[string]string{"curl": "CLOCK='10 minutes 40 seconds'"}, want: "is 10 minutes behind"},
		"a clock 9 minutes ahead":                  {more: map[string]string{"curl": "CLOCK='9 minutes ago'"}, want: "The clock of this server is right", fine: true},
		"an old answer from a cache":               {more: map[string]string{"curl": "CLOCK='2 hours ago' DATE=Date AGE='age: 7200'"}, want: "The clock of this server is right", fine: true},
		"an answer without a time":                 {more: map[string]string{"curl": "DATE=x-date"}, want: "so the clock of this server was not checked"},
		"a backup from days still to come":         {more: made("2 days"), want: "and that is still to come. The clock was wrong then, or is wrong now"},
		"no way to Google":                         {change: env("BESFORT_GOOGLE_CLIENT_ID='x.apps.googleusercontent.com'\n"), more: map[string]string{"curl": `case "$*" in *accounts.google*) exit 28;; esac`}, want: "Google does not answer"},
		"only Google":                              {change: env("BESFORT_GOOGLE_CLIENT_ID='x.apps.googleusercontent.com'\n"), want: "The sign-in service of Google answers", fine: true},
		"no sign-in service":                       {change: env("BESFORT_ENTRA_CLIENT_ID=''\n"), want: "so the sign-in was not checked"},
		"a new setting is missing":                 {more: docker(`"compose ps -q"`, "exit 1"), want: "Docker runs, but Compose stops at the settings"},
		"an old certificate of another web server": {more: ends("+5 days +12 hours"), change: env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_FILE='compose.yaml:compose.behind.yaml'\n"), want: "Your own web server has it: renew it there"},
		"another web server without a certificate": {more: map[string]string{"openssl": "exit 1"}, change: env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_FILE='compose.yaml:compose.behind.yaml'\n"), want: "Your own web server has it: look there"},
		"a good certificate of another web server": {change: env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_FILE='compose.yaml:compose.behind.yaml'\n"), want: "Your own web server has to renew it", fine: true},
		"every night, and one of today":            {change: env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_PROFILES='backup'\n"), want: "All four parts are running", fine: true},
		"every night, but not for 2 days":          {change: env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_PROFILES='backup'\n"), more: made("2 days ago 1 hour ago"), want: "was made 2 days ago, although one should come every night"},
		"every night, and it stopped":              {change: env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_PROFILES='backup'\n"), more: docker(`*"ps -a"*" backup"`, `echo "exited "`), want: `"backup" is exited. "docker compose logs --tail 50 backup"`},
		"every night, and none yet": {change: func(s *server) {
			env("BESFORT_ENTRA_CLIENT_ID='" + client + "'\nCOMPOSE_PROFILES='backup'\n")(s)
			_ = os.Remove(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump"))
		}, want: "There is no backup yet, although one should come every night"},
		"one in the folder of every night": {change: func(s *server) {
			_ = os.Mkdir(filepath.Join(s.dir, "backups"), 0o700)
			for _, end := range []string{"", ".sha256"} {
				_ = os.Rename(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump"+end), filepath.Join(s.dir, "backups/besfort-nightly-2027-01-15.dump"+end))
			}
		}, want: "The newest backup, backups/besfort-nightly-2027-01-15.dump, was made in the last 24 hours and can be read.", fine: true},
		"that folder is a link to another disk": {change: func(s *server) {
			disk := t.TempDir()
			_ = os.Symlink(disk, filepath.Join(s.dir, "backups"))
			for _, end := range []string{"", ".sha256"} {
				_ = os.Rename(filepath.Join(s.dir, "besfort-2027-01-15-1830.dump"+end), filepath.Join(disk, "besfort-nightly-2027-01-15.dump"+end))
			}
		}, want: "The newest backup, backups/besfort-nightly-2027-01-15.dump, was made in the last 24 hours and can be read.", fine: true},
		"no setup yet": {change: func(s *server) { _ = os.Remove(filepath.Join(s.dir, ".env")) }, want: "Run ./setup.sh first"},
		"no Docker":    {more: map[string]string{"docker": "exit 1"}, want: "Docker does not answer"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ok, out := healthy(t, c.more, c.change)
			if ok != c.fine || !strings.Contains(out, c.want) || c.fine != strings.Contains(out, "All is well.") {
				t.Errorf("ended well: %v\n%s", ok, out)
			}
		})
	}
}

// It asks for connections only a running relay keeps: one that was seen in the last 90 seconds.
func TestHealthyAsksForRunningRelays(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("healthy.sh")
	if err != nil || !strings.Contains(string(script), "connection IS NOT NULL AND last_seen_at > now() - interval '90 seconds'") {
		t.Error("a relay counts as connected without having been seen", err)
	}
}

// What this account can't read is not called broken.
func TestHealthySaysWhatItCannotRead(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	for name, want := range map[string]string{".env": "This account can't read", "besfort-2027-01-15-1830.dump": "This account can't read the newest backup", "besfort-2027-01-15-1830.dump.sha256": "or its checksum", "backups": "This account can't look into the folder \"backups\""} {
		if ok, out := healthy(t, nil, func(s *server) {
			_ = os.Mkdir(filepath.Join(s.dir, "backups"), 0o700)
			_ = os.Chmod(filepath.Join(s.dir, name), 0)
		}); ok || !strings.Contains(out, want) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// The build of the image has no Git, so a script reads the version from Git's files.
func TestVersion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	version := func() string {
		out, err := exec.CommandContext(t.Context(), "sh", "../scripts/version.sh", dir).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	git := func(args ...string) string {
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=A", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_DEFAULT_REF_FORMAT=files")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if v := version(); v != "dev" {
		t.Errorf("without Git: %q", v)
	}
	git("init", "-q", "-b", "main")
	if v := version(); v != "dev" {
		t.Errorf("without a commit: %q", v)
	}
	for _, step := range [][]string{{"commit", "-q", "--allow-empty", "-m", "one"}, {"pack-refs", "--all"}, {"commit", "-q", "--allow-empty", "-m", "two"}, {"checkout", "-q", "--detach", "HEAD~1"}, {"checkout", "-q", "-b", "a/b"}} {
		git(step...)
		if v, want := version(), git("rev-parse", "HEAD")[:12]; v != want {
			t.Errorf("after git %v: %q, not %q", step, v, want)
		}
	}
}
