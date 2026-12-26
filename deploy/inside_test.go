package deploy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	insideName = "besfort.corp.example.com"
	insideIP   = "192.168.1.20"
)

// insideServer has a private address, one of Docker, and a name in the DNS of its own network.
func insideServer(t *testing.T) *server {
	s := newServer(t)
	s.dns = insideIP + " STREAM x"
	s.addresses = "2: eth0 inet " + insideIP + "/24 scope global eth0\n3: docker0 inet 172.17.0.1/16 scope global docker0"
	return s
}

func inside(address string) string {
	return "network\n" + strings.TrimPrefix(answers(address, tenant, client, secret), "internet\n")
}

func (s *server) run(t *testing.T, command string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", "-c", command)
	cmd.Dir = s.dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v %s", command, err, out)
	}
	return string(out)
}

// daysAgo lets certificate.sh make a certificate as if it was that many days ago.
func (s *server) daysAgo(t *testing.T, days int) {
	t.Helper()
	date, err := exec.LookPath("date")
	if err != nil {
		t.Fatal(err)
	}
	s.write(t, "bin/date", fmt.Sprintf("#!/bin/bash\ncase \"$*\" in \"-u -d \"*\" days +\"*) exec %[1]s -u -d \"$((${3%% days} - %[2]d)) days\" \"$4\" ;; esac\nexec %[1]s \"$@\"\n", date, days))
}

// Somebody can have a Compose file of their own, in every form that Compose reads.
func TestSetupInsideKeepsAnOwnComposeFile(t *testing.T) {
	t.Parallel()
	s := insideServer(t)
	if ok, out := s.setup(t, inside(insideName)); !ok {
		t.Fatal(out)
	}
	ours := s.env(t)
	for _, form := range []string{"COMPOSE_FILE='%s'", "export COMPOSE_FILE='%s'", "COMPOSE_FILE: %s # mine"} {
		with := func(files string) string {
			return strings.Replace(ours, "COMPOSE_FILE='compose.yaml:compose.inside.yaml'", strings.Replace(form, "%s", files, 1), 1)
		}
		env := with("compose.yaml:mine.yaml")
		s.write(t, ".env", env)
		if ok, out := s.setup(t, "", "--inside"); ok || !strings.Contains(out, "Add :compose.inside.yaml at its end") || s.env(t) != env {
			t.Errorf("%s: %s", form, out)
		}
		env = with("compose.yaml:mine.yaml:compose.inside.yaml")
		s.write(t, ".env", env)
		if ok, out := s.setup(t, ""); !ok || !strings.Contains(out, "Everything is ready") || s.env(t) != env {
			t.Errorf("%s with both files: %s", form, out)
		}
		if ok, out := s.setup(t, "", "--behind"); ok || !strings.Contains(out, "Besfort can't have the certificate itself and stand behind") || s.env(t) != env {
			t.Errorf("%s, behind another web server too: %s", form, out)
		}
	}
}

// Only the own network reaches the server: by a name and by an IP address, with a certificate that is good for nothing else.
func TestSetupInsideTheOwnNetwork(t *testing.T) {
	t.Parallel()
	for address, others := range map[string][]string{
		insideName: {insideIP, "other.example.net", "192.168.1.21", "corp.example.com"},
		insideIP:   {insideName, "other.example.net", "192.168.1.21", "nothing.invalid"},
	} {
		s := insideServer(t)
		ok, out := s.setup(t, inside(address))
		if !ok || !strings.Contains(out, "Made a certificate for "+address) || !strings.Contains(out, "has to trust the file authority.pem") || !strings.Contains(out, "Everything is ready") {
			t.Fatal(out)
		}
		s.containersCanRead(t, "a setup for the own network")
		env := s.env(t)
		if !strings.Contains(env, "\nCOMPOSE_FILE='compose.yaml:compose.inside.yaml'\n") || !strings.Contains(env, fmt.Sprintf("\nBESFORT_WEB_USER='%d:%d'\n", os.Getuid(), os.Getgid())) || !regexp.MustCompile(`\nBESFORT_CERTIFICATE='[0-9a-f]{16}'\n$`).MatchString(env) {
			t.Errorf("the settings for %s: %s", address, env)
		}
		files := strings.Fields(s.run(t, "cd certificate; find . -type f -printf '%P:%m\n' | sort"))
		if got := strings.Join(files, " "); got != "authority.pem:644 later/1.pem:600 later/2.pem:600 later/3.pem:600 later/4.pem:600 later/5.pem:600 server.key:600 server.pem:600" {
			t.Errorf("the folder has %s", got)
		}
		if strings.Contains(s.run(t, "grep -rl 'PRIVATE KEY' . "), "authority") {
			t.Error("the key of the authority is still there")
		}

		// The same check that a relay does.
		pem, err := os.ReadFile(filepath.Join(s.dir, "certificate/authority.pem"))
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			t.Fatal("authority.pem is no certificate")
		}
		pair, err := tls.LoadX509KeyPair(filepath.Join(s.dir, "certificate/server.pem"), filepath.Join(s.dir, "certificate/server.key"))
		if err != nil {
			t.Fatal(err)
		}
		leaf := pair.Leaf
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: address}); err != nil {
			t.Errorf("%s is not trusted: %v", address, err)
		}
		if days := leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24; days > 825 {
			t.Errorf("good for %v days, and Apple takes 825 at most", days)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: address}); err == nil {
			t.Error("it is trusted without the authority")
		}
		for _, other := range others {
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: other}); err == nil {
				t.Errorf("the certificate for %s is good for %s too", address, other)
			}
		}
		root, err := x509.ParseCertificate(mustDecode(t, pem))
		if err != nil {
			t.Fatal(err)
		}
		// Both kinds have a limit. A kind without one would be free for every name of that kind.
		if len(root.PermittedDNSDomains) != 1 || len(root.PermittedIPRanges) != 1 || !root.PermittedDNSDomainsCritical || !root.MaxPathLenZero || root.KeyUsage != x509.KeyUsageCertSign || !slices.Equal(root.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Errorf("the authority may sign for %v and %v, and for %v", root.PermittedDNSDomains, root.PermittedIPRanges, root.ExtKeyUsage)
		}
		if ones, bits := root.PermittedIPRanges[0].Mask.Size(); ones != 32 || bits != 32 {
			t.Errorf("the authority may sign for a whole network: %v", root.PermittedIPRanges)
		}
		if ip := net.ParseIP(address); ip != nil && !root.PermittedIPRanges[0].IP.Equal(ip) || ip == nil && root.PermittedDNSDomains[0] != address {
			t.Errorf("the authority is for %v and %v, not for %s", root.PermittedDNSDomains, root.PermittedIPRanges, address)
		}

		before := s.run(t, "cat certificate/*.*")
		if ok, out := s.setup(t, ""); !ok || s.env(t) != env || s.run(t, "cat certificate/*.*") != before || strings.Contains(out, "Made") {
			t.Errorf("a second run changes something: %s", out)
		}
	}
}

func mustDecode(t *testing.T, text []byte) []byte {
	t.Helper()
	s := &server{dir: t.TempDir()}
	s.write(t, "in.pem", string(text))
	s.run(t, "openssl x509 -in in.pem -outform DER -out out.der")
	b, err := os.ReadFile(filepath.Join(s.dir, "out.der"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSetupAsksWhoCanReachTheServer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ answers, dns, want string }{
		"no answer":              {"\n" + good, "", `Type "internet" or "network"`},
		"something else":         {"yes\n" + good, "", `Type "internet" or "network"`},
		"a public address":       {inside("203.0.113.7"), "", "no address of a private network"},
		"no real address":        {inside("192.168.1.300"), "", "or only the IP address"},
		"an address with a port": {inside(insideIP + ":443"), "", "or only the IP address"},
		"a name with https":      {inside("https://" + insideName), "", "No https:// and no port"},
		"another address":        {inside("192.168.1.21"), "", "does not have the address 192.168.1.21. It has " + insideIP + ". "},
		"a name for another":     {inside(insideName), "192.168.1.21 STREAM x", "points to 192.168.1.21, and this server has " + insideIP + ". "},
		"a name without DNS":     {inside(insideName), " ", "in the DNS of your own network"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := insideServer(t)
			if c.dns != "" {
				s.dns = strings.TrimSpace(c.dns)
			}
			if ok, out := s.setup(t, c.answers); ok || !strings.Contains(out, c.want) {
				t.Errorf("want %q: %s", c.want, out)
			}
		})
	}
	// Behind NAT the server doesn't know the address, so somebody can say that it is right.
	s := insideServer(t)
	s.run(t, "git init -q .")
	if ok, out := s.setup(t, inside("192.168.1.21"), "--address-is-right"); !ok {
		t.Error(out)
	}
	s.hosts = "192.168.1.21 STREAM x" // getent says so for every address, without looking
	if ok, out := s.setup(t, ""); !ok || !strings.Contains(out, "You said that this is right") {
		t.Errorf("it asks again: %s", out)
	}
	s.run(t, "sed -i s/192.168.1.21/192.168.1.22/ .env; rm -r certificate")
	if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "does not have the address 192.168.1.22") {
		t.Errorf("the answer counts for another address: %s", out)
	}
	s = insideServer(t)
	if ok, out := s.setup(t, "", "--inside", "--behind"); ok || !strings.Contains(out, "Choose one") {
		t.Error(out)
	}
	// With the option there is no question, and a server that was open before changes over.
	s = insideServer(t)
	if ok, out := s.setup(t, strings.TrimPrefix(inside(insideName), "network\n"), "--inside"); !ok {
		t.Error(out)
	}
	s = insideServer(t)
	s.setup(t, good, "--address-is-right")
	if ok, out := s.setup(t, "", "--inside", "--address-is-right"); !ok || !strings.Contains(out, "Made a certificate for besfort.example.com") || !strings.Contains(s.env(t), "compose.inside.yaml") {
		t.Error(out)
	}
}

// Somebody moves Besfort to another server and forgets the folder with the certificate. Then no computer trusts the new one.
func TestANewServerWithoutTheCertificateOfTheOldOne(t *testing.T) {
	t.Parallel()
	const moved = "Did Besfort move here from another server, and nobody stole the old certificate?"
	old := insideServer(t)
	if ok, out := old.setup(t, inside(insideName)); !ok || strings.Contains(out, moved) {
		t.Fatal(out)
	}
	s := insideServer(t)
	s.write(t, ".env", old.env(t))
	if ok, out := s.setup(t, ""); !ok || !strings.Contains(out, "Made a certificate") || !strings.Contains(out, moved) {
		t.Errorf("it does not say that something is missing: %s", out)
	}
	s.run(t, "rm -r certificate; cp -r "+old.dir+"/certificate .")
	if ok, out := s.setup(t, ""); !ok || strings.Contains(out, "Made") || s.env(t) != old.env(t) {
		t.Errorf("with the old folder it is not as before: %s", out)
	}
}

// With both files, the web server would not open port 443 and Besfort would not work.
func TestInsideOrBehind(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"behind", "inside"} {
		s := insideServer(t)
		s.dns = insideIP + " STREAM x"
		if ok, out := s.setup(t, strings.TrimPrefix(inside(insideName), "network\n"), "--"+first, "--address-is-right"); !ok {
			t.Fatal(out)
		}
		env, second := s.env(t), map[string]string{"behind": "inside", "inside": "behind"}[first]
		if ok, out := s.setup(t, "", "--"+second); ok || !strings.Contains(out, "Nothing was changed") || s.env(t) != env {
			t.Errorf("--%s after --%s: %s", second, first, out)
		}
		s.run(t, "sed -i s/compose."+first+"/compose."+second+"/ .env")
		if ok, out := s.setup(t, "", "--address-is-right"); !ok || strings.Contains(s.env(t), "compose."+first) {
			t.Errorf("from %s to %s, as it says: %s", first, second, out)
		}
		s.run(t, "sed -i s/compose."+second+".yaml/compose.inside.yaml:compose.behind.yaml/ .env")
		if ok, out := s.setup(t, ""); ok || !strings.Contains(out, "Nothing was changed") {
			t.Errorf("both by hand: %s", out)
		}
	}
	s := insideServer(t)
	s.ports = "443"
	if ok, out := s.setup(t, inside(insideName)); ok || strings.Contains(out, "./setup.sh --behind") || !strings.Contains(out, "compose.behind.yaml instead of compose.inside.yaml") {
		t.Errorf("a port in use: %s", out)
	}
}

// Whatever goes wrong, no key of an authority stays, and no certificate that is cut.
func TestACertificateThatCannotBeMade(t *testing.T) {
	t.Parallel()
	real, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("needs openssl")
	}
	// Of the certificates of an authority, the fourth one goes wrong.
	fourth := func(s *server, does string) {
		s.write(t, "bin/openssl", `#!/bin/bash
if [ "$1" = ca ]; then
  echo x >>count
  if [ "$(wc -l <count)" = 4 ]; then `+does+`; fi
fi
exec `+real+` "$@"`)
	}
	nothing := func(name string, s *server) {
		if left := s.run(t, "find . -name 'certificate*' -type d"); left != "" {
			t.Errorf("%s: this stays: %s", name, left)
		}
	}
	for name, does := range map[string]string{
		"openssl fails":    "exit 1",
		"the disk is full": `for last; do :; done; : >"$last"; exit 0`,
	} {
		s := insideServer(t)
		fourth(s, does)
		if ok, out := s.setup(t, inside(insideName)); ok || strings.Contains(out, "Made a certificate") {
			t.Errorf("%s: %s", name, out)
		}
		nothing(name, s)
	}
	// The terminal is closed, somebody presses Ctrl+C, or the server shuts down. The whole group of programs gets that.
	for _, signal := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM} {
		s := insideServer(t)
		fourth(s, "touch now; exec sleep 60")
		cmd := exec.CommandContext(t.Context(), "bash", "certificate.sh", insideName)
		cmd.Dir, cmd.Env = s.dir, append(os.Environ(), "PATH="+filepath.Join(s.dir, "bin")+":"+os.Getenv("PATH"))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(s.dir, "now")); err == nil || time.Now().After(end) {
				break
			}
		}
		if s.run(t, "ls certificate.new/work/authority.key") == "" {
			t.Error("there is no key yet, so this shows nothing")
		}
		if err := syscall.Kill(-cmd.Process.Pid, signal); err != nil {
			t.Fatal(err)
		}
		if cmd.Wait() == nil {
			t.Errorf("%v does not stop it", signal)
		}
		nothing(signal.String(), s)
	}
	// One that was killed could not take it away itself. The next run does, before it makes a certificate, and also when
	// it has nothing to make.
	s := insideServer(t)
	for _, answers := range []string{inside(insideName), ""} {
		s.write(t, "certificate.new/work/authority.key", "x")
		if ok, out := s.setup(t, answers); !ok || s.run(t, "ls certificate/authority.pem; ls -d certificate.new 2>/dev/null || true") != "certificate/authority.pem\n" {
			t.Errorf("after one that was killed: %s", out)
		}
	}
}

// The next certificate comes in time, and the authority that everybody trusts stays.
func TestTheNextCertificateComesByItself(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ago, now int // how old the authority is in days, and which of the five is right then
		says     string
		ok       bool
	}{
		{0, 1, "", true},
		{690, 1, "", true},
		{710, 2, "Took the next certificate", true},
		{2790, 4, "Took the next certificate", true},
		{2810, 5, "Took the next certificate", true},
		{3540, 5, "The last certificate of this authority ends on", true},
		{3630, 5, "The last certificate of this authority ends on", false},
	} {
		s := insideServer(t)
		s.daysAgo(t, c.ago)
		s.setup(t, inside(insideName)) // it takes the right one at once, so put the first one back
		s.run(t, "cp certificate/later/1.pem certificate/server.pem; rm bin/date")
		authority := s.run(t, "cat certificate/authority.pem")
		if c.now != 3 { // one that can't be read is left out
			s.write(t, "certificate/later/3.pem", "no certificate")
		}
		ok, out := s.setup(t, "")
		if ok != c.ok || !strings.Contains(out, c.says) || c.says == "" && (strings.Contains(out, "Took") || strings.Contains(out, "last certificate")) {
			t.Errorf("after %d days: %v %s", c.ago, ok, out)
		}
		if s.run(t, fmt.Sprintf("cmp certificate/server.pem certificate/later/%d.pem || true", c.now)) != "" {
			t.Errorf("after %d days it is not number %d", c.ago, c.now)
		}
		if s.run(t, "cat certificate/authority.pem") != authority {
			t.Errorf("after %d days there is another authority", c.ago)
		}
		if ok && !strings.Contains(s.env(t), "BESFORT_CERTIFICATE='"+strings.TrimSpace(s.run(t, "sha256sum <certificate/server.pem | cut -c 1-16"))+"'") {
			t.Errorf("after %d days the web server doesn't start again", c.ago)
		}
		if strings.Count(s.env(t), "BESFORT_CERTIFICATE=") > 1 {
			t.Errorf("the setting stands there twice: %s", s.env(t))
		}
	}
}

// After a copy with sudo, the folder can belong to somebody else. It is not empty then, so nothing new gets made.
func TestACertificateFolderOfSomebodyElse(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root can read every folder")
	}
	s := insideServer(t)
	s.setup(t, inside(insideName))
	s.run(t, "chmod 000 certificate")
	ok, out := s.setup(t, "")
	s.run(t, "chmod 700 certificate")
	if ok || !strings.Contains(out, "can't read the folder") || strings.Contains(out, "Made a certificate") {
		t.Errorf("%v %s", ok, out)
	}
}

// Somebody has a certificate from the authority of the company.
func TestSetupWithACertificateOfTheCompany(t *testing.T) {
	t.Parallel()
	const make = `mkdir -p company certificate; cd company
		key="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
		openssl req -x509 $key -days 900 -subj "/CN=Company Root" -keyout root.key -out root.pem
		openssl req $key -subj "/CN=Company Issuing" -keyout issuing.key -out issuing.csr
		openssl x509 -req -in issuing.csr -CA root.pem -CAkey root.key -days 800 -extfile <(echo basicConstraints=critical,CA:TRUE) -out issuing.pem
		openssl req $key -subj "/CN=besfort" -keyout server.key -out server.csr
		sign() { openssl x509 -req -in server.csr -CA issuing.pem -CAkey issuing.key -days "$1" -extfile <(echo "$2") -out "$3"; }
		sign 90 "subjectAltName=DNS:` + insideName + `" good.pem; sign 90 "subjectAltName=DNS:other.example.net" other.pem; sign 0 "subjectAltName=DNS:` + insideName + `" over.pem
		sign 90 "subjectAltName=DNS:*.corp.example.com" star.pem; sign 90 "keyUsage=digitalSignature" none.pem; openssl req -newkey rsa:2048 -passout pass:x -subj /CN=x -keyout locked.key -out /dev/null
		cd ../certificate; cp ../company/server.key .; cp ../company/root.pem authority.pem; cat ../company/good.pem ../company/issuing.pem > server.pem`
	for name, c := range map[string]struct{ change, want string }{
		"all there":           {"", ""},
		"for all names below": {"cat ../company/star.pem ../company/issuing.pem > server.pem", ""},
		"a link outside":      {"mv server.key ..; ln -s ../server.key .", "is a link to a place outside"},
		"a link inside":       {"mv server.key the.key; ln -s the.key server.key", ""},
		"no key":              {"rm server.key", "there is no server.key"},
		"no certificate":      {"rm server.pem", "there is no server.pem"},
		"key of another":      {"cp ../company/root.key server.key", "server.key does not belong to server.pem"},
		"key with a password": {"cp ../company/locked.key server.key", "without a password"},
		"not PEM":             {"openssl x509 -in ../company/good.pem -outform DER -out server.pem", "is no certificate in the PEM format"},
		"for another name":    {"cat ../company/other.pem ../company/issuing.pem > server.pem", "is not for " + insideName + ". It is for: DNS:other.example.net"},
		"for no name":         {"cat ../company/none.pem ../company/issuing.pem > server.pem", "It is for: none"},
		"over":                {"cat ../company/over.pem ../company/issuing.pem > server.pem", "The certificate ended on"},
		"without the middle":  {"cp ../company/good.pem server.pem", "does not lead to an authority that this server knows"},
		"without the company": {"rm authority.pem", "does not lead to an authority that this server knows"},
	} {
		t.Run(name, func(t *testing.T) {
			s := insideServer(t)
			s.run(t, make+"\n"+c.change)
			s.run(t, "chmod 644 certificate/*")
			before := s.run(t, "cat certificate/*")
			ok, out := s.setup(t, inside(insideName))
			if ok != (c.want == "") || !strings.Contains(out, c.want) || strings.Contains(out, "Made a certificate") {
				t.Errorf("want %q: %s", c.want, out)
			}
			if ok && strings.TrimSpace(s.run(t, "stat -Lc %a certificate/server.key")) != "600" {
				t.Error("everybody on this server can read the key")
			}
			if s.run(t, "cat certificate/*") != before {
				t.Error("it changed the files of the company")
			}
		})
	}
}

// Nobody else gets asked for a certificate, and no sign-in code stands in the log.
func TestTheWebServerOfTheOwnNetwork(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile("Caddyfile.inside")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"auto_https disable_certs", "tls /certificate/server.pem /certificate/server.key", `request>uri regexp \?.* ?...`, "request>headers delete", "admin off", "default_sni {$BESFORT_ADDRESS}", "protocols h1 h2", "reverse_proxy app:8080"} {
		if !strings.Contains(string(text), "\t"+want+"\n") {
			t.Errorf("without %q", want)
		}
	}
}

// Without the setting, Compose would mount an empty folder and the web server would stop at once.
func TestComposeForTheOwnNetwork(t *testing.T) {
	t.Parallel()
	compose := exec.CommandContext(t.Context(), "docker", "compose", "version")
	if compose.Run() != nil {
		t.Skip("needs Docker with Compose")
	}
	s := insideServer(t)
	s.setup(t, inside(insideIP))
	for _, name := range []string{"compose.yaml", "compose.inside.yaml", "compose.behind.yaml"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		s.write(t, name, string(text))
	}
	web, got := s.run(t, "docker compose config web"), s.run(t, "docker compose config web app")
	// With the value of another certificate, Compose starts the web server again. Compose may put quotes around it.
	value := regexp.MustCompile(`BESFORT_CERTIFICATE='(\w+)'`).FindStringSubmatch(s.env(t))
	if value == nil || !strings.Contains(strings.ReplaceAll(web, `"`, ""), "BESFORT_CERTIFICATE: "+value[1]+"\n") {
		t.Errorf("a new certificate does not start the web server again, %q: %s", value, web)
	}
	for _, want := range []string{"/certificate", "Caddyfile.inside", "BESFORT_ONLY_INSIDE: \"yes\"", "BESFORT_STAGE: prod", "BESFORT_CERTIFICATE_FROM: web:443", "https://" + insideIP} {
		if !strings.Contains(got, want) {
			t.Errorf("Compose doesn't know %q", want)
		}
	}
	if !strings.Contains(web, fmt.Sprintf("user: \"%d:%d\"", os.Getuid(), os.Getgid())) && !strings.Contains(web, fmt.Sprintf("user: %d:%d", os.Getuid(), os.Getgid())) {
		t.Errorf("the web server runs as somebody who can't read the key, or as root: %s", web)
	}
	if behind := s.run(t, "docker compose -f compose.yaml -f compose.behind.yaml config app"); !strings.Contains(behind, "BESFORT_CERTIFICATE_FROM: \"\"") {
		t.Errorf("behind another web server, the app asks its own for a certificate: %s", behind)
	}
	if strings.Contains(web, "target: /data") || !strings.Contains(web, "- /data:") {
		t.Error("the web server keeps the volume for certificates of Let's Encrypt")
	}
}

// In a server only for the own network, healthy.sh asks with the authority of the server and knows both kinds of certificates.
func TestHealthyInsideTheOwnNetwork(t *testing.T) {
	t.Parallel()
	const asks = `case "$*" in *--cacert*) ;; */readyz*) echo "curl: (60) not trusted"; exit;; esac`
	ends := func(in string) string {
		return `case "$1" in x509) echo "notAfter=$(LC_ALL=C date -u -d '` + in + `' '+%b %e %T %Y GMT')"; exit;; esac`
	}
	for name, c := range map[string]struct {
		files []string
		in    string
		want  string
		fine  bool
	}{
		"our own":               {[]string{"authority.pem", "later/1.pem"}, "+400 days +12 hours", "good for 400 more days. An update takes the next one in time, and \"./setup.sh && docker compose up -d\" does it too", true},
		"our own, soon over":    {[]string{"authority.pem", "later/1.pem"}, "+99 days +12 hours", `ends in 99 days. "./setup.sh && docker compose up -d" takes the next one`, false},
		"of the company":        {[]string{"authority.pem"}, "+31 days +12 hours", "good for 31 more days. After that you need a new one", true},
		"changed to theirs":     {[]string{"authority.pem", "later/other.pem"}, "+60 days +12 hours", "good for 60 more days. After that you need a new one", true},
		"of the company, soon":  {[]string{"authority.pem"}, "+29 days +12 hours", `Put a new one into the folder "certificate"`, false},
		"nobody knows its root": {nil, "+31 days +12 hours", "The address does not answer as it should: curl: (60) not trusted", false},
	} {
		t.Run(name, func(t *testing.T) {
			ok, out := healthy(t, map[string]string{"curl": asks, "openssl": ends(c.in)}, func(s *server) {
				s.write(t, ".env", "BESFORT_ADDRESS='"+insideName+"'\nBESFORT_ENTRA_CLIENT_ID='"+client+"'\nCOMPOSE_FILE='compose.yaml:compose.inside.yaml'\n")
				for _, name := range append(c.files, "server.pem") {
					s.write(t, "certificate/"+name, "")
				}
				if slices.Contains(c.files, "later/other.pem") {
					s.write(t, "certificate/later/other.pem", "one of before")
				}
			})
			if ok != c.fine || !strings.Contains(out, c.want) || strings.Contains(out, "renews itself") {
				t.Errorf("want %q: %s", c.want, out)
			}
		})
	}
}
