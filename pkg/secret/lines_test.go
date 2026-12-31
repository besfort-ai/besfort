// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/pkg/secret"
)

// The secrets stand between « and ». In most lines they are ordinary words.
var marked = regexp.MustCompile(`«([^»]*)»`)

func TestMoreLines(t *testing.T) {
	lines := []string{
		// Other places for a key or a password.
		"ip ospf 1 authentication-key «corpnet»", "ospf authentication-key «corpnet»", "ospf message-digest-key 1 md5 «corpnet»",
		"area 1 virtual-link 10.0.0.1 message-digest-key 1 md5 «corpnet»", "area 1 virtual-link 10.0.0.1 authentication-key «corpnet»",
		"isis authentication key «corpnet»", "isis authentication key «corpnet» level-1", "area-password «corpnet» authenticate snp validate",
		"standby 1 authentication «corpnet»", "standby 1 authentication text «corpnet»", "standby 1 authentication md5 key-string «corpnet»", "standby 1 authentication md5 key-string 7 «corpnet»", "vrrp 1 authentication «corpnet»",
		"enable algorithm-type scrypt secret «corpnet»", "enable secret 0 «corpnet»", "enable password level 5 «corpnet»", "enable password level 5 0 «corpnet»", "enable secret «12345»", "enable password «1234»", "enable password level 5 «1234»", "enable secret «1.2.3»",
		"pre-shared-key local «corpnet»", "pre-shared-key remote 0 «corpnet»", "pre-shared-key hexadecimal «corpnet»", "pre-shared-secret «corpnet»",
		"set vpn ipsec site-to-site peer 10.0.0.1 authentication pre-shared-secret «corpnet»", "set security ike policy p pre-shared-key ascii-text «corpnet»",
		"radius-server host inside 10.0.0.1 key «corpnet»", "radius-server host 10.0.0.1 non-standard key «corpnet»", "radius-server host 10.0.0.1 key «corpnet» authentication accounting", "radius-server host 10.0.0.1 key «corpnet» accounting", "radius-server key «corpnet» dot1x",
		"radius-server key «dead:beef»", "ppp pap sent-username bob password «corpnet»", "ppp chap sent-username bob password 0 «corpnet»",
		"username bob view V password «corpnet»", "username bob password «corpnet» encrypted", "username bob password «corpnet» nt-encrypted", "username bob password «corpnet» mschap", "username bob password «corpnet» pbkdf2",
		"snmp-server community «corpnet» vrf mgmt", "snmp-server community «corpnet» operator", "snmp-server community «corpnet» manager", "snmp-server community «corpnet» unrestricted", "snmp-server community «corpnet» restricted", "snmp-server community «corpnet» MYLIST", "snmp-server community «corpnet» MYLIST\nhostname sw1", "snmp-server community «corpnet» MYLIST\r\nhostname sw1",
		"snmp-server community «corpnet» ro 10", "snmp-server community «corpnet» RW 10", "snmp-server community «corpnet» operator unrestricted", "snmp-server community «corpnet» manager restricted", "snmp-server community «corpnet» 10",
		"snmp-server host 10.0.0.1 «corpnet» critical", "snmp-server host 10.0.0.1 version 2c «corpnet» mac-notification", "snmp-server host fw1 community «corpnet» critical",
		"set snmp community «corpnet»", "set snmp community «corpnet» authorization read-only", "set snmp community «corpnet» clients 10.0.0.1", "set snmp community «corpnet» view all",
		"snmp-agent community read «corpnet»", "snmp-agent community write cipher «corpnet» acl 2000", "snmp-agent community read simple «corpnet» mib-view all", "snmp-agent community read «corpnet» alias a",
		// Names that can also stand in a sentence about users.
		"username monitoring password «corpnet»", "username login password «corpnet»", "username management secret «corpnet»", "username key password «corpnet»",
		"snmp-server community «monitoring»", "snmp-server community «management» RO", "snmp-server community «login» RO",
		// Other makers.
		"password manager plaintext «corpnet»", `password manager user-name "admin" plaintext «corpnet»`, "password operator sha1 «corpnet»", "user admin password plaintext «corpnet»", "user admin group staff password ciphertext «corpnet»", "user admin class staff password plaintext «corpnet»",
		"local-user admin password cipher «corpnet»", "local-user admin password irreversible-cipher «corpnet»", "local-user admin password simple «corpnet»", "local-user admin password hash «corpnet»",
		"password cipher «Hunter22x»", "password plaintext «Hunter22x»", "password sha256 «Hunter22x»", "password bcrypt «Hunter22x»",
		"passwd «2KFQnbNIdI.2KYOU» encrypted", "password «2KFQnbNIdI.2KYOU» encrypted", " password «2KFQnbNIdI.2KYOU» encrypted", "enable password «2KFQnbNIdI.2KYOU» encrypted",
		// A password alone in its line.
		"line vty 0 4\n password «corpnet»\n login\nline con 0\n exec-timeout 5\n password 0 «corpnet»\n!", "line con 0\r\n password «corpnet»\r\n", "line aux 0\n\tpassword «corpnet»", " line tty 1\n  password «corpnet»", "line console\n password «corpnet»",
		"interface x\n password «Hunter22x»\n!", "password «Hunter22x»",
		// Quotes.
		`enable password «"Hunter 22x»`, `enable password «"Hunter\" 22x"» x`, `enable password «'Hunter 22x»`, `enable password «\"Hunter 22x\"» x`,
		// Commands of a shell.
		"curl --user bob:«x» https://a", "curl --user=bob:«x» https://a", "curl -u bob:«x» https://a", `curl -s -k -u "bob:«x»" https://a`, "curl -k --proxy-user bob:«x» https://a",
		`curl --user "bob:«Hunter 22 x»" https://a`, `curl -u 'bob:«Hunter 22 x»' https://a`, `curl -u bob:«pass"word22» https://a`, `curl -u "bob smith:«corpnet»" https://a`, `curl -u "bob:«Hunter\"22 x»" https://a`,
		`{"run":"curl -u bob:«corpnet»","x":1}`, `{"run":"curl -u \"bob:«corp net»\" https://a","x":1}`,
		"backup --password «$UMMER2024»", `backup --password «"$UMMER2024"»`, "backup --api-key «${KEY_1»}",
		`curl -u bob:«"corp net"» https://a`, `curl -u bob:«'corp net'» https://a`, `curl -u bob:«"corp "net» https://a`, `{"run":"curl -u bob:«\"corp net\"» https://a","x":1}`,
		"curl --negotiate -u : --proxy-user amy:«corpnet» https://a", "curl --ntlm --user : --proxy-user amy:«Hunter22x» https://a", "curl -u sk_test_abc: --proxy-user amy:«corpnet» https://a", `{"cmd":"curl -u \"bob:«Hun\\ter22x»\" x"}`, `{"cmd":"curl -u \"bob:«Hun\\\"ter22x»\" x"}`,
		`{"cmd":"curl -u bob:«\"Hun\\ter 22x\"» x"}`,
		// Quotes with a "\" before them, and more of that in the password.
		`{"cmd":"username bob password «\"Hun\\ter22x\"»"}`, `{"cmd":"radius-server key «\"a\\Hunter22x\"»"}`, `{"cmd":"radius-server key «\"Hun\\\"ter22x\"»"}`,
		// A quote that is no end, in front of an option or a value.
		`backup.exe --dir "C:\data\" --password «Hunter22x»`, `backup.exe --dir "C:\my data\" --user bob --api-key «Hunter22x»`, "tool --note 'tis --password «Hunter22x»", "the key 7 'abc and password 0 «Hunter22x»", `tool --password «"Hunter\" 22x"» x`, `the password 0 «"Hunter\" 22x"» x`,
		// Two commands in one line.
		"user admin password plaintext «Hunter22x;snmp-server» community «Hunter33y» RO", `password manager plaintext «Hunter22x\nsnmp-server» community «Hunter33y» operator`,
		// What looks like the address of a computer and more.
		"enable secret «10.0.0.1/Hunter22x»", "username bob password «1::2/Hunter22x»", "username bob password «fe80::1%Hunter22x»", "snmp-server community «0123.4567.89ab» RO",
		"crypto isakmp key «0123.4567.89ab.cdef» address 10.0.0.1", "radius-server key «01-23-45-67-89-ab-cd-ef-01-23-45-67-89-ab-cd-ef-01-23-45-67»", "radius-server key «01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef»",
		// A number behind the name, and then something else.
		"snmp-server community «corpnet» 10 snmp-server location Basel", "snmp-server community «corpnet» 10 log", "snmp-server community «corpnet» 99 !",
		// HPE Aruba, H3C, Juniper and VyOS.
		"snmp-server host 10.0.0.1 community «corpnet» trap-level critical", "snmp-server host 10.0.0.1 «corpnet» trap-level critical", "snmp-agent community simple «corpnet» user-role network-operator", "snmp-agent community «corpnet» acl 2000",
		"[Sysname]snmp-agent community simple «corpnet» user-role network-operator", "[Sysname-GigabitEthernet1/0/1] ospf authentication-key «corpnet»",
		"set service snmp community «routers» authorization ro", "set service snmp community «routers» network 10.0.0.0/24", "set system login user vyos authentication plaintext-password «corpnet»", "set system login user bob authentication encrypted-password «corpnet»",
		"set system login user bob authentication plain-text-password-value «corpnet»",
		"do no username bob password «corpnet»",
		// Capital letters.
		"USERNAME bob PASSWORD «corpnet»", "SNMP-SERVER COMMUNITY «corpnet» RO",
		// The key stands further back, or a clear word right before it.
		"standby 1 authentication md5 key-string «corpnet» timeout 30", "sw1(config-if)#standby authentication «corpnet»", "sw1(config-subif)# standby authentication text «corpnet» timeout 30", "interface Vlan1\n ip address 10.0.0.1 255.255.255.0\n standby authentication «corpnet»\n!", "{\"config\":\"interface Vlan1\\n standby authentication «corpnet»\\n!\"}", "standby authentication «Hunter22x»", "glbp 10 authentication text «corpnet»", "glbp 10 authentication md5 key-string «corpnet» timeout 30",
		"area 1 virtual-link 10.0.0.1 hello-interval 10 authentication-key «corpnet»", "area 1 virtual-link 10.0.0.1 authentication message-digest hello-interval 10 dead-interval 40 message-digest-key 1 md5 «corpnet»",
		"area 1 virtual-link 10.0.0.1 authentication authentication-key «corpnet» retransmit-interval 5", "area 1 virtual-link 10.0.0.1 message-digest-key 1 md5 «corpnet» transmit-delay 1", "area 1 virtual-link 10.0.0.1 ttl-security hops 2 authentication-key «corpnet»",
		"radius-server host 10.0.0.1 key plaintext «corpnet»", "tacacs-server key ciphertext «corpnet»", "radius-server key simple «corpnet» authentication",
		"super password simple «corpnet»", "super password level 3 cipher «corpnet»", "super password role network-admin hash «corpnet»", "password simple «Hunter22x»", "[Sysname-ui-vty0]password simple «corpnet»", "[*Sysname-line-vty0-63] password simple «corpnet»", "[Sysname-luser-manage-bob]password simple «corpnet»", "user-interface vty 0 4\n authentication-mode password\n password simple «corpnet»", "line vty 0 63\n password simple «corpnet»", "local-user bob\r\n service-type ssh\r\n password simple «corpnet»\r\n#",
		"set vpn ipsec authentication psk PEER secret «corpnet»", `password manager user-name "admin user" plaintext «corpnet»`, "password operator user-name bob sha256 «corpnet»",
		"set authentication password simple «corpnet»", "set authentication password hash «corpnet»", "snmp-agent usm-user v3 bob staff authentication-mode sha «corpnet» privacy-mode aes128 «Hunter22x»", "snmp-agent usm-user v3 bob staff simple authentication-mode sha «corpnet»", "snmp-agent usm-user v3 bob staff authentication-mode md5 cipher «corpnet» acl 2000", "snmp-agent usm-user v3 bob staff authentication-mode sha «corpnet» privacy-mode aes128 cipher «Hunter» acl 2000", "snmp-agent usm-user v3 bob staff authentication-mode sha «corpnet» privacy-mode 3des simple «Hunter»",
		"snmp-agent community cipher «corpnet» group g", "set system root-authentication encrypted-password «corpnet»", "set system root-authentication plain-text-password-value «corpnet»", "set system tacplus-server 10.0.0.1 secret «corpnet»", "area 1 virtual-link 10.0.0.1 authentication null hello-interval 10 authentication-key «corpnet»", "radius-server key «simple» timeout 30", "username bob password «enabled»", "set system login user bob class super-user authentication encrypted-password «corpnet»", "set service snmp v3 user bob auth plaintext-password «corpnet»", "set service snmp v3 user bob privacy encrypted-key «corpnet»",
		"set vpn l2tp remote-access authentication local-users username bob password «corpnet»", "set protocols bgp group x authentication-key «corpnet»", "set protocols bgp group x neighbor 10.0.0.1 authentication-key «corpnet»", "set system radius-server 10.0.0.1 secret «corpnet»", "set system radius-server 10.0.0.1 port 1812 secret «corpnet»", "set system login radius server 10.0.0.1 key «corpnet»", "set system login tacacs server 10.0.0.1 secret «corpnet»",
		"sw1 (config)# username bob password «corpnet»", "[*HUAWEI] super password simple «corpnet»", "sw1 (config-line)#password «corpnet»",
		// The option and the sign-in each in quotes of their own, also as a list.
		`curl "-u" "bob:«corpnet»" https://a`, `curl '-u' 'bob:«corp net»' https://a`, `curl "--user" bob:«corpnet» https://a`, `curl -s "-sku" "bob:«corpnet»"`, `curl '--proxy-user' "bob:«corpnet»"`,
		`["curl","-u","bob:«corpnet»","https://a"]`, `['curl', '-s', '--user', 'bob:«corp net»', 'https://a']`, `{"cmd":"[\"curl\",\"-u\",\"bob:«corpnet»\"]"}`,
		"[\"/usr/bin/curl\",\n  \"-U\",\n  \"bob:«corpnet»\",\n  \"https://a\"]", "[\r\n 'curl.exe',\r\n '-s',\r\n '-u',\r\n 'bob:«corpnet»'\r\n]", `execFile("curl",["-u","bob:«corpnet»"])`, `{"cmd":"[\"curl\",\n \"-u\",\n \"bob:«corpnet»\"]"}`, `subprocess.run(["curl", "-u", "amy:«corpnet»", "--proxy-user", "bob:«winter»"])`,
		// An option in the next line, behind blanks.
		"curl https://a\n  -u bob:«corpnet»", "curl https://a\r\n\t--user bob:«corpnet»", "curl -s\n -U bob:«corpnet»", "curl https://a\n-su bob:«corpnet»", "curl https://a\n\"-u\" bob:«corpnet»", "curl https://a\n-H accept:text\n--compressed\n-u bob:«corpnet»", "> curl https://a\n> -u bob:«corpnet»", "> > curl https://a\r\n> > -u bob:«corpnet»",
		`curl "-ubob:«corpnet»" https://a`, `curl -u 'bob':«'corpnet'» https://a`, `curl -u "bob":«"corp net"» https://a`,
		// Short options alone in their line, and an option together with the sign-in.
		"curl https://a\n-ubob:«corpnet»", "curl https://a\n  -u'bob:«corpnet»'", "curl https://a\r\n  -XDELETE\r\n  -u bob:«corpnet»", "curl https://a\n  '-XDELETE'\n  '-u' 'bob:«corpnet»'",
		// The program in one place and its arguments in another.
		"spawn('curl', [\n  url,\n  '-u', 'bob:«corpnet»'\n])", "run([\"curl\",\n\n  \"-u\", \"bob:«corp net»\", url])", "run([\n  \"curl\",  # get it\n  # sign in\n  \"--user=bob:«corpnet»\",\n])", "{\"curl\", \"-s\",\n\t\turl,\n\t\t\"--user\", \"bob:«corpnet»\",\n\t}",
		"\"Entrypoint\": [\n  \"curl\"\n],\n\"Cmd\": [\n  \"-u\",\n  \"bob:«corpnet»\"\n]", "ENTRYPOINT [\"curl\"]\nCMD [\"-sku\", \"bob:«corpnet»\", \"https://a\"]", "  command: [\"/usr/bin/curl\"]\n  args: [\"-u\", \"bob:«corpnet»\", \"https://a\"]",
		"entrypoint: curl\ncommand:\n  - -u\n  - bob:«corpnet»\n  - https://a", "command:\r\n- curl\r\n- \"--proxy-user\"\r\n- \"bob:«corp net»\"\r\n- https://a",
		`{"command":"curl","args":"-u bob:«corpnet» https://a"}`, `{"command": "curl", "args": "-s -u 'bob:«corp net»' https://a"}`, "command: curl\nargs: https://a -u bob:«corpnet»", "command: curl\nargs: -s -u bob:«corpnet» https://a",
		"command: curl\narguments: -u bob:«corpnet»", "entrypoint: curl\ncommand: -u bob:«corpnet»", "program: curl\ncmd: -u bob:«corpnet»", "program: curl\nparams: -u bob:«corpnet»", "program: curl\nparameters: -u bob:«corpnet»",
		"X=curl\nARGS=\"-u bob:«corpnet»\"", "X=curl\nARGS=-u bob:«corpnet»", "command: curl\nargs:-u bob:«corpnet»", `{\"command\":\"curl\",\"args\":\"-u bob:«corpnet» https://a\"}`, "- CURL.EXE\n- -u\n- bob:«corpnet»",
		`curl -A docker "-u" "bob:«corpnet»"`, `curl -A docker "-u bob:«my pass»"`, "[\"curl\",\n  \"-A\",\n  \"docker\",\n  \"-u\",\n  \"bob:«corpnet»\"\n]", "[\"curl\",\n  \"-A\",\n  \"docker\",\n  \"--user=bob:«corpnet»\"\n]",
		// Two of them, and the name of another program in an address.
		"command: curl\nargs: -u bob:«corpnet» -U amy:«winter» https://a", "command: curl\nargs: -s -u bob:«corpnet» --proxy-user amy:«winter» https://a", `{"command":"curl","args":"-u bob:«corpnet» -U amy:«winter» https://a"}`,
		"command: curl\nargs: -s -u bob:«corpnet»\nnote: -u amy:users", "- curl\n- -u\n- docker:«corpnet»",
		// The name of a program in a server, a user or a place is none.
		"command: curl\nargs: -u docker:«corpnet» -U amy:«winter22»", "command: curl\nargs: -u bob:«docker» -U amy:«winter22»", "command: curl\nargs: https://docker-registry.corp.example/v2/ -u bob:«corpnet»",
		"command: curl\nargs: https://docker:5000/v2/ -u bob:«corpnet»", "command: curl\nargs: https://a.example/docker/x -u bob:«corpnet»", "command: curl\nargs: https://a.example/docker -u bob:«corpnet»",
		"command: curl\nargs: -u docker-ci:«corpnet» https://a", "command: curl\nargs: https://a.example/x -u docker:«corpnet»", "- curl\n- docker:5000/x\n- -u\n- bob:«corpnet»", "- curl\n- https://hub.example/sudo\n- -u\n- bob:«corpnet»",
		"- curl\n- https://hub.docker.com/v2/\n- -u\n- bob:«corpnet»", "command: [\"curl\"]\nargs: [\"https://docker.example.com\", \"-u\", \"bob:«corpnet»\"]", "entrypoint: curl\nimage: docker.io/a/b\ncommand: -u bob:«corpnet»",
		"curl https://a\n" + strings.Repeat("x", 1000) + "\n[\"curl\",\nurl,\n\"-u\", \"bob:«corpnet»\"]",
		"[\"curl\",\n" + strings.Repeat("x", 980) + "\n\"-u\", \"bob:«" + strings.Repeat("corpnet", 30) + "»\"]",
		`curl "-u:«"corpnet» https://a`, `("curl",("--user=bob:«my pass»"))`, "curl https://a\n  -4k -s\n  -u bob:«corpnet»", "curl https://a\n  -XPOST -s\n  -u bob:«corpnet»", "curl https://a\n  -XPOST \r\n  -u bob:«corpnet»",
		"curl https://a\n  -XDELETE\n  -u bob:«corpnet»", "curl https://a\n  -sSX POST\n  -u bob:«corpnet»", "curl https://a\n  -sSLo out.txt\n  -u bob:«corpnet»", "curl https://a\n  -sS --fail\n  -u bob:«corpnet»", "curl \"https://a\"\n  '-H' 'X: y'\n  '-u' 'bob:«corpnet»'",
		`spawn("curl",["--user=bob:«my pass»"])`, `curl "-ubob:«corp\"net x»" https://a`, `curl "--user=bob:«"corpnet» https://a`, `curl '-ubob:«'corpnet» https://a`, `curl "-u bob:«x"corpnet» https://a`,
		"curl https://a\n  -k\n  -u bob:«corpnet»", "curl https://a\n  -L\n  --user 'bob:«corpnet»'", "curl https://a\r\n  -sSL\r\n  -4\r\n  -XPOST\r\n  -u bob:«corpnet»", "curl https://a\n  '-s'\n  -u bob:«corpnet»", "> curl https://a\n>-u bob:«corpnet»",
		`["curl","-ubob:«corpnet»"]`, `["curl","--user=bob:«corpnet»"]`, `["curl", "--user=bob:«my pass»"]`, `curl "--user=bob:«my pass»" https://a`, `curl '-u bob:«my pass»' https://a`, "[\"curl\",\n  \"-s\",\n  \"--user=bob:«corpnet»\"\n]", `{"cmd":"[\"curl\",\"--user=bob:«my pass»\"]"}`,
		"spawn('curl', [\n  '-u',\n  'bob:«corpnet»'\n])", "\"Path\": \"curl\",\n\"Args\": [\n  \"-u\",\n  \"bob:«corpnet»\"\n]", `("curl",("-u","bob:«corpnet»"))`, `("curl",("-ubob:«corpnet»"))`, "run(\"curl\", (\n  \"https://a\",\n  \"-u\", \"bob:«corpnet»\"))",
		`curl "-u"bob:«corpnet» https://a`, `curl '-u'=bob:«corpnet» https://a`, `curl "--user"='bob:«my pass»' https://a`,
		`curl "-U" al:«winter» -u "bob:«corpnet»" https://a`, `curl "-u" bob:«corpnet» --proxy-user "al:«winter 22»" https://a`, `curl '-u' bob:«corpnet» https://a; curl -u 'al:«winter»' https://b`,
		"sw1(config-line)#password «corpnet»", "sw1(config-line)# password 0 «corpnet»", "ip routing\nsw1(config-line)#password «corpnet»\r\nsw1(config-line)#login",
		"curl -su bob:«corpnet» https://a", "curl -sku \"bob:«corp net»\" https://a", "curl -k -sSLubob:«corpnet» https://a", "curl -U bob:«corpnet» https://a", "curl -sku bob:«corpnet» --proxy-user amy:«winter» https://a", "curl -sSu bob:«corpnet» -U amy:«winter» https://a", "curl -su bob:«corpnet» https://a --next -u amy:«winter» https://b", "curl -u bob:«corpnet» --proxy-user amy:«winter» https://a", "curl -s https://a -:u bob:«corpnet» https://b", "curl \\\n  -s \\\n  -u bob:«corpnet» \\\n  https://a", "curl \\\r\n  -s \\\r\n  --user bob:«corpnet» https://a", "curl `\n  -s `\n  -u bob:«corpnet» https://a", "curl ^\r\n  -k ^\r\n  -u bob:«corpnet» https://a",
		"curl -s https://a\n-u bob:«corpnet»", "curl https://a\r\n--user bob:«corpnet»", "curl https://a\n--User=bob:«corpnet»", "curl https://a\r\n--Proxy-User bob:«corpnet»", "curl https://a\n-U bob:«corpnet»", "curl https://a\n--proxy-user bob:«corpnet»", "curl https://a\\\n-u bob:«corpnet»", "curl https://a\\\n -u bob:«corpnet»", "curl \\\\\n-s -U bob:«corpnet» https://a",
		"sw1(config-if)#no standby authentication «corpnet»", "sw1(config-if)# do default standby authentication «corpnet»", "[\n  \"interface Vlan1\",\n  \" standby authentication «corpnet»\"\n]",
		// Line ends that are written as signs.
		`enable secret «Hunter22x\nusername» bob password «corpnet»`, `ip routing\r\nenable secret 0 «corpnet»\r\nip routing`,
	}
	// What can stand in front of a command.
	for _, front := range []string{"sw1#", "sw1>", "sw1(config)# ", "admin@fw1:~$ ", "no ", "do ", "default ", "sw1(config)#no ", "+", "-", "+ ", "- ", " -", "< ", "> ", "12 ", "12: ", "12| ", "12:+ ", "ip routing\n", "ip routing\r\n", "ip routing\n-", "ip routing\n  ", `ip routing\n`, `ip routing\r\n+`} {
		lines = append(lines, front+"username bob password «corpnet»", front+"snmp-server community «corpnet» RO")
	}
	for _, letter := range "#:012346afgijklnpqsvBGIJLMNORSVZ" {
		lines = append(lines, "curl -"+string(letter)+"u bob:«corpnet» https://a")
	}
	for _, trap := range strings.Fields("aaa_server aaaserver alarm alarms all bgp config config-copy cpu critical debug eigrp entity envmon errdisable flash frame-relay hsrp ipsec isakmp isis license mac-notification memory not-info none ospf pim port-security snmp storm-control stpx syslog tty vlan-membership vtp") {
		lines = append(lines, "snmp-server host 10.0.0.1 «corpnet» "+trap)
	}
	// The line is a text in a list or an object.
	for _, line := range []string{"username bob password «corpnet»", "sw1#radius-server key «corpnet»"} {
		lines = append(lines, `["`+line+`"]`, `["ip routing","`+line+`","ip routing"]`, `['`+line+`', 'ip routing']`, `{"line":"`+line+`"}`, `{"line": "`+line+`","x":1}`, `{\"line\":\"`+line+`\",\"x\":1}`, `"`+line+`"`, `"`+line+`"; x`)
	}
	// A password can hold the sign that ends such a text.
	lines = append(lines, `"enable secret «Hun",ter22x»"`, `sh -c 'enable secret «Hun',ter22x»'`, `Error in 'radius-server key «a'}Hunter22x»'`, `["username bob password «a"]Hunter22x»"]`, `["enable secret «Hun\",ter22x»"]`, `"radius-server key «Hunter22",x»"`, `["enable secret «Hun\",5ter22x»"]`,
		`"enable secret «Hun"]!ter22x»"`, `\"username bob password «corpnet»","ip routing"]`, `x \"enable secret level 5 «corpnet»"]`, `["enable secret «4711»\"}`, `{"line":"enable password «4711»\"}`, `sh -c 'enable password «15.2»\"}`, "enable password «4711»\\\"}", `{\"x\":\"y\nenable password «4711»\\\"}`, `x: \\\"enable password «4711»\\\"}`, `["enable password «4711»\'}`, `["enable secret «Hun22\"],x9y»"]`, `["enable secret «Hunter22x\\»"]`, `["enable password «4711»"]`, `"enable secret «Hun"]}ter22x»"`, `sh -c 'enable password «Hun'}.ter22x»'`, `"enable secret «Hun",5ter22x»"`, `Error in 'radius-server key «a',9Hunter22x»'`, `["username bob password «a"]#Hunter22x»"]`, `"snmp-server community «a"}!Hunter22x» RO"`, `"radius-server key «Hunter22"]!x9y8»"`, `"enable secret «Hun","ter22x»"`,
		`["enable secret «Hunter22x»",-5,"x"]`, `{"line":"enable secret «Hunter22x»"};`, `("enable secret «Hunter22x»"])`, `f(["enable secret «Hunter22x»"])+g`, `x=["enable secret «Hunter22x»"];y=1`, `'["enable secret «Hunter22x»"]'+x`, `"enable secret «Hunter22",5x9y8»"`, `{\"line\":[\"enable secret «Hunter22x»\"]}`,
		`["username bob password «Hun"].ter22x»"]`, `["username bob password «corpnet»"].`, `["username bob password «corpnet»"]: rejected`, `["username bob password «corpnet»"]. Next`, `["enable secret «Hunter22x»",null]`, `["enable secret «failed"],x9!Kz22»"]`, `["enable secret «Hunter22x»",5]`, `["enable secret «Hunter22x»"],["ip routing"]`, `{"line":"enable secret «Hunter22x»"},{"line":"ip routing"}`, `curl -u "bob:«a password 0 Hunter22x b»" https://a`,
		`{\"line\":\"enable secret «Hunter22x»\"}`, `{"a":["enable secret «Hunter22x»"]}`, `["enable secret «Hunter22x»", 5]`, `["enable secret «Hunter22x»",true]`, `["enable secret «Hunter22x»",["ip routing"]]`, `["enable secret «Hunter22x»",{"x":1}]`, `["enable secret «Hunter22x»",
"ip routing"]`, `{\"a\":[\"enable secret «Hunter22x»\",\"ip routing\"]}`)
	for _, line := range lines {
		text, want := marked.ReplaceAllString(line, "$1"), marked.ReplaceAllString(line, "GONE")
		if line == text { // Hide leaves nothing of a quote here
			want = strings.Replace(line, "'x'", "GONE", 1)
		}
		if got := secret.Hide(text, "GONE"); got != want {
			t.Errorf("%q becomes %q", text, got)
		}
		if !secret.In(text) {
			t.Errorf("%q holds a secret", text)
		}
	}
	// What stands behind one of these belongs to it, as in "-o u".
	for _, letter := range "ACDEFHKPQTXYbcdehmortwxyz" {
		if text := "curl https://a -" + string(letter) + "u x:y"; secret.In(text) {
			t.Errorf("%q becomes %q", text, secret.Hide(text, "GONE"))
		}
	}
	for _, text := range []string{
		`{"msg":"radius-server key expired","level":"warning"}`, `["username bob password required","reload"]`, `["snmp-server community strings","logging"]`, `{"name":"vrrp 1 authentication failed","type":"x"}`, `["enable secret 10.0.0.5","ip routing"]`, `["enable secret 10.0.0.5"]`, "backup --password $DB_PASSWORD", `backup --password "$DB_PASSWORD"`, "backup --password ${DB_PASSWORD}", "docker run --user 1000:1000 web", `curl -u "bob:` + secret.RemovedByRelay + `" https://a`, "curl -u bob:" + secret.RemovedByServer + " https://a", "curl https://a:443/x",
		`the line "username bob password rules" is old`, "Check that no username bob password rules is left", "x\x00username bob password rules",
		"password cipher suite", "password simple enough", "password hash algorithm", "password manager installed", "password operator changed", "user admin password changed", "Password database encrypted", "password was encrypted",
		"line vty 0 4\n password required\n", "line vty 0 4\nlogin\n password rules", "Line 5 of the text\n password rules", "password rules",
		"line vty 0 4\n login\ninterface x\n password rules\n", "password 10.0.0.5", "enable secret 10.0.0.5/24", "enable secret 00:1b:2c:3d:4e:5f", "enable secret 2001:db8::1",
		"standby 1 authentication failed", "standby authentication failed", "standby authentication server", `{"name":"standby authentication server"}`, `{"name":"standby authentication server","id":5}`, `["radius-server key hash algorithm","sha2"]`, "{\n \"name\": \"interface 5\",\n \"comment\": \"standby authentication server\"\n}", "edit \"interface 5\"\n    set comment \"standby authentication server\"", "edit \"standby authentication traffic\"", "- standby authentication rule", "sw1(config)#standby authentication server", "interface Vlan1\n ip address 10.0.0.1\n!\nstandby authentication server", "interface Vlan1\n standby authentication disabled", "{\n  \"interface\": \"wan1\",\n  \"name\": \"standby authentication server\"\n}", "{\n  \"line\": 4,\n  \"comments\": \"password simple rules\"\n}", "interface port1\n  description \"standby authentication server\"\n", "standby 1 authentication md5 key-chain ring", "standby database authentication works", "super password simple enough", "password simple or complex", "password simple rules", `{"comment":"password simple check"}`, "1. password simple mode", "[open] password simple rules", "user-interface vty 0 4\n password simple check\n", "Password simple rules", "the password simple rules", "password simple rules are weak",
		"radius-server key simple enough", "radius-server key hash algorithm", "super password hash method", "super password hash strength", "super password hash type", "super password cipher now", "super password hash enabled", "password simple rules\ninterface Vlan1\n ip address 10.0.0.1\n", "tacacs-server key plaintext detected", "set authentication password cipher suite", "super password hash format", "set vpn l2tp username and password now", "set system radius-server fw1 key length", "set protocols bgp authentication-key rollover", "set authentication password hash error", "area 1 virtual-link 10.0.0.1 authentication message-digest", "set vpn ipsec authentication psk PEER id 10.0.0.1", "sw1(config-line)#password required", "sw1(config-line)#password ?", "sw1(config)#password rules", "sw1(config-line)#login",
		"set protocols bgp group x authentication-key failed", "set authentication password simple enough", "snmp-agent usm-user v3 bob staff", "set system radius-server 10.0.0.1 port 1812", "The switch (old)# username and password rules", `{"value":0,"name":"password"}`, `{"value":1500.75,"name":"password"}`, `{"value":12345678,"name":"serial"}`, `{"value":123,"name":"password"}`,
		"curl -s https://a:443/x\nps -u bob:users", `["ps","-u","bob:users"]`, `["curl","-H","Host:web1"]`, `curl "-o" "x:y"`, `["docker","run",` + "\n" + `"-u","1000:1000"]`, `{"name":"curl","args":["-s"],` + "\n" + `"note":"ps -u bob:users"}`, "- value: \"8080\"\n  name: \"port\"\n- value: \"up\"\n  name: \"state\"", "Use `curl`\nps -u bob:users", "-curl https://a\n-docker run -u 1000:1000 web", "- `curl`\n- docker run -u 1000:1000 web", "\"image\": \"curl\",\nrun: docker \"-u\" \"1000:1000\"", "Use `curl` for that\n- docker\nps -u bob:users", "C:\\curl\\\nps -u bob:users", "curl https://a -Hu:x", "curl -d user:x https://a", "curl -o status:x https://a", "curl -ou status:x https://a", "curl -sS https://a -H accept:text", "set snmp community missing", "curl is a program", "username and secret changed", "username login password wrong",
		"[\"curl\", url]\n[\"docker\",\"run\",\n\n\"-u\",\"1000:1000\"]", "- curl\n- sudo\n- -u\n- bob:users", "- curl\n- /usr/bin/docker\n- -u\n- bob:users", "- curl\n- docker-compose\n- -u\n- bob:users", "healthcheck: curl -f http://localhost\ndocker:\n  command: --user 1000:1000", "- curl https://a.example\n- docker: \"-u\" \"1000:1000\"",
		"curl https://a.example;docker\nargs: -u 1000:1000", "curl https://a.example|sudo\nargs: -u bob:users", "curl https://a.example\n*docker*\nargs: -u 1000:1000", "curl https://a.example\ndocker?\nargs: -u 1000:1000", "curl https://a.example/x\n`docker` run\nargs: -u bob:users", "- curl https://a.example\n- docker\n- -u\n- bob:users", "- curl\n- podman\n- -u\n- bob:users", "- curl\n- ps\n- -u\n- bob:users", "- curl\n- Docker\n- -u\n- bob:users", "- curl\n- docker.exe\n- -u\n- bob:users", "Not curl but docker.\ncommand: -u bob:users", "{\"name\":\"curl\"},\n{\"command\":\"tool -u bob:users\"}", "[\"-u\", \"bob:users\"]\ncurl https://a", "[\"curl\",\n" + strings.Repeat("x", 1000) + "\n\"-u\", \"bob:users\"]",
		strings.Repeat(" ", 200) + "x username bob password rules",
	} {
		if got := secret.Hide(text, "GONE"); got != text {
			t.Errorf("%q becomes %q", text, got)
		}
	}
}

// A name and its value in two tags, the value first, and quotes behind a colon.
func TestMoreNames(t *testing.T) {
	for _, line := range []string{
		"<key>password</key><string>«corpnet", "<key>db.password</key>\n  <string>«corpnet", "<name>api-key</name><value>«corpnet", "<Name>admin password</Name> <Value type='x'><![CDATA[ «corpnet", "<key>password</key><data>«corpnet",
		"NT hash: «8846F7EAEE8FB117AD06BDD830B7586C", "LM hash = «8846F7EAEE8FB117AD06BDD830B7586C", "NTLM hashes: «8846F7EAEE8FB117AD06BDD830B7586C",
		"Activation code: «ABCDEFGH", "recovery codes: «ABCD-EFGH-IJKL",
		"PIN: &quot;«Hunter22x", "PIN: \"«Hunter22x", "token: &quot;«corpnet", "token: '«corpnet", "community: \"«corpnet", "key: \"value\", token: \\\"«corpnet",
	} {
		text, want := strings.Replace(line, "«", "", 1), line[:strings.Index(line, "«")]+"GONE"
		if got := secret.Hide(text+" ", "GONE"); got != want {
			t.Errorf("%q becomes %q", text, got)
		}
	}
	for _, line := range []string{
		`{"value":"«corpnet»","name":"password"}`, `{"value": "«corpnet»", "type":"text", "key": "snmp-community"}`, `<add value="«corpnet»" key="password"/>`, `{\"value\":\"«corpnet»\",\"name\":\"password\"}`, `<x value='«corpnet»' name='api_key'>`,
		`{"value":"a","name":"web"},{"value":"«corpnet»","name":"password"}`, `{"value":"«corpnet»","name":"community"}`,
		`<input value="«corpnet»" name="password"><input type="submit" value="Login">`, `<input type="submit" value="Login"><input value="«corpnet»" name="password">`, `<b>x</b> value="«corpnet»" name="password" type="submit"`,
		`{"value":«471147»,"key":"password"}`, `{"value":"«it's22Hunter»","name":"password"}`, `{"value":"«Hunter\"22»","name":"password"}`, `{"value":"«a<b{c\\d»","name":"password"}`, `<x value='«say "x"»' name='password'>`, `{\"value\":\"«a\\\"b»\",\"name\":\"password\"}`, `{\"value\":\"«a\\\\»\",\"name\":\"password\"}`, `{\"value\":\"«a\\nb»\",\"name\":\"password\"}`, `{value:"«corpnet»",type:"x",name:"password"}`, `{"value":«12345678»,"name":"password"}`, `{"value":«4711»,"name":"password"}`, `{"value":«8080»,"value":"«corpnet»","name":"password"}`, "value: «471147»\nname: \"password\"",
		"- value: 8080\n  type: x\n- value: \"«corpnet»\"\n  name: \"password\"", "- value: \"8080\"\n  type: x\n- value: \"«corpnet»\"\n  name: \"password\"", "- value: 'a b'\n- value: '«corpnet»'\n  name: 'password'", `value: "8080", see the page. value: "«corpnet»", name: "password"`, `"value":1500.75,"value":"«corpnet»","name":"password"`, `{"value":«8080»,"value":«471147»,"name":"password"}`, "- value: 8080\n  type: x\n- value: «471147»\n  name: \"password\"",
		`{"id":5,"meta":{"by":"x"},"value":"«corpnet»","type":"text","name":"password"}`, `{"id":5,"links":{},"value":"«Hunter22x»","type":"text","name":"password"}`, "value = \"«corpnet»\"\ndescription = \"Main password of the office\"\nname = \"password\"", `{"value":"«65000:100»","name":"password"}`,
		"value: \"«corpnet»\"\ndescription: main password\nname: \"password\"", "value: \"«corpnet»\" # old\nname: \"password\"", "value: \"«corpnet»\"\n# the old one\nname: \"password\"", "value: '«corpnet»'\ndescription: 'main password'\nname: 'password'", "value: '«corpnet»', note: 'main password', name: 'password'", `{"name":"x"} "value":"«corpnet»","name":"password"`, `x} "value":"«corpnet»","note":"a, b","name":"password"`,
		"value: \"«corpnet»\"\nname: \"password\"", "- value: \"«corpnet»\"\n  type: x\n  name: \"password\"", "- name: \"PORT\"\n- value: \"«corpnet»\"\n  name: \"password\"", `{"name":"db","value":"«corpnet»","key":"password"}`, `{\"value\":\"«it's<22»\",\"name\":\"password\"}`, `{\'value\':\'«a"b»\',\'name\':\'password\'}`,
	} {
		text, want := marked.ReplaceAllString(line, "$1"), marked.ReplaceAllString(line, "GONE")
		if got := secret.Hide(text, "GONE"); got != want {
			t.Errorf("%q becomes %q", text, got)
		}
	}
	for _, text := range []string{
		`{"a":{}} The value = "corpnet" is not good, look at the name = "password"`, `{"a":{"value":"8080"}} is a port, and "name":"password"`, `{"value":"none","name":"password"}`, `{"value":"up","name":"web"}`, `{"value":"10.0.0.5","name":"Secret-Server"}`, `{"value":"up"},{"name":"password"}`, `{"old-value":"up","name":"password"}`, `{"value":"up","nickname":"password"}`,
		`<input value="Reset" name="password" type="submit">`, `<input type="submit" value="Reset" name="password">`, `<input type="button" value="Reset" name="password">`, `<input type="reset" value="Reset" name="password">`, `<input type="image" value="Reset" name="password">`, `<input value="Reset" type="submit" name="password">`, `{"value":"65000:100","name":"community"}`, `{"value":"65000:100","name":"bgp-community"}`,
		"- name: \"PORT\"\n  value: \"8080\"\n- name: \"DB_PASSWORD\"\n  valueFrom: x", "name = \"PORT\"\nvalue = \"8080\"\nname = \"DB_PASSWORD\"\n", "value = \"8080\"\n\nname = \"DB_PASSWORD\"\n", "value = \"8080\"\r\n\r\nname = \"DB_PASSWORD\"\r\n", `Set value="5", then name="token".`, `{"value":"` + secret.RemovedByRelay + `","name":"password"}`, `{"value":"` + secret.RemovedByServer + `","name":"password"}`,
		"<key>password</key><string></string>", "<key>password</key><true/>", "<name>Secret-Server</name><value>10.0.0.5</value>", "<name>password</name><comment>x</comment>",
		"Activation code: REQUIRED", "Activation code: INVALID", "Activation code: sent", "Status code: ABCDEFGH", "NT hash: none", "commit hash: 8846F7EAEE8FB117AD06BDD830B7586C", `password: "none"`, `password: "unknown"`,
	} {
		if secret.In(text) {
			t.Errorf("%q becomes %q", text, secret.Hide(text, "GONE"))
		}
	}
}
