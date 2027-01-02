// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

// helps are the pages behind "besfort help COMMAND": what it is for, every option, and an example.
var helps = map[string]string{
	"init": `besfort init

Writes an example config and says what to do next. It never writes over a file that is there.

Example, with a config in another place than usual:
  besfort --config ./config.json init
`,
	"search": `besfort search [RANGE]

Looks which devices there are. First each switch in the config says what is connected to it. With a range, the relay
then asks each address in it: is there a web page with a certificate, SSH or SNMP? It reads only what a device says
by itself. It tries no password, opens no page, and stores the list nowhere.

RANGE is private IPv4 only, at most 4,096 addresses. Before it starts, you have to type "yes": a search can set off
security alarms, and some machines and medical devices stop when somebody asks them something.

"Full support" means that the relay has questions and checks of its own for this kind of device. "General support"
means that it reads what the device tells over SNMP. "Not recognized" means that something answers, but doesn't say
what it is. The next step stands below each device.

Examples:
  besfort search
  besfort search 192.168.1.0/24
`,
	"fingerprint": `besfort fingerprint URL

Shows the SHA-256 fingerprint of a device's certificate, for pin_sha256 in the config. With it, the relay
gives its key only to a device with exactly this certificate. Compare it with what the device itself shows:
a computer on the way could answer instead of the device. This sends no key.

Examples:
  besfort fingerprint https://192.168.1.99
  besfort fingerprint ldaps://dc1.example.lan
`,
	"secret": `besfort secret set REF

Asks for the key or password of a device and stores it, so that it stands in no file as readable text. You type
or paste it, and it isn't shown. REF is the place and a name of your choice, the same as "credential" in the config:

  keychain:NAME  on macOS
  dpapi:NAME     on Windows
  systemd:NAME   on Linux, as root. Then only the relay's service can read it

Examples, for macOS, Windows and Linux:
  besfort secret set keychain:fortigate-fw1
  besfort secret set dpapi:fortigate-fw1
  sudo /usr/local/bin/besfort secret set systemd:fortigate-fw1
`,
	"entra-key": `besfort entra-key NAME

Makes the key with which the relay signs in to a directory of Microsoft Entra ID or to Microsoft Azure, and a
certificate for it that is good for 2 years. NAME is a name of your choice, such as office. This needs no connection.

The key goes into the keychain on macOS, into a file that Windows encrypts, or on Linux, as root, into the credentials of
systemd. It is never shown. The certificate goes into the file entra-NAME.cer next to the config. It is no secret: you
upload it by hand in Microsoft's portal, to the app that you registered for the relay.

It never replaces a key or a file. For a new key, take another name.

Examples, for macOS or Windows, and for Linux:
  besfort entra-key office
  sudo /usr/local/bin/besfort entra-key office
`,
	"check": `besfort check

Checks the config, connects to every device in it, and says what is wrong. It changes nothing.

A key stored with systemd: can only be read by the relay's service. There, systemd has to start the check. The
guide for the connection to a server shows how.

Example:
  besfort check
`,
	"review": `besfort review [--device NAME] [--json]
besfort review [--all [--since FILE]] [--json]
besfort review --backup FILE [--json]

Looks for common mistakes in a FortiGate, an OPNsense, a UniFi console, a switch, an Active Directory or a Veeam backup
server, and says how to repair them. It changes nothing.

  --device NAME  review only this device, by its name in the config
  --all          every device in the config that has a review, in one report with a short list at the top. This also
                 happens without --device when the config has several devices
  --backup FILE  review a FortiGate from its backup file, without a connection and without a config
  --json         print JSON, for another program or for --since
  --since FILE   with --all: say too what is new or changed since the report in this file. It comes from --all --json

Examples:
  besfort review --device fw1 > review.md
  besfort review --all > review.md
  besfort review --all --json > january.json
  besfort review --all --since january.json > february.md
  besfort review --backup fw1.conf
`,
	"compare": `besfort compare OLD NEW

Says what is different between two backup files of a FortiGate: what was added, removed, changed or moved. It needs
no connection and no config, and changes nothing. It can't tell who changed something, when, or whether a password
is another one.

  OLD  the older file
  NEW  the newer one

Example:
  besfort compare monday.conf friday.conf
`,
	"mcp": `besfort mcp [--socket PATH], besfort mcp [--listen PATH] [--log] or besfort mcp [--catalog]

The connection for an AI client on this computer. You don't start it yourself: you write it into the settings
of the AI client, which then starts it. In a terminal it only waits for a client.

  --socket PATH  hand everything to a relay that runs under a user of its own, through this socket.
                 So the AI client can't read the keys, and this command needs neither config nor key
  --listen PATH  the other side of it, for Windows: run all the time, and answer up to 32 AI clients that come through
                 this socket. Whoever can open its folder can ask there, so the folder must be closed for others
  --log          with --listen: write the messages to mcp.log next to the default config
  --catalog      only show which tools the relay has, for a program that lists MCP servers. It reads no config
                 and writes no file, and each call answers that no device is configured

Examples, for Claude Code on macOS, and on Linux with the relay as a service:
  claude mcp add --scope user besfort -- /usr/local/bin/besfort mcp
  claude mcp add --scope user besfort -- /usr/local/bin/besfort mcp --socket /run/besfort-mcp.sock
`,
	"extension": `besfort extension

What the extension for Claude Desktop starts. It gets the address and the key from there. You don't need it yourself.

Example, how the extension starts it:
  besfort extension
`,
	"connect": `besfort connect [--name NAME] [--ca-file FILE] [--key-in-file] https://SERVER [CODE]

Connects this relay to a Besfort server. An admin gets the code there, on the page "Relay". It works once, and only
for a few minutes. Without the code, the command asks for it. The relay needs its config first, see "besfort help init". On Linux, do this as root, and on
Windows in a terminal opened with "Run as administrator". After that, start "besfort run".

  --name NAME     what people see on the server. Without it, the name of this computer
  --ca-file FILE  the certificate of your own authority, when the server's certificate comes from one
  --key-in-file   for a container: keep the relay's own key in a file, which nothing encrypts

Example:
  besfort connect --name relay1 https://besfort.example.com
`,
	"run": `besfort run [--log]

Keeps the relay connected to the server until you stop it. Mostly a service starts it, not you.

  --log  write the messages to relay.log next to the default config. The terminal shows only why it ended

Example:
  besfort run
`,
	"status": `besfort status

Says whether the relay is connected to a server, since when, and if not, why.

Example:
  besfort status
`,
	"disconnect": `besfort disconnect

Deletes the relay's own key and forgets the server. A relay that runs stops within seconds. The keys of your
devices and the record of calls stay. To connect again, you need a new code from the server.

Example:
  besfort disconnect
`,
	"audit": `besfort audit [--last N] [--day YYYY-MM-DD] [--device NAME] [--refused] [FILE]
besfort audit verify [--kept NUMBER/HASH] [FILE]

Shows the last calls: when, what was asked and by whom, which device, and why one was refused or failed. "verify"
checks the whole record: whether somebody changed a line in it or took one out. It also shows a text with the number
and the hash of the last event. Keep that on another computer. With it, "verify --kept" checks later that all events
up to that one are still there and unchanged.

  --last N          that many calls, not 20
  --day YYYY-MM-DD  the calls of one day, in the time of this computer
  --device NAME     the calls to one device
  --refused         only the calls that the relay refused
  --kept TEXT       with verify: the text that an earlier verify showed
  FILE              another file than the one in the config, for example one that you put aside

Examples:
  besfort audit --last 50 --refused
  besfort audit verify
`,
	"changes": `besfort changes on [DEVICE]
besfort changes off [DEVICE]

Turns changes on for a FortiGate, and off for each device. For an OPNsense, the guide says how to turn them on by hand. Run it as
root in a terminal of the relay's own computer. The guide:
https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md

  on      asks for the device, for what may be changed, and for a second key, and checks this key. Then it shows what it would write
          into changes.json and asks before it does. At the end it asks before it restarts the relay
  off     turns changes off at once. Those that wait can't be approved any more
  DEVICE  the name of the device in the config. Without it, "on" asks for it, and "off" is for all devices

Examples:
  besfort changes on
  besfort changes off fw1
`,
	"approve": `besfort approve [--show | --back] [NUMBER]

Changes of firewall rules that somebody asked for in the chat. They are off until an administrator turns them on. The guide:
https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md

  NUMBER  the change to approve. The relay shows it and asks you, and only then makes it
  --show  only show the change, what became of it and where its backup is
  --back  take the change back, after the relay asked you

Without a number, it lists what waits for an approval.

Examples:
  besfort approve
  besfort approve MZXW6YTBOI2TGNBVGY3TQOJQGE
  besfort approve --back MZXW6YTBOI2TGNBVGY3TQOJQGE
`,
	"approver": `besfort approver add [--page ADDRESS]

Adds the passkey that somebody just made on the page of the Besfort server, so that this person can approve their own changes
there. It takes the place of the older passkeys of this person, unless you say yes to keep them. With "only_at_the_relay": true in changes.json, a passkey is not enough.
With "signatures": 2 there, two people have to sign each change, and each needs a passkey. The command shows a code, and you compare
it with the one on the page. Run it as root. A relay that runs with changes on knows the passkey at once.

  --page ADDRESS  the page for approving has another address than the app. Start the command once. Then the person makes the
                  passkey within an hour, on the page Changes of the Besfort server, which leads to this address. Without the
                  link from there, the address shows nothing. Then start the same command again. This passkey counts only at
                  this address. Only for a Besfort server whose page Changes leads there

Examples:
  besfort approver add
  besfort approver add --page https://approve.example.com
`,
	"support": `besfort support

Writes a file for somebody who helps you, into the folder where you are. The names, addresses and keys of your
network are left out, but no program can know every name: read it before you send it. The relay sends it to nobody.

Example:
  besfort support
`,
	"version": `besfort version

Prints the version, and the system it was built for.

Example:
  besfort version
`,
	"help": `besfort help [COMMAND]

Shows all commands, or everything about one.

Example:
  besfort help review
`,
}
