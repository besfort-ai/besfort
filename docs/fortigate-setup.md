# FortiGate setup: read-only API admin

The relay needs a REST API admin with a **read-only** profile. The steps below follow FortiOS 7.4
and were compared with the admin pages of 7.4.14.

Made for FortiOS 7.4 and tested on 7.4.14. Other versions are untested. On those, the relay says so in every answer, in the review and
in `besfort check`. It still works, but values can be missing or wrong, so compare them with the firewall.

Do you come from [the start page](start.md) or from [the extension](claude-desktop-extension.md)? Then go on with section 1. Otherwise first write an
example config with `besfort init`. It says where the file is and what to do next. The steps below give you what belongs in it.

## 1. Admin profile

System > Admin Profiles > Create New, name `besfort-read-only`. In a new profile every area
starts on "Read/Write". So first set all of them to None with "Set All" at the top, then these
four to Read:

| Area | Access |
|---|---|
| Security Fabric | None |
| FortiView | None |
| User & Device | None |
| Firewall | Read |
| Log & Report | None |
| Network | Read |
| System | Read |
| Security Profile | None |
| VPN | Read |
| WAN Opt & Cache | None |
| WiFi & Switch | None |

Leave "Permit usage of CLI commands" below the areas as it is. It is on in a new profile, seen on 7.4.14. Fortinet describes
it for the [command line of the FortiGate](https://docs.fortinet.com/document/fortigate/7.4.5/administration-guide/294491/administrator-profiles)
and writes that these options are off by default. So a profile that you make with the commands below probably
has them off. The relay does not use the command line, but it was not tried with this switched off.

CLI:

```text
config system accprofile
    edit "besfort-read-only"
        set fwgrp read
        set netgrp read
        set sysgrp read
        set vpngrp read
    next
end
```

## 2. REST API admin

System > Administrators > Create New > REST API Admin:

- Username: `besfort`
- Administrator profile: `besfort-read-only`
- PKI Group: off. It is on by default
- CORS Allow Origin: off, as it is by default
- **Trusted Hosts, under "Restrict login to trusted hosts": the IP address of the machine that runs
  the relay.** Required. It is off by default: switch it on and enter the address in the form
  `192.0.2.10/32`. A stolen token is then useless from anywhere else. `ipconfig` on Windows and `ip addr` on Linux
  show the address of a computer, on macOS it is in System Settings > Network, in the details of the connection. Over a
  VPN the FortiGate can see another one.
- Virtual domains: the VDOM to read (usually `root`). Only there when the FortiGate has virtual domains

FortiOS shows the token once. Do you come from [the start page](start.md)? Then leave that window open and go on there
with step 4.

Otherwise store the token on the relay machine right away:

| System | Command |
|---|---|
| macOS | `besfort secret set keychain:fortigate-fw1` |
| Windows, see below | `besfort secret set dpapi:fortigate-fw1` |
| Linux with systemd 251 or newer, as root | `besfort secret set systemd:fortigate-fw1` |

To try the relay on Linux in a terminal, without root, give it the token for this session only. `besfort init`
writes `env:FGT_KEY` into the config for that:

```sh
read -rs FGT_KEY && export FGT_KEY
```

Every program that you start from this terminal has the token then. While one of them runs, your other programs can read it
too. Use a terminal of its own for it and close it afterwards. For an AI client, give the relay
[a user of its own](linux-ai-client.md), also [on a Mac](mac-ai-client.md).

On Windows there are two places, and the terminal decides which one you use:

| The relay is started by | Store the token in |
|---|---|
| Claude Desktop, Claude Code or another program of yours | a normal terminal. Only you and the programs that run as you can read it |
| the [service](connect.md) | a terminal opened with "Run as administrator". Only Administrators and the service can read it |

If you use both, store it in both. The reference in the config stays the same.
On Windows, older versions stored tokens so that other people on the same computer could read them. Yours was
older if `besfort secret set` said nothing after you entered the token. Now it says "Stored for ..."
and for whom. In that case make a new token on the device, store it and delete the old one there. If
an old copy is still on the computer, the relay says where, and that an Administrator has to delete it.

On Linux the credential is only readable for a service with `LoadCredentialEncrypted=fortigate-fw1`
in its unit ([example](../service/besfort.service)).

If your company keeps its secrets in [OpenBao](openbao.md) or
[Infisical](infisical.md), the relay can read the key from there.

`besfort check` says on which day the relay stored a key, and from 180 days on it advises a new one. Nothing stops
working because of that. With `env:` and with a key from OpenBao or Infisical it doesn't know the day. On Linux it
doesn't know it either for a key that an older version stored, and after a change by hand with `systemd-creds` it still
shows the older day. Store the key again with `besfort secret set`, then the day is right.

### A new key

Take a second admin for it. Then both keys work for a while, and you see that the new one is good before the old one is gone:

1. Make another REST API admin in the same way, for example `besfort-2`, with the same profile and the same trusted host.
2. Store its key under the name you have already. A relay that runs goes on with the old key.
   - On the computer itself: with the command from above.
   - In a container: with the lines for the key from [step 2 of its guide](container.md#2-the-folders-and-the-keys).
   - In [OpenBao](openbao.md#1-store-the-keys) or [Infisical](infisical.md#1-store-the-keys): where the old one is.
   - With `env:`: put it into the variable, in the terminal where you start the AI client or `besfort run`.
   - In the extension for Claude Desktop: in its settings. There is no check for it before it runs, so go on with step 4.
3. Run `besfort check`, which takes the new key. For the service on Linux,
   [let systemd start the check](connect.md#linux). In a container, it is `relay check` from
   [step 3 of its guide](container.md#3-check-and-connect).

   Does it say `HTTP 401`? Then don't just try again: **after three refused keys the FortiGate blocks this computer for a
   while, and the relay that runs with the old key, too.** Look for the reason first, usually the trusted host or a key that
   wasn't copied whole. Don't restart the relay before the check says `ok`.
4. Start every relay on this computer again. This takes some seconds, with a long record of calls up to a minute. Ask
   questions from that moment again.
   - With an AI client: quit the client and open it again. Closing the window is often not enough.
   - The service on Linux: `systemctl restart besfort`.
   - In a container: `docker compose restart`, in the folder with `compose.yaml`.
   - `besfort run` in a terminal: press Ctrl and C, then start it again.
   - The service on Windows, in PowerShell opened with "Run as administrator":

     ```powershell
     Stop-ScheduledTask -TaskName "Besfort relay"
     for ($i = 0; $i -lt 40 -and (Get-Process besfort -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
     Start-ScheduledTask -TaskName "Besfort relay"
     ```

5. **Only for the extension for Claude Desktop:** ask something about this FortiGate now, while the old admin is still there.
   This is the check for the new key. It counts only when you really quit Claude Desktop in step 4. With `HTTP 401`, the
   trusted host is wrong or the key wasn't copied whole. Correct that, then quit Claude Desktop and open it again. Only then
   ask again: until the restart the relay can go on saying `HTTP 401`, and here, too, the third refused key blocks this
   computer. Go on only after an answer.
6. Delete the old admin on the FortiGate, and ask something about this FortiGate. An answer shows that the relay has the new
   key. The check or step 5 has shown that the new key is good. So `HTTP 401` now means that a relay still has the old one:
   start it again.

When you make a new key for the same admin instead, the FortiGate can refuse the old one from that moment on. The answers
say `HTTP 401` until you have stored the new key and started the relay again.

## 3. Certificate

FortiGates usually present a self-signed certificate. Pin it:

```sh
besfort fingerprint https://192.168.1.99
```

Compare it with the certificate on the FortiGate itself: System > Settings, "HTTPS server
certificate" says which one it uses. Under System > Certificates select that one, click
"View Details" and look for SHA-256 under "Fingerprints". When both are the same, put it in
`pin_sha256`. When the certificate changes (renewal, firmware upgrade), the relay
refuses to connect until you update the pin. If your FortiGate has a certificate
from your own CA, set `ca_file` instead, and put that file next to the config: whoever can change it
decides which device the relay trusts. On Windows, copy it in a terminal opened with "Run as
administrator" if the relay runs as a service.

With neither of the two, the relay trusts every authority that this computer trusts. That works for a
certificate from a public authority. But a company proxy that opens encrypted connections could then
read the token, so a pin is safer.

## 4. Check

```sh
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

With a token stored on Linux as root, only a service can read it. Then
[let systemd start the check](connect.md#linux).

When something is wrong, the text says what to look at, and [this page](problems.md) says more. `HTTP 401` means the token
or trusted hosts are wrong. `HTTP 403` means the profile lacks read access to that
area. `HTTP 429` means that the FortiGate blocks the relay's address for a while. It
does that after three refused tries, then refuses the right key too, and
[each further block takes twice as long](https://community.fortinet.com/fortigate-3/technical-tip-administrative-lockout-durations-for-fortigate-api-users-191740).
So the relay tries a refused key only once more by itself, after 5 minutes. When the key is
right again, restart the relay. A FortiGate that is just starting can refuse a right key too: wait
until it is up, then restart the relay. Too many requests also lead to `HTTP 429`.

A question that gets no answer can also have been a try with a wrong key. When the FortiGate
is too slow, or you stop a question, the relay waits a minute before it asks again, and 5
minutes when that goes on. Until then the error says what happened last. A key that worked
before gets one more try first. You are free at once when you stop a question, but the relay
goes on waiting for its answer, up to the time limit and for one such question at a time. A good answer
shows that the key is right, and then nobody has to wait.

Without the right for Network the FortiGate answers, but with wrong values, for example no
admin access on any interface. The relay passes none of them on and names the missing right.
The review still runs without the interfaces, the zones, the services or the hit counters, and
lists the checks it could not do. `besfort check` reads only the status of the FortiGate, so it doesn't notice
such a gap. Hit counters reset when the
FortiGate restarts, so "no hits" findings right after a boot mean little. The
review says so.

### Several FortiGates

One relay can read many of them. Give each one its own entry in the config, with its own `name`, key and fingerprint. The AI
client sees the names and says which one it asks.

- `besfort check` asks up to 50 at the same time and lists them in the order of the config. At the end it names the
  ones that failed.
- One that hangs or is gone takes nothing from the others, and the start of the relay waits for none of them.
- All of them together share one limit: 60 calls a minute, at most 10 at once. From 11 FortiGates on it
  grows, so that one question to each of them fits: with 50 it is 300 a minute, 50 at once. It never grows over 600 a
  minute, 100 at once. `calls_per_minute` at the top of the config sets another number. Through a Besfort
  server it stays at 16 at once, together with the calls that wait for their turn.

Tried with 50 simulated FortiGates, among them slow and silent ones, one with a wrong certificate and one that was gone.

### How much computer it needs

A small one is enough. Tried with simulated FortiGates and one core of a desktop processor from 2017 (Intel i7-8700K). Memory
is the most that the relay had in use:

| | 500 rules each | 5,000 rules each |
|---|---|---|
| at rest | 14 MB | 14 MB |
| rules of one FortiGate | 0.2 seconds, 26 MB | 2 seconds, 100 MB |
| review of one FortiGate | 0.3 seconds, 25 MB | 8 seconds, 120 MB |
| rules of 10 at the same time | 2 seconds, 80 MB | 15 seconds, 550 MB |
| review of 10 at the same time | 4 seconds, 65 MB | 70 seconds, 500 MB |
| rules of 50 at the same time | 9 seconds, 160 MB | 45 seconds, 1.3 GB |

The time of a real FortiGate comes on top. The numbers are from v0.2.0, where four calls worked on a large answer at the same
time. Newer versions let two do that, so several at once need less memory. The others wait for their turn. A waiting call
keeps the text of its answer, so with more FortiGates at the same time the memory still grows, only more slowly. A call ends
after two minutes at the latest: with many large FortiGates, ask for the reviews one after the other.

### Certificate changed

If `check` fails with `certificate does not match the pinned SHA-256`, the relay
refuses to connect. That is the intended behavior. Do not just paste the new
value from the error.

1. Decide if the change is expected. A FortiGate-VM can regenerate its default
   self-signed admin certificate when it boots, so a restart is a common cause.
   On the FortiGate's own console (System > Certificates), look at the
   certificate's issuer and its valid-from date. A date that matches your
   restart is expected. If you did not change anything, stop and find out why.
2. Get the new value: `besfort fingerprint https://<your FortiGate>`.
   Compare it with the console.
3. Put it in `pin_sha256` in the config file and run `besfort check`.
   `init` does not re-pin: it only writes a new example file and refuses if one
   exists, so edit the file by hand.

Better, give the FortiGate a stable certificate: import one and set it as
`admin-server-cert`. Then the pin survives reboots. If it comes from your own
CA, use `ca_file` instead of a pin.

## What the relay doesn't see: the admins

The relay can't tell you who may sign in to the FortiGate. On a FortiGate 7.4.14 that we tried, the question
for its admins got an empty list, although it has some. A key sees only admins with the same rights as itself or fewer, said
Fortinet's staff [in 2020](https://community.fortinet.com/t5/Support-Forum/Using-the-API-to-retrieve-admin-accounts/m-p/3777).
Don't give the key more rights for it.

To check your admins, look under System > Administrators on the FortiGate. The
[review of a backup file](backup-review.md#3-look-at-the-admins) lists them.

## Keep users and public addresses in the company

Your AI client sends what a tool answers to its provider. If the provider shouldn't get to know who works for
you and which public addresses are yours, set this for the FortiGate in the config and restart the relay:

```json
"hide_users_and_public_addresses": true
```

**These still go out,** so this doesn't make the answers nameless:

- every name that somebody gave to an object, a rule, an interface, a tunnel or the FortiGate itself. A rule
  "Allow Anna" keeps its name
- names of computers and domains, such as `mail.example.com`
- the hardware address of a computer, when somebody asks for this one computer
- the name that you give the FortiGate in the config. The AI needs it for its questions, so the relay doesn't
  start when a public address is in it
- an address in a way that the table below doesn't name, for example only a part of it (`198.51.100.*`), backwards as
  in DNS, as one number, with spaces or two kinds of signs in it, or `anna@office` without a domain
- private addresses, and the serial number of the FortiGate
- what you write to your AI client yourself

**These stay in the relay:**

| What | What the AI gets |
|---|---|
| Users and groups of users in a rule | `user-abc-1` |
| E-mail addresses, also inside of a name or as a user | `mail-abc-1` |
| Public IPv4 and IPv6 addresses, also inside of a name, and also as `198-51-100-7` or `198_51_100_7`. The size of a network stays: `public-abc-1/29` | `public-abc-1` |
| Comments of rules and objects, and descriptions of interfaces | nothing |

Four numbers in a name can look like an address, such as `ports-20-21-22-25`. They get such a text too. When more
numbers stand in a row, nobody can tell which of them are the address. Then the row gets a text such as
`hidden-abc-1`, and that can happen to a private address, a date or a phone number too. A version with four parts, such
as `7.4.14.1`, looks like an address as well. In `office=anna@example.com`, the word in front gets a text of its own,
because an e-mail address can have `=` and `/` in it. A private IPv6 address right behind a word, as in
`ip:fd12:3456::1`, can get one for a part of it.

The same text stands for the same value in every answer, until the relay restarts. The AI knows that and can tell you
in which rule `user-abc-1` stands. Look there on the FortiGate to see who it is. The relay keeps the list only in
memory.

The AI can ask with these texts too, for example which rules are for `public-abc-1` or where `user-abc-1` stands.
You can also ask for a real public address, and then your AI provider knows this one. The answer still says which
rules are for it, so an AI client that guesses an address learns that much.

The AI can do less with it: the search never looks into comments, and it finds nobody by a part of a name or an address.
It finds a user only by the whole text that stands for them. An e-mail address or a public address in a name can also be
found by the whole real one, so an AI client that guesses one learns that much. When two names look the same because of this,
the relay asks for the real name. The AI doesn't recognize a well-known address such as a public name server. It can
tell that two public addresses are next to each other only when an object or a network holds both. The checks of `review_firewall` work with the real
values, so they find the same as before. `besfort review` shows the real values, because you read it on your own computer.

**Which devices have the setting?** It stands in the entry of each device, and it is off if you leave it out. E-mail addresses and
public IP addresses get their text for each of these devices. What else stays in the relay:

| Device | What else |
|---|---|
| FortiGate | users, groups of users, comments and descriptions |
| [Microsoft Azure](azure-setup.md#3-the-relay) (**not in v0.5.0**) | nothing |
| [Microsoft Entra](entra-setup.md#keep-users-and-public-addresses-in-the-company) | names and sign-in names of people, descriptions of groups |
| [UniFi](unifi-setup.md#keep-names-and-public-addresses-in-the-company) (**not in v0.5.0**) | names of connected clients |
| [Veeam](veeam-setup.md#keep-users-and-public-addresses-in-the-company) | nothing |
| Active Directory, OPNsense, switches | They don't have the setting. The relay doesn't start when it finds it there |

The extension for Claude Desktop doesn't have it either. A Besfort server gets the same answers as the AI, and the
list of devices without the public address. A network too large to say whose it is, such as `8.0.0.0/7`, stays as it is.

An AI client that may run commands on this computer can start `besfort review` itself, or `besfort compare`, and read the real values there.

## What the relay never does

It sends a FortiGate only `GET` requests, never passes the token in a URL, never follows
redirects and never uses a proxy for device traffic.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
