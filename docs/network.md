# What leaves my network?

The relay sends no statistics and no crash reports, and it doesn't search for updates. Its makers get something from it only if you
connect it to Besfort Cloud, which they run: [what a Besfort server gets](#what-a-besfort-server-gets).
The relay opens no port. It connects only to the devices and the key store in its config, to a private range when you [search in it](search.md), to two addresses of Microsoft if the config names a
directory of Microsoft Entra, to your Besfort server if you connect
one, or to the company proxy that `HTTPS_PROXY` names on the way there, and to the name server of the computer for their
names. `besfort fingerprint` connects to the address that you name.
On Windows and macOS, the system itself can [ask for more](#windows-and-macos).

Your AI client is another matter. What the assistant reads goes to the company that runs its model, unless you use
[a model on your own computer](claude-desktop.md#local-models).

## What the assistant gets to read

The answers of [the tools](tools.md): names, addresses, firewall rules, VPN tunnels, what a review found, the ports of a
switch, and the accounts and groups of a domain or of Microsoft Entra. That is the picture of your network and of the people in it, so choose
the AI client as you would choose somebody who may see it.

The relay removes passwords, keys and tokens that it recognizes before an answer leaves it. The filter doesn't recognize every
password, so write none into comments and names on your devices.

## Every connection of the relay

| To | When | What goes there |
|---|---|---|
| Each FortiGate in the config | `check`, `review`, `support`, each call of a tool, and about once a minute with `run` | HTTPS requests that only read, with the key for this FortiGate, and the approved changes, with the second key, when you [turned them on](change-rules.md). `changes on` also reads with the second key, to see its rights. `find_deciding_rule` can ask for the route to the address that you or the AI named, and then that address goes there. `review_firewall` can ask for the route to `8.8.8.8`, to find the default route. The FortiGate only looks it up and sends nothing to that address |
| Each OPNsense firewall in the config | `check`, `support`, each call of a tool, and about once a minute with `run` | HTTPS requests that only read, with the API key for this firewall, and the approved changes, with the second key, when you [turned them on](change-rules.md). |
| Each Veeam backup server in the config | `check`, `support`, each call of a tool, and about once a minute with `run` | HTTPS: one request to sign in, with the ID and the secret of the relay's application, and otherwise requests that only read, with the token from the sign-in |
| Each UniFi console in the config | `check`, `support`, each call of a tool, and about once a minute with `run` | HTTPS requests that only read, with the API key for this console. Nothing goes through Ubiquiti's cloud |
| `login.microsoftonline.com`, for each directory of Microsoft Entra in the config | `check`, `support`, the first call of a tool, and then about once an hour when a tool is asked or with `run`. While a permission is missing, a question can sign in again after a minute | HTTPS: the sign-in, with the two IDs from the config and a text signed with the relay's key. The key stays here |
| `graph.microsoft.com`, for each directory of Microsoft Entra in the config | each question about users, groups, members or admin roles | HTTPS requests that only read, with the token from the sign-in. Names that you or the AI search for don't go there: the relay reads the whole list and searches in it here |
| `login.microsoftonline.com` and `management.azure.com`, for each part for Microsoft Azure in the config | the sign-in as for Entra, and `check`, `review`, `support` and each question about subscriptions, rules or public addresses | HTTPS: the sign-in as for Entra, and requests that only read, with the token from it. They name the IDs of the subscriptions and of the relay's app |
| Each switch in the config | `check`, `support`, each call of a tool, about once a minute with `run`, and [`search`](search.md) | SNMP requests that only read. With SNMPv3 they are signed and encrypted, but the first question, for the device's id, and the user name can be read on the way. With SNMPv2c, which you have to allow for each switch, others on the way can read the community and every answer |
| Each other device with SNMP in the config | the same | The same. The list of programs that some devices offer goes into no answer |
| Each other device with an API in the config | each call of `read_api_path`; `check`, `support`, and about once a minute with `run` | HTTPS: a GET of the path that the AI names, with the key for this device. The others ask only for the first page, without the key. Only addresses in your own network |
| The domain controller of each Active Directory in the config | `check`, `review`, `support`, each call of a tool, and about once a minute with `run` | LDAPS: the sign-in of the account you made for the relay, and searches |
| Every address of a private range that you name | [`search`](search.md), after you typed `yes` | The start of an encrypted connection to the ports 443 and 8443, a connection to port 22 over which the relay says nothing, and one question for the SNMPv3 id, repeated when nothing comes. No key, no password, no name |
| An address that you name | `fingerprint` | The start of an encrypted connection, HTTPS or LDAPS, to read the certificate. No key |
| OpenBao or Infisical, if [your keys are there](openbao.md) | When the relay starts, and with `check`, `review`, `support` and [`search`](search.md) | HTTPS requests with the sign-in that you gave the relay. The keys come back |
| Your Besfort server, if you [connect one](connect.md) | `connect`, and all the time with `run` | See below |
| Your company proxy, if `HTTPS_PROXY` names one and `NO_PROXY` doesn't leave the server out | `connect` and `run`, instead of the Besfort server | The same. A proxy that opens encrypted traffic [can read it](connect.md#behind-a-company-proxy) |
| The name server of the computer | Before each of these, if the config holds a name and not an IP address | That name |

These need no connection: `init`, `secret`, `entra-key`, `status`, `disconnect`, `audit`, and a review of a
[backup file](backup-review.md). With an AI client on the same computer, the relay and the client talk directly,
without the network.

It makes no difference how you run the relay: with an AI client, connected to a server, [in a container](container.md) or
as [the extension for Claude Desktop](claude-desktop-extension.md). The extension only does the `fingerprint` step by itself
while you have not entered one.

For a firewall in front of the relay: allow it to reach the firewalls and backup servers at the ports in the config, switches
at UDP port 161 and domain controllers at TCP port 636, unless the config names another port, and the name server. For Microsoft
Entra: `login.microsoftonline.com` and `graph.microsoft.com` at TCP port 443. For Azure: `login.microsoftonline.com` and
`management.azure.com` at the same port. If you use
them, also your Besfort server or the company proxy, and OpenBao or Infisical. Nothing has to come in.

`HTTPS_PROXY` can be set for the whole computer, so look there too. The relay uses it only on the way to the Besfort
server, never for a device, Microsoft, OpenBao or Infisical. It doesn't use a proxy that stands only in the settings of Windows or
macOS.

### Windows and macOS

On these two, the system itself checks a certificate when the config has neither a fingerprint nor a `ca_file`,
and always the ones of Microsoft. It
may then ask others on the internet:

- for a missing certificate, at the address that stands in the certificate
- on Windows, at Microsoft, for the list of the certificate authorities it trusts (`ctldl.windowsupdate.com`, TCP port 80)
- on macOS, whether a certificate was withdrawn

With a fingerprint or a `ca_file` the relay checks by itself, and nobody else is asked. The same goes for the Besfort
server, with `--ca-file`.

A Windows computer in a domain can also ask its domain controller, for the name of an account or when it stores a key.

## How much it asks your devices

Without a question, and without a Besfort server, the relay asks nothing. For one question it asks a device this often, one
request after the other. Only for the newest copies of single machines, it sends Veeam up to four at the same time:

| Device | Requests for one question |
|---|---|
| FortiGate | Status, rules, hits of the rules, VPN: 1 each. Addresses, services: 2 each. A hardware address: 2. Interfaces: 3. Address translation: 6. Why a VPN tunnel is down: 7. Which rule decides: 11, and 1 more for each of the two addresses when it asks for the route. Where an object is used, and the whole review: 11 each, and 1 more for the review when it asks for the default route. A kind of setting: 2 |
| OPNsense | Status, rules, interfaces, addresses, port forwards: 2 each. VPN: 4. Why an IPsec connection is down: 4. Which rule decides: 5, and 2 more when a rule has a gateway. A kind of setting: 2 |
| Veeam | Status: 1. Jobs, runs: 2 each, and 1 more for about every further 200 jobs or runs. Machines with their newest copy: 2, 1 more for about every further 200 machines, up to 5 for the list of copies, and 1 for each machine in the answer that isn't clear from it (in v0.7.0 and older, 1 for each machine). An answer has 50 machines, or up to 200. Storage: 1, and 1 more for about every further 200 places. For the newest copies there 3 more, 1 more for about every further 200 backups, and up to 5 for the list of copies instead of 1. Which computers have no backup: 1, and 1 more for about every further 200 machines. For all of them 1 more to sign in, at first and then every 14 minutes. The review: 5, 1 more for about every further 200 jobs, runs, places or machines, up to 5 for the list of copies, and 1 for each machine that isn't clear from it (in v0.7.0 and older, 1 for each machine). When storage is offline, 1 more, and 1 for about every further 200 places. Also 1 more for the list of backups, and 1 for about every further 200 of them. When a storage for drives that somebody swaps is offline, this list once more, and up to 5 for the list of copies |
| UniFi console | Status, devices: 3 each. Networks: 3 or 4. Clients, WiFi: 4 each. The review: 5. That is for one site. Each further one adds 1, 1 or 2 for networks, 2 for clients and WiFi, and 3 for the review. A list with more than 200 entries takes 1 more for about every further 200 |
| Microsoft Entra ID | Status: 0. Users, groups: 1 each, and 1 more for about every further 1,000 users or groups. Members of a group: 1 for the list of groups, 1 for the group and 1 for each group inside, at most 200 groups. Admin roles: 3, and 1 for each role that isn't in the list of roles, at most 20. When a group has one, or the relay can't tell what somebody with a role is, 1 more for the list of groups and 1 for each group with a role and each group inside, at most 200 groups. When the relay can't tell from the roles whether somebody is a guest or switched off, 1 more for the list of users. A list of users, groups or members with more than about 1,000 entries takes 1 more for every further 1,000. A list of admin roles can take more, too. For all of them 1 more to sign in, at first and then about once an hour |
| Microsoft Azure | Status: 1, and 2 for each subscription. Rules, and the whole review: 1, and 4 for each subscription. Public addresses: 1, and 5 for each subscription. Which rule decides: 1, and 8 for each subscription. A subscription that the relay may not use takes only 2, or none when it is of another directory. A long list takes more |
| Switch, SNMP | Power, status: 5 each. VLANs, hardware addresses: 11 each. Neighbors: 19. Where a device is plugged in: 26. Interfaces: 38. Ports with errors: 45. The whole review: 71. That is a switch with 25 ports. One with more needs more. An address that the switch learns in the meantime adds 1. v0.3.1 asks less often, but gets no list of ports from a MikroTik |
| Any other device with SNMP | Status: 5. Neighbors: 9. Storage, printer and UPS: 18 to 44. Interfaces: 28. That is a device with one interface and few disks. One with more needs more, one request for each row |
| Domain controller | One sign-in each time, and searches. Domain, groups: 2. Users, computers: 3. Members of a group: 7. Who is an administrator: 24. The whole review: 30 |

**With a large network** the answers grow more than the number of requests. The review of a FortiGate with 3,000 rules still
takes 11 requests, and reads about 4 MB. The review of a domain with 5,000 people takes 39 searches, and reads about 3 MB.

**The question what runs out soon** goes to all devices at once: 3 requests to a FortiGate, 1 to an OPNsense, a UniFi console or
a Veeam backup server, and 1 sign-in with 2 searches to a domain controller. A switch, another device with SNMP, Microsoft Entra and Azure get none. At Veeam, 1 more to
sign in when the last sign-in is over.

**With a Besfort server,** the relay also looks about once a minute whether each device answers, day and
night. That is 1 request to a FortiGate, an OPNsense, a UniFi console or a Veeam backup server, 3 to a switch, and 1 sign-in with 2 searches
to a domain controller. At Veeam, the relay also signs in about every 14 minutes, and
at Microsoft Entra and Azure it only signs in, about once an hour.
All together it is about 3 MB a day or less for each device.

When a domain controller refuses the account, the relay does not go on every minute. It tries the account only once more by
itself, because a domain can lock it after some wrong tries. At Microsoft Entra and Azure it does the same. At a Veeam
backup server it tries again after 5 minutes, and then less and less often, down to once an hour.

**An AI often asks more than one question** before it answers you. The relay lets 60 of them through in a minute for one
person or one device, and 300 in all (60 in all in v0.12.0 and older). It is more when it has many devices. People who ask the
same device share its 60. Another number goes into [`calls_per_minute`](problems.md#the-answers-look-odd) in the config.

A device can need a few more requests, for example when it has several pages of addresses.

## What a Besfort server gets

Where this goes depends on the server that you connect. With [Besfort Cloud](https://besfort.ai), all of it goes to Besfort
Cloud, so it leaves your network: [what Besfort Cloud sees](connect.md#what-besfort-cloud-sees). Only with a server that you
host yourself does it go to a computer of yours.

- When you connect: the one-time code, the relay's name, and the public half of a new key. The other half stays. Without
  `--name`, the relay's name is that of the computer.
- At the start of each connection, also after a cut: the relay's version, and the list of its tools.
- About once a minute: the name, type, address and software version of each device, whether it answers, since when, if not,
  why, and a note, for example that the relay is not made for this version.
- For each question: the name of the device, whether the question failed, and the answer of the tool, after the relay has
  removed secrets.
- When the server asks what the findings of a review are about: the name of each object, such as
  `policy 3` or `user anna`, and a fingerprint of what the check looked at. With too many people in Domain Admins or groups
  in a circle, these are the names of all of them. The relay mixes in a secret of its own, so nobody can try out values.

## What stays on the computer

The files: the config, the log, and [the record of every call](threat-model.md). The relay sends none of them anywhere.
Each key goes only to its own device or key store. Names and addresses from the config go to the Besfort
server that you connect, also when that is Besfort Cloud, as said above, and to the AI client that asks for the list of devices.

`besfort support` sends nothing either: it writes [a file for somebody who helps you](problems.md#nothing-here-fits), and
you decide who gets it.

## How we know

A test starts the relay on Linux and watches which addresses the program asks the system for, also those of the libraries in
it and of programs that it starts. It runs most of the commands and every tool for some seconds, with test servers in place of a FortiGate, an
OPNsense firewall, a UniFi console, two switches, a storage system, a domain, a Veeam backup server, a directory of Microsoft Entra and a Besfort server on the same
computer. It also fails when the relay asks for another address of Microsoft than `login.microsoftonline.com` and `graph.microsoft.com`. An address that isn't in the
config makes the test fail:
[`TestNoOtherConnection`](../cmd/besfort/connections_linux_amd64_test.go).

Would you rather see it yourself? On Linux, this shows every connection of a check:

```sh
strace -f -e trace=network besfort check
```
