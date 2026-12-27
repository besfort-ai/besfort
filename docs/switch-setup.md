# Switch setup: a read-only SNMP user

The relay reads network switches of any brand over SNMP. It asks for the standard tables, so it
knows what every switch can tell, and nothing that only the maker's own pages show.

**Tested with simulated switches and with one virtual MikroTik, RouterOS 7.25.3.** Its status, interfaces,
hardware addresses and the review were compared with what it shows itself, and were the same. It had no neighbors and
no power over Ethernet. Neighbors were read from the LLDP service of a Linux computer. No switch as a device of
its own was read yet, so compare the first answers with the switch.

No relay yet? Do steps 1 and 2 of [the start page](start.md) first. On Windows, type
the line with `Set-Alias` from step 2 in each new window, also in one that you open as administrator.

You need the address of the switch, a sign-in as its administrator, and the computer that runs the relay. That
computer must reach the switch on UDP port 161.

## 1. SNMPv3 user on the switch

SNMP is a way to read values from network devices. In version 3 it has users with passwords, like a
sign-in. The relay needs a user of its own that can only read. Each maker has its own page or commands
for this. Look for "SNMPv3 user" in the guide of your switch and set:

| Setting | Value |
|---|---|
| User name | `besfort` |
| Rights | read only. In many switches: a group with a read view and no write view |
| Security level | sign-in and encryption, often called `authPriv` |
| Sign-in | SHA-256, or SHA-224, SHA-384, SHA-512 |
| Encryption | AES-128, or AES-256 |
| Two passwords | long, random, and not the same. The relay takes none under 8 characters |
| Allowed address | the computer that runs the relay, if the switch can limit it |
| SNMPv1 and SNMPv2c | off, and no community such as `public`, if no other program needs them. They send everything readable |

Use long random passwords. Who records the traffic between the relay and the switch, or answers in the place
of the switch, can try out passwords on it later. With 16 letters and digits or more, the relay also
recognizes its own password when a switch sends it back, for example in a description, and leaves it out. Give
each switch passwords of its own: with the same ones, somebody who gets into one switch can answer for all of
them.

A switch that has SHA-1 but not SHA-256 works too, with [one more line in the config](#a-switch-that-has-only-sha-1). One
that has only MD5 doesn't work.

This makes a good password. Run it twice, once for the sign-in and once for the encryption. Windows mostly has no
`openssl`: let your password manager make two, with letters and digits only.

```sh
openssl rand -hex 16
```

### Four examples

**These commands follow the makers' own pages. Of all of them, only the user for MikroTik was tried.** They can
differ in your version, so compare them with the page of your version first. Put your own passwords in place of
`SIGN-IN-PASSWORD` and `ENCRYPTION-PASSWORD`. Only the one for MikroTik limits the address that may ask. With the others, do
that in the way of your switch.

With Cisco, Aruba CX and Juniper, type the commands in the configuration mode of the switch, and save them afterwards.
Otherwise the user is gone when the switch starts again:

| Switch | First | At the end |
|---|---|---|
| Cisco, Aruba CX | `configure terminal` | `end`, then `write memory` |
| Juniper | `configure` | `commit`. Until then nothing changes |
| MikroTik | nothing, the commands start with `/` | nothing, MikroTik's pages name no step for saving |

**Cisco Catalyst with IOS XE.** SHA-256 is there from version 17.10 on, says Cisco's
[SNMP guide](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/xe-17-x/snmp-xe-17-book/nm-snmp-cfg-snmp-support.html).
The guides of some switches name only MD5 and SHA, which is SHA-1. When the switch doesn't take `sha-2`, see
[a switch that has only SHA-1](#a-switch-that-has-only-sha-1). Stay with SHA-256 and AES-128 here: Cisco
[warns](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-snmpv3-qKEYvzsy.html) that some versions can lose
SNMPv3 settings with long keys, such as those for AES-256, when the switch starts again.

```text
snmp-server view BESFORT-READ iso included
snmp-server group BESFORT v3 priv read BESFORT-READ
snmp-server user besfort BESFORT v3 auth sha-2 256 SIGN-IN-PASSWORD priv aes 128 ENCRYPTION-PASSWORD
```

**HPE Aruba Networking CX.** From the page about
[snmpv3 user](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.15/HTML/snmp_mib/Content/Chp_SNMP/SNMP_cmds/snm-use.htm)
in AOS-CX 10.15. Older versions such as 10.09 only have MD5 and SHA-1: see [below](#a-switch-that-has-only-sha-1). `ro` means read only. SNMP is off until
`snmp-server vrf` switches it on, here for the management port. A password can have up to 32 characters.

**Keep the first line, and before the second.** Without it the switch may also answer everybody who asks over SNMPv1 or
SNMPv2c with the community `public`, which HPE says is there
[as long as you set no other](https://arubanetworking.hpe.com/techdocs/AOS-CX/AOSCX-CLI-Bank/cli_6000-6100/Content/Chp_SNMP/SNMP_cmds/snm-ser-com.htm).
The line ends SNMPv1 and SNMPv2c for all other programs too. If your version doesn't know it, don't go on: ask HPE how to
close them first.

```text
snmp-server snmpv3-only
snmp-server vrf mgmt
snmpv3 security-level auth-privacy
snmpv3 user besfort auth sha256 auth-pass plaintext SIGN-IN-PASSWORD priv aes priv-pass plaintext ENCRYPTION-PASSWORD access-level ro
```

**Juniper EX with Junos.** From Juniper's pages about
[SNMPv3](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/configure-snmpv3.html) and
[SHA-256](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/authentication-sha256-edit-snmp.html),
which is there from version 21.1 on. The group has no view for writing. Set the engine ID before the user, because the
keys are made from it. **If the switch already has SNMPv3 users, leave out the first line:** a new engine ID makes their
passwords invalid.

```text
set snmp engine-id use-mac-address
set snmp view besfort-read oid .1 include
set snmp v3 usm local-engine user besfort authentication-sha256 authentication-password SIGN-IN-PASSWORD
set snmp v3 usm local-engine user besfort privacy-aes128 privacy-password ENCRYPTION-PASSWORD
set snmp v3 vacm security-to-group security-model usm security-name besfort group besfort
set snmp v3 vacm access group besfort default-context-prefix security-model usm security-level privacy read-view besfort-read
```

**MikroTik with RouterOS 7.** From MikroTik's pages about [SNMP](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/snmp/)
and its [communities](https://manual.mikrotik.com/docs/cli-reference/snmp/community/), as they are for version 7.26. The
line that adds the user was tried on a virtual MikroTik with 7.25.3, and the relay read with it. In RouterOS, an SNMPv3
user is called a community. Put the IPv4 address of the computer that runs the relay in place of `RELAY-ADDRESS`.

**It has to be the address that the MikroTik sees.** A relay in WSL, in a container or behind a router that translates
addresses arrives with another one than its own. With a wrong address the MikroTik says nothing, and the relay names the
second password and the allowed addresses as possible reasons. v0.3.1 names only the password.

**This needs RouterOS 7.25 or newer.** SHA-256 for SNMPv3 is there [since that version](https://forum.mikrotik.com/t/7-25-stable-is-released/273987).
The long-term version 7.24 [has only MD5 and SHA-1](https://manual.mikrotik.com/docs/7.24/cli-reference/snmp/community/): update
it, or see [a switch that has only SHA-1](#a-switch-that-has-only-sha-1). `/system/resource/print` shows your version.

**Keep the order.** SNMP is off at first, and there is a community `public` that everybody may read. The first line lets
only the device itself use it, before the last line switches SNMP on. If another program reads with `public`, it stops
working.

**Leave `write-access` at `no`.** With `yes`, somebody who knows the passwords could restart the device over SNMP or run
its scripts.

```text
/snmp/community/set [find name=public] addresses=127.0.0.1/32
/snmp/community/add name=besfort security=private addresses=RELAY-ADDRESS/32 read-access=yes write-access=no authentication-protocol=SHA256 authentication-password=SIGN-IN-PASSWORD encryption-protocol=AES encryption-password=ENCRYPTION-PASSWORD
/snmp/set enabled=yes
```

Then look at `/snmp/community/print detail`. Each other line with `security=none` still answers without a password. Remove
it or limit its `addresses`, unless another program needs it.

`AES` is AES-128 there. Over SNMP, a MikroTik names only the neighbors that speak LLDP, says MikroTik, and not those it knows
from other protocols. MikroTik's page lists no table for power over Ethernet, so the relay may find none.

**What RouterOS 7.25.3 doesn't tell over SNMP:** the names of the VLANs, which ports carry a VLAN tagged, and duplex. The
virtual one names no speed either. The answers say so under `not_offered`. The VLAN for untagged traffic of each port
(`port_vlan`) is there.

**With v0.3.1, `list_interfaces` gets no answer from this RouterOS** and ends with "did not answer in time". The other
questions work.

A backup file of the device can hold both passwords in readable form. Keep it like a password.

## 2. Config

Store both passwords on the computer that runs the relay, first the one for the sign-in, then the one for the encryption.
`besfort` asks for each and shows nothing while you type:

| System | Commands | In the config |
|---|---|---|
| macOS | `besfort secret set keychain:sw1-auth`<br>`besfort secret set keychain:sw1-priv` | `keychain:sw1-auth` and `keychain:sw1-priv` |
| Windows, in the [right terminal](fortigate-setup.md#2-rest-api-admin) | `besfort secret set dpapi:sw1-auth`<br>`besfort secret set dpapi:sw1-priv` | `dpapi:sw1-auth` and `dpapi:sw1-priv` |
| Linux, for the [service](connect.md) or [an AI client](linux-ai-client.md), as root | `besfort secret set systemd:sw1-auth`<br>`besfort secret set systemd:sw1-priv` | `systemd:sw1-auth` and `systemd:sw1-priv` |
| Linux, only to try it in a terminal, not as root | the two below | `env:SW1_AUTH` and `env:SW1_PRIV` |

To try it on Linux, give the relay the passwords for this terminal only:

```sh
read -rs SW1_AUTH && export SW1_AUTH
read -rs SW1_PRIV && export SW1_PRIV
```

Every program that you start from this terminal has them then. Close it afterwards.

If your company keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read both
from there, each as a secret of its own.

`besfort check` says on which day the relay stored the older of the two, and from 180 days on it advises a new one. For
some stores it [doesn't know the day](fortigate-setup.md#2-rest-api-admin).

`besfort init` makes the config file, if there is none yet, and says where it is. To try the relay on Linux, run it as your
normal user, not as root and without `sudo`. Its example and the next steps it prints are for a FortiGate: if you have
none, skip those steps and take the whole `fortigate` part out. Put your switches into one list, next to `fortigate` or
without it, with the names from the table above:

```json
{
  "switches": [
    {
      "name": "sw1",
      "address": "192.168.1.2",
      "user": "besfort",
      "auth_credential": "keychain:sw1-auth",
      "priv_credential": "keychain:sw1-priv"
    }
  ]
}
```

`keychain:` is for macOS. On Windows and Linux, write what the last column of the table above says.

| Setting | Meaning |
|---|---|
| `auth` | `sha224`, `sha256`, `sha384` or `sha512`. Without it: `sha256`. `sha1` only for a switch that has [nothing better](#a-switch-that-has-only-sha-1) |
| `priv` | `aes128` or `aes256`. Without it: `aes128`. AES-256 needs at least SHA-256 |
| `address` | add the port if it is not 161, as in `192.168.1.2:1161` |
| `timeout_seconds` | how long the relay waits for one answer. Without it: 10 |

Makers don't all make the key for AES-256 in the same way. If the switch refuses the encryption with
the right password, try AES-128.

## 3. Check

```sh
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

| Text | What to look at |
|---|---|
| there is no secret under this name | the password of the setting in the brackets: store it under the name from the config. The other devices work without it. Start the relay again afterwards |
| did not answer in time | the address, a firewall in between, or the list of allowed addresses on the switch. With a community: it is wrong, or the switch only takes SNMPv3. When the text goes on with "It told its id before": the second password and `priv`, or the allowed addresses |
| the name ... is not known, or the name server could not say where it is. In v0.3.1: the address of the device can't be found or reached | the name in `address`, or the name server of this computer. The IP address works without one |
| the relay can't reach ..., or the address in the settings can't be used | the network of this computer, and the address and the port in the config. In v0.3.1 it is the same text as in the row above |
| did not give the whole answer in time. In v0.5.0: context deadline exceeded | the switch answers, but slowly, or it is [very large](#a-large-stack). Ask again when it is less busy |
| nothing answers at this address and port | SNMP is off on the switch, or the address or the port in the config is wrong |
| does not know this user | the user name |
| refuses the sign-in | the first password and `auth` |
| can't decrypt the request | the second password and `priv` |
| does not allow this user with sign-in and encryption | the security level of the user, `authPriv` |
| does not even tell its name | the read view of the user, or of the community |
| another device answers at this address | whether the switch was replaced or set up again. If so, start the relay again. If not, find out who has this address now |

A switch that says `ok` answers with its name. That doesn't mean yet that the user may read everything else. Ask
the questions below to see that.

**Still no answer?** Go through these in order:

1. Is SNMP switched on, also for the port or the network that the relay comes from?
2. Does the switch allow the address of the relay's computer?
3. Does a firewall between the two let UDP port 161 through?
4. Is the user stored on the switch, with both passwords? Some switches forget it when their SNMP id changes. Then
   make the user again.

## 4. Ask

**Without any AI:** `besfort review --device sw1` looks through the ports and says what to fix. When a check has no answer for
some of them, the report starts with it, and the command ends with exit code 3. With `systemd:`, let systemd start it, for the
[service](connect.md#linux) or for [an AI client](linux-ai-client.md#2-a-user-for-the-relay).

Connect your AI client as in the [guide for Claude Desktop](claude-desktop.md). On Linux, take
[the way that keeps the passwords from the client](linux-ai-client.md). Then start with these:

- "Which ports of sw1 are down, and since when?"
- "Review sw1. What should I look at first?"
- "Which ports of sw1 have errors, and does it go on now?" The relay looks twice for this, 10 seconds apart.
- "Which ports of sw1 can be free?" Look at the socket before you use one: a computer that is off looks the same.
- "What is connected to sw1, and on which port?"
- "Where is the device with the hardware address 00:1b:21:aa:bb:cc plugged in?" This asks all switches at once.

An answer can have the list `not_offered`. It names what the switch gave no data for: it doesn't
have it, or the user may not read it. Then look at the read view of the user on the switch.

**What the relay can't read:**

- the configuration of the switch, its log, and who changed something
- what only the maker's own tables hold, such as temperature, fans, licences or a stack in detail
- hardware addresses in every VLAN on every switch. Some makers show them for one VLAN only. The answer then
  says so in `not_offered`
- a neighbor's port for sure, when the switch doesn't tell all descriptions of its interfaces. Somebody can have typed
  the name of one port as the description of another one. The answer then has "the descriptions of some interfaces" in
  `not_offered`, and the review says so at the ports with many devices.
- neighbors that don't use LLDP. On some switches LLDP is off at first

## A large stack

Tried with a simulated stack of 500 ports with 100 VLANs and 5,000 hardware addresses. The relay asks one question after the
other, so the time depends on how long the switch needs for each one:

| | 20 ms for each answer | 100 ms | 300 ms |
|---|---|---|---|
| VLANs, or neighbors | 2 seconds | 11 seconds | 32 seconds |
| ports | 8 seconds | 38 seconds | almost 2 minutes |
| ports with errors, which it reads twice, 10 seconds apart | 19 seconds | 55 seconds | not in time |
| hardware addresses | 10 seconds | 50 seconds | not in time |
| port of one device | 11 seconds | 53 seconds | not in time |
| review | 22 seconds | 107 seconds | not in time |

- The relay waits 2 minutes at most. After that there is no answer, but an error that says so. The search for the port of one
  device gives each switch half of the time, so that the others get their turn, too.
- A list shows 100 lines at once. When there are more, the answer says so and how many there are in all.

## A switch that has only SHA-1

First look whether a newer software of the switch has SHA-256. If not, make the user on the switch with SHA-1, often called
only `sha`, and with AES-128. Then say so in the config, for this one switch:

```json
{
  "name": "sw3",
  "address": "192.168.1.4",
  "user": "besfort",
  "auth": "sha1",
  "auth_credential": "keychain:sw3-auth",
  "priv_credential": "keychain:sw3-priv"
}
```

So far, this was tried with a simulated switch and with the SNMP service of a Linux computer, not with a real switch.

**How safe is it?** Much safer than SNMPv2c: the answers are signed and encrypted, and no password goes over the network.
SHA-1 is old, and attacks on it are known. In 2011, the people behind the standards of the internet saw
[no sign](https://www.rfc-editor.org/rfc/rfc6194.txt) that they reach the way SNMPv3 uses it, and we know of none since. But
NIST, the office for standards of the USA, wants SHA-1
[gone by the end of 2030](https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm). So don't
buy a switch today that has nothing better.

`besfort check`, the status and the review of the switch say each time that it signs in with SHA-1. The relay never takes it
by itself, and it never takes MD5.

## Older switches: SNMPv2c

**SNMPv2c protects nothing.** The community, which works like a password, and every answer go over
the network readable. Use it only if the switch has no SNMPv3 at all, on a network for management that
nobody else is in, and with a community that can only read. The relay takes it only when you say so
for this one switch:

```json
{
  "name": "sw2",
  "address": "192.168.1.3",
  "allow_unencrypted_snmp_v2c": true,
  "community_credential": "keychain:sw2-community"
}
```

`besfort check` and the status of the switch then say each time that the connection is readable.
SNMPv1 doesn't work.

## What the relay never does

It sends only the three SNMP requests that read: Get, GetNext and GetBulk. The code can't build a
request that sets a value.
