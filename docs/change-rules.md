# Change a firewall rule from the chat

The relay changes nothing by default. If you turn it on, it can make changes, one at a time, after you approve each one.

It needs relay v0.7.0 and server v0.4.0 or newer. Relay v0.7.0 and v0.7.1 only change the comment of a rule (on a FortiGate), log every session of a rule, and switch a rule off. There, somebody approves switching a rule off, and taking a change back, at the relay's own computer. The rest needs relay v0.8.2 and server v0.5.0 or newer.

| | FortiGate | OPNsense |
|---|---|---|
| Add a rule, delete it, move it | yes | yes |
| Change source, destination, service or port, action | yes | yes |
| Change NAT and the schedule of a rule | yes | no |
| Put security profiles on a rule or take them out | yes | no |
| Change the comment or the description | yes | yes |
| Change the logging | yes | yes |
| Switch a rule off or on | yes | yes |
| Add, change or delete an address, a service, or a group of them | yes | no |
| Add, change or delete an alias: hosts, networks, ports, or a group of aliases | no | yes |
| Change where an alias gets its list from: a web address, countries (GeoIP) or networks by their number (BGP ASN) | no | yes |
| Change [any other setting](#change-any-other-setting), and add, delete or move entries of other tables, when you switch that on. Not in v0.12.0 and older | yes | no |
| How you approve each of them, also taking it back | with your passkey on the page "Changes", or at the relay's own computer | the same |

The relay can [take back](#take-it-back) a change that ended as `done`, as long as nobody changed the same thing since. It can't take back a change
that ended as `different`, or a setting whose preview says that it can't be taken back. Then somebody puts the old value back by hand.

**Versions:** The changes are made for FortiOS 7.4 from 7.4.14 on, and for OPNsense 26.7 from 26.7.11 on. They work on other versions, too. Then the preview says so: `Besfort was made for OPNsense 26.7. This one has 27.1. Please check the preview before you approve`.
An OPNsense before 26.7 is the exception: the relay can't read its rules, so it changes nothing there.

**Fields that the relay doesn't know:** A newer version can have some. The preview names them, without their values, and says what happens to them:

- When you change or move something, they stay as they are.
- When you delete something and take that back, they come back as they were.
- When you add something, the device sets them by itself.

The relay can't say what such a field does. So look at it on the device before you approve.

When a field is missing that the relay needs, it changes nothing and names the field. It needs those that say what a rule does, where it stands,
and whether it lets the relay itself through.

On a FortiGate, one change can also add a new rule and delete an old one. The new one comes first, because the FortiGate can give a new rule the number of
a deleted one.

A new rule and what it needs can be one change, with one approval: the aliases on an OPNsense, the addresses and services on a FortiGate. Taking it back removes all of it, except what something else uses by then.

A rule on a FortiGate takes a security profile that another rule has already, or one that FortiOS brings along, such as `default`. The relay makes no profiles.

**How it goes:** You ask the assistant. The relay shows you what it would do, and you approve it with your passkey on the page of your Besfort server. Then the relay keeps a backup of what the change touches, makes the change, and looks again. When the device refuses a later step of a change, or when it can't see on an OPNsense how the change ended, it tries once to undo it, without asking again.

## Before you turn it on

- **A change can lock the relay out of the firewall.** Then somebody has to go there and change it back.
- **The relay needs a second key,** one that may change what you want the relay to change: firewall rules, and also aliases, or addresses and services. Let it work only from the relay's address.
- **On an OPNsense, the relay applies everything that is saved there,** also what somebody else saved and didn't apply yet.
- **The relay has to run as [a service on Linux](connect.md#linux),** connected to a Besfort server that has the page "Changes".

## Turn it on

**Not in v0.12.0 and older:** one command does it for a FortiGate. In these versions, and for an OPNsense, [do it by hand](#1-make-a-second-key).

1. Make a [second key on the FortiGate](#1-make-a-second-key), with only the rights that stand there. You don't have to store it.
2. On the relay's computer, start `sudo /usr/local/bin/besfort changes on` in a terminal.
3. Answer its questions: which FortiGate, what may be changed there, and the second key. The key isn't shown while you paste it.

The command looks whether the FortiGate takes the key, whether it is another one than the key for reading, and which rights it has. It
stops when a right is missing. It also tries some areas that the key doesn't need, such as admins and VPN, and names those that the key
can read. It doesn't try all of them. It only reads, so whether the key may also write shows at the first change that you approve.

Then it shows what it would write into `changes.json`, and asks. When you type `yes`, it stores the key encrypted, as the other keys,
tells systemd about it, and writes the file. What stood in the file stays. When the command can't understand the file, or when you stop
before the `yes`, it changes nothing. At the end, it asks before it restarts the relay. This one restart is needed, because systemd
hands a new key only to a service that starts. After that, [add your passkey](#3-add-your-passkey).

**Turn it off:** `sudo /usr/local/bin/besfort changes off fw1`, also for an OPNsense. Without a name, it is for
all devices. This counts at once. When the relay that runs read the file only at its start, for example because it is an older version,
the command says so and asks before it restarts it. Changes that wait there end, and nobody can approve them any more, also when you turn
changes on again. One that has begun goes on to its end. Then delete the second key on the device.

Both commands work only as root, at the relay's own computer. No chat and no Besfort server can start them.

## 1. Make a second key

The first key stays, and the relay goes on reading with it. It uses the second key only to send a change that you approved.

**It has to be another key,** not the first one under a second name. When a FortiGate has the same key for both, changes are off on all
devices, and the relay goes on reading. Its log and `besfort approve`
name the FortiGate:

```text
changes.json: fw1 has the same key for reading and for changes. Changes are off until it has a second one.
```

Then make a second key as below, store it under the name that stands in `changes.json`, and restart the relay. The first key should
[only read](fortigate-setup.md). If it may change something, give its API admin the profile for reading.

- **FortiGate:** an admin profile that may only change policies, and addresses and services, made in the CLI as below, a
  [REST API admin](fortigate-setup.md#2-rest-api-admin) with this profile, and the relay's address as trusted host.
- **OPNsense:** a group with the rights **Firewall: Rules** and **Firewall: Alias: Edit** and nothing else, a user in it, and an API key for this user. Put the relay's address into **Source Networks** of the group.

```text
config system accprofile
    edit "besfort-change"
        set fwgrp custom
        config fwgrp-permission
            set policy read-write
            set address read-write
            set service read-write
        end
    next
end
```

A key without **Firewall: Alias: Edit** works too. Then the OPNsense refuses a change of an alias. The same goes for a FortiGate without
the two lines for `address` and `service`.

**Not in v0.11.0 and older:** before the relay deletes an alias on an OPNsense, it also looks at the Source NAT rules. For this, the
**first** key, the one for reading, needs the right **Firewall: NAT: Source NAT** as well. Add it to
[the group of that key](opnsense-setup.md#1-the-user-and-the-key). Without it, the relay deletes no alias and says which right is missing.
That also goes for taking back a change that made an alias. When a Source NAT rule uses the alias, the relay names the rule, and the alias stays.
This counts too when the rule is off, or when the mode for Source NAT doesn't use it now.

**With `besfort changes on`, you are done here.** The rest of this step and step 2 are for doing it by hand.

Store the key under a name of its own. The command asks for it:

```sh
sudo /usr/local/bin/besfort secret set systemd:fw1-change
```

Then run `sudo systemctl edit besfort`, and add a line for it below the ones of [the other keys](connect.md#linux). Without
this line, the relay doesn't start any more once changes are on:

```ini
LoadCredentialEncrypted=fw1-change
```

## 2. Write the file by hand

As root, make the file `changes.json` next to the relay's config. Name only the devices that you want to change:

```json
{
  "fortigate": [{"name": "fw1", "credential": "systemd:fw1-change"}],
  "opnsense": [{"name": "fw2", "user": "KEY", "credential": "systemd:fw2-change"}]
}
```

With `"only_at_the_relay": true` in this file, a passkey is not enough: somebody approves each change at the relay's own computer.

Only root may write the file, and only the relay's user may read it. Otherwise the relay doesn't start:

```sh
sudo chown root:besfort /etc/besfort/relay/changes.json
sudo chmod 640 /etc/besfort/relay/changes.json
sudo systemctl restart besfort
```

When the relay can't understand the file, for example because a comma is missing, changes are off and it goes on reading. Its log says what is wrong.

`root:besfort` is for a relay that runs under the user `besfort`. With another user, put the group of that user there.

A relay that runs with changes on looks at this file again before each change. When a device is no longer
in it, or when the file is gone or can't be read, the relay changes nothing there from then on. A new device or another key needs a restart.

**Turn it off by hand:** delete the file, restart the relay, and delete the second key on the device.

## 3. Add your passkey

1. Make a passkey on the page "Changes" of your Besfort server. It shows a code.
2. On the relay's computer, start `sudo /usr/local/bin/besfort --config /etc/besfort/relay/config.json approver add`. Compare the whole code, then type its first four characters.
3. The relay knows the passkey at once when the command says so. Otherwise, and in v0.12.0 and older, restart the relay: `sudo systemctl restart besfort`.

**You have a passkey here already?** The new one takes its place, in the same step. The command asks first, and keeps the old one, too,
when you type `yes`.

**Leave out `--page`.** `approver add --page ADDRESS` is for a page for approving that has another address than your Besfort server.
The person makes the passkey on the page "Changes" of the Besfort server, which leads to this address. No published version of the
server leads there.

### Let two people sign

**Not in v0.12.0.** With `"signatures": 2` in `changes.json`, a change starts only after two people signed it with their passkeys: the one who
asked, and another one. Each signs the same text, in any order. Taking a change back needs both, too.

1. Add a passkey for each of them, as above. One person with two passkeys is still one person.
2. As root, write the line into `changes.json`, next to what stands there, and restart the relay:

```json
"signatures": 2
```

- **The relay checks both signatures itself,** with the passkeys in its own file. No Besfort server can leave out the second person.
- **The relay asks nobody.** It only checks. Showing a waiting change to the second person is part of [Besfort Cloud](https://besfort.ai).
- **Everybody with a passkey in this file can open each change** on the page, when they have its number, and can also end it while it waits.
- **Both have 10 days,** and not 24 hours. Right before the change, the relay still reads everything again, and changes nothing when something is different.
- **An administrator at the relay's own computer can approve a change alone,** for example when the other person is ill. The text of each
  change says so, and the record names who did it.
- **With `"only_at_the_relay": true` in the same file, no second person is needed.** The relay then refuses every passkey, and one administrator
  approves each change alone, at the relay's own computer. So leave that line out when two people have to sign.
- **With another number of signatures, nobody can approve what waits already.** These changes don't end: they stay in the list until their time
  is over, and count toward the 100 that can wait for each person (20 in v0.12.0 and older). Put the number back within that time and restart the relay, and they can be
  approved again. A signature that was there still counts. If you don't want that, end them, and ask for them again. `1` is the same as no such line.
- **A signature starts a change only once.** When both signed and the change did not start, for example because another change of the device had
  no end yet, one of the two opens the page again and signs once more. The text then says which attempt it is. The signature of the
  other person still counts, but the old ones alone start nothing.
- **The page shows only signatures that count.** While a change waits, somebody whose passkey was taken away since doesn't stand there.
- **Ask your AI client who still has to sign.** The answer names the user, another person, or both.

## 4. Ask

- "Log rule 5 on fw1."
- "Switch off the rule Old test on fw2."
- "Add a rule on fw2: 192.0.2.0/24 from LAN to 198.51.100.7, TCP port 8443, right before Default allow."
- "Move the rule Block guests on fw2 to the top."
- "Add a rule on fw1 right before Guests: from lan to wan1, source Office, service HTTPS, allow, with NAT."
- "Allow the new printer 192.0.2.61 on fw2 from the network Office, TCP port 8443. Make an alias for it."
- "Take 198.51.100.7 out of the alias Partners on fw2."
- "The list for the alias Blocklist on fw2 has a new address: https://lists.example.com/drop.txt"
- "Add the address 192.0.2.61 as Printer 3 on fw1, and put it into the group Printers."

**Repair what a review found:** "Review fw1, and repair what you can." On a device with changes, some findings
of the review bring the one change that repairs them:

| The finding | The change |
|---|---|
| A rule logs nothing | Log all sessions |
| A rule is switched off or has run out | Delete it |
| An earlier rule hides a rule, and both do the same | Delete the hidden one |
| On a FortiGate, a rule has no protection, and all protected rules for the same kind of traffic use the same profiles | Give it these profiles |

Nothing happens by itself. The assistant prepares each change when you ask for it, one at a time, and you approve it like every other one.

For a server that is open to the internet, only rules with IPS or a web application firewall count as protected. The rule gets all
profiles that they share, not only IPS. A profile that it has already stays, and so does its SSL inspection. As long as the FortiGate
doesn't look into encrypted traffic, IPS sees little of HTTPS. [How to set that up](checks.md#fgt-011-a-server-open-to-the-internet-has-no-protection-against-attacks)

When only you can know what is right, the finding has a question instead, such as who needs a service from outside. The relay also asks
when another rule opens encrypted traffic, because then every computer needs the certificate of the FortiGate, or the FortiGate needs the
one of the server. It asks when a rule to a server has another SSL inspection than the protected ones, or another profile of the same kind,
and when two rules don't have the same inspection mode. It asks when it can't compare the protection of the other rules, for example when
one has a profile group or a web application firewall. And it asks when an OPNsense doesn't send all settings of the rule that hides
another one. That is so for rules in the old form and for those that the OPNsense makes itself. A finding about something that the relay
doesn't change, such as a port forward, has neither. The review of a backup file has neither, too.

A rule can be switched off for a reason. So look at each one before you approve that it goes. The relay can still refuse such a change,
for example when the rule could let the relay itself in.

On a FortiGate, a rule takes interfaces and schedules that the device has already. The relay makes
addresses for one IPv4 address or a network, and services with TCP and UDP ports. A new rule has no
security profiles and logs only security events, unless you ask for more.

On an OPNsense, a new rule takes any interface that `list_interfaces` shows with an `id` (in v0.12.0 and older, only one that another rule
uses already). When no rule in the new form names this interface yet, the preview says so. Then check that it is the right one. When the interface is gone
by the time of the approval, or leads somewhere else, the relay changes nothing and names it. A group of interfaces only works when another rule
uses it already. A rule only moves among rules of its own kind:
those for several interfaces, those for a group of interfaces, and those for one interface.

An alias, an address or a service counts in every rule that uses it. So the relay names such rules in its text. It deletes only what
nothing else uses.

**An alias that fetches its list.** On an OPNsense, the relay can change the web
addresses of a URL table, the countries of a GeoIP alias, and the numbers of a BGP ASN alias, and also the description. It makes and deletes no such alias.
The preview has the address before and after, and says what nobody can see there:

- The firewall fetches the list by itself. Nobody sees in the preview what is in it, not even the relay.
- The new address counts as soon as the change is loaded. After that, the list can change at any time without an approval. When the firewall has a
  time for that, such as every 12 hours, the preview names it.

The relay leaves such an alias alone in these cases. Then change it on the device:

- Its address has a sign-in, a `?`, or a part that looks like a key. The preview would show it. The same goes for a new address.
- The alias has a user name, a password, or something in a field that the relay doesn't know.
- A rule with this alias could be about the relay's own way, for example a rule for every port. Nobody knows whether the list has the relay in it.

On a FortiGate, what belongs to the FortiGate itself, such as `all`, stays as it is. The relay changes only the
comment of an address or a service that something other than rules and groups may use, such as a VPN, of an address that routes may use
(`allow-routing`), and of one in another form, such as an address with a name of the DNS.

A change can be approved for 24 hours, and once. With [two signatures](#let-two-people-sign), it is 10 days. It also waits while the relay starts again or gets an update.

Right before the change, the relay reads everything again: the rule, its place, and the interfaces, addresses, services, schedules or
aliases that it uses, with what is in them. If one of them is different, the relay changes nothing and names it. Then ask the assistant to
prepare the change again. The text that you approve names what the relay can't look into, such as a security
profile, a user group or a gateway.

- **Several changes can wait,** up to 100 for each person (20 in v0.12.0 and older). In v0.8.2 and older, a newer one ends the one before on the same device.
- **You want it another way?** Say so while it waits: "No, make it 192.0.2.62 instead." The new one takes the place of the old one.
- **You don't want it any more?** "Forget the change on fw1."
- **What became of them?** Ask in any chat: "What became of my changes?" You get those that wait, and the others of the last 7 days.

At the relay's computer, this approves a change:

```sh
sudo systemd-run --pty --wait -p User=besfort -p StateDirectory=besfort -p StateDirectoryMode=0700 -p LoadCredentialEncrypted=fw1 -p LoadCredentialEncrypted=fw1-change /usr/local/bin/besfort --config /etc/besfort/relay/config.json approve NUMBER
```

Write one `-p LoadCredentialEncrypted=NAME` for each key of the devices in `changes.json`, the first and the second one. `User=besfort` is
the user of the relay's service. With another one, put that name there. Without `NUMBER`, it lists what waits.

## Change any other setting

**Not in v0.12.0 and older.** On a FortiGate, the relay can also add, change, delete or move an entry of other tables, such as a route, or
change a page of settings, such as the time servers.

**This is off, also where changes are on.** To switch it on for one FortiGate:

1. Give the profile of the [second key](#1-make-a-second-key) read and write access to the areas that you want to change, for example Network, and to
   no others. The preview names the right that a change needs. When the key doesn't have it, the FortiGate refuses the change, and the relay names it again.
2. As root, write `"any_setting": true` into `changes.json`, and restart the relay:

```json
"fortigate": [{"name": "fw1", "credential": "systemd:fw1-change", "any_setting": true}]
```

`besfort changes on` looks only at the rights for rules, addresses and services. So it takes this line out and says so, and it says of a key with more
rights that it has too many. Write the line again afterwards.

Then ask, for example: "Set the gateway of route 2 on fw1 to 192.168.1.9." The assistant takes the names of the FortiGate for the table and its
fields, as [`read_settings`](any-setting.md) shows them, in exactly that spelling. Each entry is a change of its own. You approve it like every other change.

- **Add:** What you don't name gets the FortiGate's own default value. The preview lists the fields that you gave, and the new entry is in use
  at once. A name or number that is there already is refused. Afterwards, the relay reads the new entry. If the FortiGate itself put something
  into it that the relay always refuses, the relay deletes the entry again. It does the same when the FortiGate refuses to put the new entry at its place.
- **Delete:** The relay first asks the FortiGate what uses the entry. If something does, it says where, and sends nothing. It also sends nothing
  when the FortiGate doesn't say whether the entry is used.
- **Take a delete back:** The entry comes back with the same name or number, its values and its lists. A password or key in it is gone for good, because the
  relay never reads one out. Then the first line of the preview says that the entry can't come back complete, and names the fields.
- **Move:** Only in tables where the FortiGate goes by the first entry that fits, such as `router/policy` or `firewall/shaping-policy`.
  Only there, you can also say where a new entry goes.

**Read the first lines of the preview.** They say what is special:

| It says | What it means |
|---|---|
| `The relay hasn't tried this kind of change on a real FortiGate` | This stands in every such preview. Compare it with the FortiGate, and choose a time when a mistake does little harm |
| `Not tried on this version` | This FortiGate has another version than the one that Besfort was made for |
| `Can't be taken back, because ...` | The relay can't write the value that is there now. Note it down first |
| `The deleted entry can't come back complete ...` | The relay can't read these fields, for example a password. Have their values ready before you approve |
| `The relay may lose this firewall` | The change can cut the way to the FortiGate or to the Besfort server. The relay doesn't take it back by itself. Make it only when somebody can reach the FortiGate another way and put the old value back there |

**Afterwards, the relay compares the whole entry,** not only what you changed. When something else is different, the change is `different`, and the
relay names the fields. It can't compare a field with a secret, or one that the FortiGate doesn't send. The preview names these, too.

**The relay can't take back a change that ended as `different`.** This can also happen when the FortiGate itself adjusts another field to the new
value. The preview can't know that before. Look at the entry on the FortiGate. If you don't want it like this, put the old values back there by
hand. At the relay's computer, [`approve --show NUMBER`](#take-it-back) shows the old value of what you changed, and where the backup is. The
backup has the other fields of the entry as they were, without secrets and without what the FortiGate didn't send. Do this before the next change
on this FortiGate, because the relay then removes this backup.

**The relay always refuses these:**

- A password, a key, or a field that it can't tell apart from one. Its value is also not in the backup and not in the record.
- Accounts and everything that gives rights: admins, API keys, profiles, users, groups and sign-in servers. Also the servers for mail and SMS (`system/email-server`, `system/sms-server`), because the FortiGate can send sign-in codes through them.
- High availability, also single fields about it in other tables, such as `ha-priority`. Certificates, the license, the firmware, and a restart.
- Everything that is a command or runs one, such as scripts and automation.
- Who reaches the FortiGate itself, such as `allowaccess` of an interface, the serial console (`system/console`), or whether a FortiAnalyzer may read its configuration (`access-config`).
- The settings of an IPsec VPN tunnel, and a list inside an entry, such as the interfaces of a zone.
- An entry that it can't read, or one with a slash, a backslash or one of `% ? # ;` in its name.
- To delete an entry that has a value of its own in one of these fields, such as `allowaccess`, because the relay couldn't put it back.
- To delete an entry that the relay couldn't make again under the same name or number: one with more than 79 characters, with one of `< > ( ) " ' &` or with a blank at the start or end in its name, or with the number 0.
- To delete an entry when a new one needs a field that the relay can't read or never writes, such as a required password, or a required web address with a password in it. The relay couldn't make the entry again without it. This also counts for a field inside a list of the entry.
- A short form or another spelling of a name. The relay compares with the name that the FortiGate itself gives a table, a field and a choice.
- A text that only stands in the place of a hidden value, such as `(secret, not shown)`, `ENC ...` or `********`.
- Every such change while `hide_users_and_public_addresses` is on for this FortiGate, because the preview would show what that hides.

For rules, addresses and services, it takes its own words, with their own checks.

## Take it back

Ask for it: "Take back the last change on fw2." You approve it like the change itself. At the relay's computer, it is the same line with
`approve --back NUMBER` at its end. The relay keeps the backup of the last change on each device.

A deleted rule comes back with its place and its number or ID. Its counters begin at 0.

The relay takes back only a change that ended as `done`. After one that ended as `different`, do it by hand.

By hand: `approve --show NUMBER` says what the value was before and where the backup is. Put it back on the device. You need this, too, when the device lost a field of a deleted rule in an update. Then the relay can't bring the rule back as it was.

## When something goes wrong

| It says | What to do |
|---|---|
| `nobody knows yet how change ... ended` | Wait 6 minutes. The relay looks again, and changes nothing else on this device until it knows |
| `... changed since the preview` | Nothing was changed. Ask for the change again and read the new text |
| `another version of the relay prepared this change ...` | The same |
| `... has the same key for reading and for changes ...` | [Make a second key](#1-make-a-second-key) for this FortiGate |
| `the FortiGate sent only a part of the values ...` | Nothing was prepared. Give the profile of the first key read access to what the text names, then ask again |
| `changes are off on this device now` | Somebody turned them off. [Turn them on](#turn-it-on) again if you want that |
| `changes are off now, because the relay can't use its file changes.json ...` | `besfort approve` [at the relay's computer](#4-ask) says what is wrong. Repair the file |
| `changes.json names another key for this device since the relay started ...` | Restart the relay: `sudo systemctl restart besfort` |
| `the last day of this passkey is over` | Nothing was changed. Take the line `app_passkeys_until` out of `changes.json` and restart the relay, or approve at the relay's own computer. Without this line, all older passkeys without a `page` count again. Take out those that you don't want |
| `the last day of the passkeys without a page of their own is over ...` | No passkey was added. Take the line `app_passkeys_until` out of `changes.json`, restart the relay, and start `approver add` again. If no passkey waits then, make a new one first. Without this line, all older passkeys without a `page` count again. Take out those that you don't want |
| `another person already has this passkey ...` | No passkey was added. One passkey counts for one person only. This person makes one of their own on the page "Changes", then start `approver add` again |
| `passkey ... and passkey ... are the same key under two people ...` | Changes are off until you repair `changes.json`. The numbers count the entries in `passkeys` from the top. Take out the one that is wrong, then restart the relay if it started with this file |
| `the relay doesn't know this passkey for this person` | Nothing was changed. Add the passkey of whoever signs, [as above](#3-add-your-passkey) |
| `the passkey signed something else` | Nothing was changed. The text of the change is another one by now, for example after an attempt that did not start. Open the page of the change again, read it, and sign it there |
| `this person signed already. Now another one has to` | Nothing was changed yet. [A second person](#let-two-people-sign) signs the change with their own passkey |
| `another person signed already. Now the one who asked has to` | Nothing was changed yet. The person who asked for the change signs it |
| `the other person signed with this very passkey ...` | Nothing was changed. Each of the two needs a passkey of their own |
| `the settings of the relay changed since the preview ...` | Nothing was changed. End this change and ask for it again. Or put the [number of signatures](#let-two-people-sign) back as it was, and restart the relay |
| `changes.json: signatures: it has to be 1 or 2` | Changes are off. Repair this line, then restart the relay |
| `the passkey was used on a page with another address` | Nothing was changed. Approve on the page "Changes" of the server whose address is `app` in `changes.json`. Most passkeys have no `page` in this file. One that has it counts only at the address in `page`, and not at `app` |
| `different` | Look at the device: what the change touches is neither as before nor as approved. The relay can't take this change back. To undo it, put the old value back on the device [by hand](#take-it-back) |
| `this rule could let the relay itself in` | Change this rule on the device. The relay leaves it alone, because it could lock itself out |
| `after this change, the relay might not reach its Besfort server ...` | Make this change on the device. The relay leaves it alone, because it could cut itself off |
| `this rule has settings that a rule that denies may not keep ...` | Switch the rule off, or put a rule that denies before it. Both can be taken back |
| `Besfort was made for ... This one has ...` | The device has another version. Compare the preview with the device, and approve it only when both say the same |
| `the relay can't read which version this device has ...` | Change it on the device |
| `the relay changes rules only on the versions in its guide` | This comes from relay v0.9.1 or older. [Update the relay](update.md), or change it on the device |
| `the device did not say what the content of this alias is` | The alias fetches its list, and its address can hold a password or a key. Change it on the device |
| `the relay found no interface ... on this device` | Ask for the list of interfaces, and take the `id` from there. When it was there at the preview, somebody took it away since |
| `the device sent this one without the field ...`, `with a field whose name ...` or `the field ... in a form` | Change it on the device |
| `the device sent the field ... in a form that the relay can't put back ...` | Delete it on the device |
| `the device no longer sends the field ...` | Make the rule again on the device. The backup has what it said |

Every change stands in the [record of calls](tools.md): who asked, who approved, what was sent and what the device answered.
Of an answer that is long or holds something that the relay doesn't show, only the length and the SHA-256 stand there.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
