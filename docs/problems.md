# When something doesn't work

Look for what you see, then read what to do. The relay's own messages mostly say it too. Start with this
command. It asks every device in your config once. For a switch, the [switch guide](switch-setup.md#3-check) has the
messages, for Veeam the [Veeam guide](veeam-setup.md#4-what-the-check-says), for Microsoft Entra [its guide](entra-setup.md#6-what-the-check-says),
and for Azure [its own](azure-setup.md#4-what-the-check-says):

```sh
besfort check
```

If a domain controller refuses the account, [correct that first](active-directory-setup.md#3-the-relay), then run it
again: each try with a wrong password counts.

## The program doesn't start

| What you see | Why | What to do |
|---|---|---|
| macOS or Windows warns you, or refuses to start it | The programs have no signature from Apple or Microsoft | [Check that it is the file we built](start.md#1-download). Then allow it. macOS: System Settings > Privacy & Security > [Open Anyway](https://support.apple.com/en-us/102445). Windows: right-click the downloaded zip, Properties, tick Unblock, and [unpack and copy it again](start.md#2-unpack) |
| `besfort: command not found`, or PowerShell says that it doesn't know `besfort` | The terminal doesn't know the folder of the program | On Windows, type the line with [`Set-Alias`](start.md#2-unpack) in each new window. Elsewhere, write the whole path or [add the folder to your `PATH`](../README.md#install) |
| `config: open ...: no such file or directory`, on Windows `The system cannot find ...` | There is no config yet, or it is in another place | Run `besfort init`, or name the file with `--config`. As root, and on Windows as Administrator, the relay looks [in another folder](claude-desktop.md#where-things-are) |
| `this user may not read it` behind the name of the config. In v0.5.0 only `permission denied`, on Windows `Access is denied` | Another user made the file, for example root for a service | A command of yours: run it as this user, for example with `sudo`. A service: give its user the right to read the config, as in step 1 of the guide for [Linux](connect.md#linux) or of the one for a [container](container.md) |
| `is missing` behind the name of a setting | The config doesn't have this setting | The message says what belongs there, in v0.5.0 not for each one. The guide of the device shows a whole example |
| `the code was not used, because there is no config` | `besfort connect` needs the config first | Run `besfort init`, enter your devices, and run the same command again. The code is still good, as long as its time isn't over |
| `line 5: ...` behind the name of the config | There is a mistake in this line of the config, and the message says which | Correct it, and run `besfort check` again |

## The key

| What you see | Why | What to do |
|---|---|---|
| `credential must begin with keychain:, dpapi:, systemd:, env:, file:, openbao: or infisical:` | The key itself is in the config, or a name without its beginning | The config only says where the key is. [Store the key](fortigate-setup.md#2-rest-api-admin) and take it out of the file. If the file was shared, make a new key |
| `credential in env: there is no secret under this name` | This terminal doesn't have the key. It is only in the one where you typed it | Enter it again in this terminal |
| `credential in env: the variable is empty`, in v0.4.0 `the secret is empty` | Nothing was pasted before you pressed Enter | Enter the key again |
| The same two with `keychain:`, `file:` or `systemd:` | The key was not stored under the name in the config, or stored for another user | Compare the names. [Store the key](fortigate-setup.md#2-rest-api-admin) as the user who runs the relay |
| `this place for keys is not on this system`, in v0.1.0 `secret backend not available` | `keychain:` is for macOS, `dpapi:` for Windows, `systemd:` for Linux | Use the one for your system |
| `CREDENTIALS_DIRECTORY is not set` | On Linux, only a service can read a key stored with `systemd:` | [Let systemd start the check](connect.md#linux). Do you only want to try the relay? Then do [step 4 of the start](start.md#4-tell-the-relay-about-your-fortigate) as your normal user, not as root |
| `HTTP 401: token refused` | The key is old or wrong, its admin is off, the FortiGate doesn't expect this computer, or it is just starting | Compare the admin's trusted hosts with the address of this computer. Over a VPN it is often another one. After a start of the FortiGate, wait until it is up, then restart the relay |
| `HTTP 429` | The FortiGate blocks this computer for a while | Wait. [How long, and why](fortigate-setup.md#4-check) |
| `HTTP 403: permission denied` | The admin's profile can't read this area | [Compare the profile](fortigate-setup.md#1-admin-profile) |
| `the user of the key needs the right` | On an OPNsense, the group of this user doesn't have the right, or its **Source Networks** leave out the address of this computer | Compare both [with the guide](opnsense-setup.md#1-the-user-and-the-key). Over a VPN the address is often another one |

## The FortiGate doesn't answer

| What you see | Why | What to do |
|---|---|---|
| `the relay can't reach` | The address or port is wrong, the FortiGate is off, or something is in between | Open the address from the config in a browser on the same computer. If that doesn't work either, it isn't the relay. The browser may go through your company's proxy. The relay asks a FortiGate directly |
| `did not answer in time` | Something took the connection, but the answer didn't come. The FortiGate is too slow, or something else is at that port | Wait and try again. The relay [waits a moment itself](fortigate-setup.md#4-check) before it asks again |
| `the name ... is not known in the relay's network` | This computer can't look up the name | Use the IP address |
| `the name server of the relay's computer could not say where ... is` | The name server doesn't answer, answers with an error, or none is set on this computer | Check it, or use the IP address |
| `expired on`, or `is not valid before`. In v0.3.1 `the device's certificate is expired or not valid yet` | The message shows the date of the certificate and what the clock of this computer says (not in v0.3.1). One of them is wrong | Is the clock wrong? [Set it](#the-clock-of-the-computer). If not, the FortiGate needs a new certificate |
| `is signed by an authority whose own certificate` (not in v0.3.1) | The certificate of the FortiGate can be in order, but the one of your authority is out of date, or one between the two | Is the clock wrong? [Set it](#the-clock-of-the-computer). If not, renew the certificate of the authority and put the new one into the file that `ca_file` names |
| `certificate does not match the pinned SHA-256` | The FortiGate has a new certificate, or somebody else answers | [Find out which one](fortigate-setup.md#certificate-changed) before you change anything |
| `not signed by an authority this relay trusts`, and the config has neither `pin_sha256` nor `ca_file` | Mostly the FortiGate made its certificate itself. But somebody else can answer too, for example a company proxy | [Compare the certificate with the one on the FortiGate](fortigate-setup.md#3-certificate). Only when both are the same, add its fingerprint |
| The same message, and the config has a `ca_file` | The certificate doesn't come from your authority. The FortiGate has another one now, or somebody else answers | Find out which certificate answers there, and why. Don't change to a fingerprint because of this message |
| `answer is not FortiOS JSON` or `the answer leads to another page` | Something else answers there, often the page for VPN users | Use the port of the admin page |
| `url must start with https://`, or `the url can't be read` | The address in the config has `http://` or nothing in front of it | Write `https://192.0.2.1`, with the address of your FortiGate |
| `pin_sha256 must be the fingerprint of the certificate` | The text of the example still stands in the config, or a part of the fingerprint is missing | Put in [what `besfort fingerprint` shows](start.md#4-tell-the-relay-about-your-fortigate) behind `SHA-256:` |
| `url must be just https://host[:port]` | Something stands behind the address in the config, for example `/login`. Or the address has no name or IP address in it, or its port isn't between 1 and 65535 | `https://192.0.2.1:8443` is enough |
| `does not know this VDOM` | `vdom` in the config is misspelled | Compare it with the FortiGate, also capital and small letters |

## The domain controller doesn't answer

Most of the table above goes for a domain, too, but a browser can't open `ldaps://`. These are different:

| What you see | Why | What to do |
|---|---|---|
| `url must be just ldaps://host[:port]` | `url` has `ldap://`, nothing in front of the name, or something behind it. Or its port isn't between 1 and 65535 | Write `ldaps://dc1.example.lan` |
| `certificate does not match the pinned SHA-256` | The certificate was renewed, or something else answers at this address | Compare the new fingerprint with the server, as in [step 2 of the guide](active-directory-setup.md#2-the-certificate). Only when it is the same, change `pin_sha256` |
| `the device's certificate is not signed by an authority this relay trusts` | `ca_file` is missing in the config, or the file is not from the authority that made the certificate, or something else answers at this address | Look for the right authority in [step 2](active-directory-setup.md#2-the-certificate) |
| `the connection broke off before it was encrypted` | The port in `url` is not the one for LDAPS, or the domain controller has no certificate for LDAPS yet | Use port 636, or leave the port out. If it is right, see [step 2 of the guide](active-directory-setup.md#2-the-certificate) |
| `the name server of the relay's computer could not say where ... is` | The name server doesn't answer, or answers with an error | Check it. The IP address doesn't help with a `ca_file`, because the certificate is made for the name |
| `the name ... is not known in the relay's network; check it, and that this computer asks a name server that knows the domain` | The computer asks a name server outside of your network, or the name is misspelled | Compare the name. The IP address doesn't help with a `ca_file`, because the certificate is made for the name |
| `certificate is not made for` | `url` has the IP address or a short name | Use the full name of the domain controller |
| `ca_file holds no certificate that the relay can read` | The file isn't in Base-64. Windows saves it differently at first | The `certutil` line in [step 2](active-directory-setup.md#2-the-certificate) |
| `as the thumbprint that Windows shows` | `pin_sha256` has the shorter value of Windows | `besfort fingerprint` shows the right one |
| `user needs the domain, too` | `user` has only the name of the account | Write `besfort@example.lan` |
| `the domain controller refuses the account` | The message says why, if the domain controller does | Correct it before you try again, because the domain can lock the account |

## The AI client shows no tools

1. Run `besfort check`. When it stops at once with `error:` and a message about the config, the client can't start the
   relay either. The same is true when the key or a password is missing for every device. `FAILED` behind one device is
   not the reason: the relay starts then too, and its answers say what is wrong.
   The check also says when the [record of calls](#the-record-of-calls) was changed, because the relay doesn't start then. With
   v0.5.0, run `besfort audit verify` as well.
2. Look at the path in the client's settings. It has to be the whole path to the program, not just `besfort`.
3. Quit the client completely and open it again. Closing the window isn't enough for Claude Desktop.
4. Look into the client's log. The relay writes there why it stopped. [Where it is](claude-desktop.md#where-things-are)

On Linux, a key that you typed into a terminal is only there, so the relay finds it only when the client is started in the
same terminal. The client can read the key then too. [A better way](linux-ai-client.md)

## Several AI clients on one computer

Each client starts a relay of its own, and some start one for every window. They can all use the same config:

- **The record:** they write into one file, one line after the other. `besfort audit` shows with each call which client asked.
- **The limit:** each relay counts its own calls. Two of them can ask a device twice as often.
- **A new key, or a change in the config:** each relay reads them only when it starts. So restart every client.
- **A wrong key:** each relay tries it. A FortiGate blocks the computer after a few of these, and a domain can lock
  the account. So quit the clients first, then correct the key and run `besfort check`.

This is also true on Linux when the relays run [under a user of their own](linux-ai-client.md). On Windows,
[one relay](windows-ai-client.md) answers all clients there, so only that one has to start again.

## The answers look odd

| What you see | Why | What to do |
|---|---|---|
| `[removed by relay: secret]` | The text looked like a password or key | Nothing. If it was none, please [tell us](https://github.com/besfort-ai/besfort/issues) what kind of text it was, without the text |
| `[removed by relay: text looked like instructions to an AI]` | Somebody wrote a text into the FortiGate that an AI could take for an order, or that looks like a mark of the relay | Read it on the FortiGate and find out who wrote it |
| `[removed by relay: may hold a password]` | A description in Active Directory, in which people often write passwords | Read it in the directory. If there is a password in it, change the password and take it out |
| `[removed by relay: looks like a key]` | A long value of a [device that the relay doesn't know](api-device-setup.md), such as only a machine makes it | Nothing. Do you need it? Read it on the device |
| `marks_notice` | A mark such as `[removed by relay: secret]` was in the text before the last check. An earlier step of the relay can have written it, or somebody at the device | Look at the text on the device if it matters |
| `could not set up this device when it started` | Its key or a password is missing, or a setting is wrong. The other devices work | Run `besfort check` on the computer of the relay. It says what is wrong. Correct it, then restart the relay |
| `could not write its audit log` | The relay answers nothing that it can't write down. Mostly the disk is full | Make room on the disk that holds the [record of calls](#the-record-of-calls). The relay then goes on by itself, without a restart. `besfort check` says it too. For the service on Linux, [let systemd start the check](connect.md#linux): root can still have room when the service has none |
| `Too many calls in a short time` | The relay allows 60 calls a minute, and at most 10 at once. With more than 10 devices it is more. A call that comes a little too early waits up to 10 seconds | Wait a minute. `calls_per_minute` in the config changes the number. More about [many FortiGates](fortigate-setup.md#several-fortigates) |
| A check stands under "not checked" | The relay couldn't read what the check needs | The reason is behind it. Often it is the admin's profile |
| Many policies "with no hits" | The FortiGate counts from its last start | Look again after some weeks |
| `This relay is made for FortiOS` 7.4 | Your FortiGate has another version. The relay reads it, too | Compare important answers with the FortiGate |

### The clock of the computer

The computer of the relay needs the right time, best from a time server (NTP). With a wrong clock:

- a certificate counts as expired or as not valid yet. With `pin_sha256` the relay doesn't look at its dates,
- a review counts days wrong, such as since when a rule was not used or an account had no sign-in,
- the record of calls holds the wrong times. They stay as they are when you correct the clock.

## The record of calls

`besfort audit verify` checks the file. The file itself, `audit.jsonl`, has one line for each call.

At the end it shows a text such as `4711/9af0…`, the number and the hash of the last event. Keep it on another computer, for
example once a month. Later, `besfort audit verify --kept 4711/9af0…` with the whole text checks that all events up to
that one are still there and unchanged. (**Not in v0.7.1 and older**: they show the number and the hash, and you look for that line in the file yourself.)

`besfort audit` shows the last 20
calls: when, what was asked and by whom, which device, and why a call was refused or failed.

| Option | What it shows |
|---|---|
| `--last 100` | the last 100 calls |
| `--day 2026-12-24` | the calls of one day, in the time zone of this computer |
| `--device fw1` | the calls to one device |
| `--refused` | only the calls that the relay refused |

They work together, and a file can stand behind them, for example one that you put aside: `besfort audit --refused old.jsonl`.
A refused call didn't get to a device, so `--device` leaves most of them out. Long texts are cut in this list, the file
has all of them. What looks like a secret is left out. As a service, the relay keeps its record where only root or an
administrator can read it, so open a terminal as one of them.

`this user cannot write the audit file` in `besfort check` means that the relay wouldn't start for this user, because it
answers nothing that it can't write down. The line above says why. Give the user the right to write there, or name another
place with `audit_file` in the config. The check looks with the rights of whoever starts it. So on Linux, let
[systemd start it](connect.md#linux), with the user of the service.

`line 5: hash does not match its content` means that somebody or something changed the audit file. The relay then
doesn't start, because the record would no longer prove anything.

1. Quit all AI clients, and stop the service if there is one. Each of them has a relay of its own. One that still runs
   would go on writing into the file that you put aside.
2. Move the file to another folder and keep it.
3. Start everything again. The relay begins a new file.

An [older version of the relay](connect.md#3-look-move-disconnect) can say the same about a file of a newer one.

### When the record gets long

The relay checks the whole record each time it starts, and answers nothing before that. `besfort audit verify` and `besfort check` take
about as long. From 500 MB on, `besfort check` says so (not in v0.7.1 and older). This is what we measured with four processors:

| Calls in the file | Size | Time | Time with v0.1.0 |
|---|---|---|---|
| 100,000 | 65 MB | 2 seconds | 8 seconds |
| 1,000,000 | 650 MB | 17 seconds | 80 seconds |

A million calls are 2,700 on each day of a year. Does the start take too long for you, or does your AI client give up
before the relay is ready? Then put the file aside with the three steps above. Nothing gets lost: `besfort audit`
and `besfort audit verify` read the old file as before, when you name it. Before you put it aside,
keep the text that `verify` shows [on another computer](#the-record-of-calls).

## The connection to a server

| What you see | Why | What to do |
|---|---|---|
| `certificate signed by unknown authority` | The server's certificate comes from your own authority, or something else answers, for example a company proxy. The message names the authority | Find out whose it is. Only when it is your own authority, name it with [`--ca-file`](connect.md#1-connect). For a proxy, [read this](connect.md#behind-a-company-proxy) |
| `the server cannot be reached` | The address is wrong, the server is off, or this computer needs a proxy. The rest of the message says what the relay saw | Open the address in a browser on this computer. For a proxy, [name it](connect.md#behind-a-company-proxy) |
| `its name is not known in this network (DNS)` | The address is misspelled, or this computer asks a name server that doesn't know it | Compare the address. Does it open in a browser on another computer? Then look at the name server of this one |
| `this computer could not look up its name (DNS)`. In v0.3.1 `the name server of this computer gives no answer (DNS)` | The name server doesn't answer, answers with an error, or none is set here | Look at the network settings of this computer |
| `expired on`, or `is not valid before`. In v0.3.1 `the certificate has expired or is not valid yet` | The message shows the date of the certificate and what the clock of this computer says (not in v0.3.1). One of them is wrong | Is the clock wrong? [Set it](#the-clock-of-the-computer). If not, the server needs a new certificate |
| `is signed by an authority whose own certificate` (not in v0.3.1) | The certificate of the server can be in order, but the one of the authority is out of date, or one between the two | Is the clock wrong? [Set it](#the-clock-of-the-computer). If not, renew the certificate of the authority. Is it your own? Then name the new one with [`--ca-file`](connect.md#1-connect) |
| `the proxy wants a sign-in` | `HTTPS_PROXY` has no name and password, or wrong ones. Or the proxy wants a Windows sign-in, which the relay doesn't know | [Write both into it](connect.md#behind-a-company-proxy), or ask for an exception for this computer |
| `HTTPS_PROXY is not written as` | A character in the name or the password would be read as something else | [Write it with `%`](connect.md#behind-a-company-proxy) |
| `the proxy did not reach the server either` | The proxy works, but the server is off, or the proxy doesn't know its address | Look whether the server runs. Then ask the people who run the proxy whether it can find the address |
| `the proxy does not let the relay through`, `does not pass WebSocket connections` | The proxy blocks the address or this kind of connection | Ask the people who run the proxy to allow WebSocket connections to the address of the server |
| `something on the way cut the connection`, again and again after the same time | A proxy or firewall ends long connections | Ask for an exception for the address of the server |
| `on Linux only root can keep the relay's key`. In v0.4.0 `the place for the relay's key cannot be read` with `permission denied` | You ran `besfort connect` as a normal user | Run it as root, for example with `sudo`. The code is still good, as long as its time isn't over. Root has [a config of its own](connect.md#1-connect) |
| `If the relay was set up as root`. In v0.4.0 only `server.json: permission denied` | The relay was set up as root, and you ran the command as a normal user | Run it as root, for example with `sudo` |
| `this code is wrong, was used already or has expired` | A code works once and only for a few minutes | Get a new one on the page "Relay" |
| `this relay is not known to the server` | Somebody removed it there, or connected another computer. The server has one relay for each organization, and the new one takes the place | First find out whether another computer is connected now. Connecting this one again ends the other one. Then `besfort disconnect`, and connect it with a new code |
| `another relay connected with the same key` | `besfort run` was started twice, for example by hand next to the service, or the computer was copied | Stop one of the two. Only one computer can be connected. A new code for a second one ends the first |

`besfort status` says since when the relay is not connected, and why. More is in [its log](connect.md#where-the-relay-writes-what-happens).

## Nothing here fits

1. Make a file about this relay, in the terminal where you run it otherwise:

   ```sh
   besfort support
   ```

   It asks each device once, like `besfort check`, and works with a mistake in the config too. The file lies in the
   folder where you are, and the relay sends it to nobody. Does `besfort check` say `HTTP 401`, or that a
   domain controller refuses the account? Then repair [the key](fortigate-setup.md) or [the password](active-directory-setup.md)
   first: a FortiGate blocks your address after some refused tries, and a domain can lock the account.
2. **Read the file.** Keys, addresses and the names from your config aren't in it. Of an error it shows only the
   words that the relay uses itself, and `[...]` for the rest. A name that is also a normal word, such as "company",
   can still stand in an error. Then take it out.
3. [Open an issue](https://github.com/besfort-ai/besfort/issues), say what you did and what you expected, and attach the
   file. Everybody can read an issue.

Is it about security? Then no issue, but [write to us privately](../SECURITY.md).
