# Connect the relay to a Besfort server

The relay runs on a computer in your network. [Besfort Cloud](https://besfort.ai) is the hosted control plane for
remote passkey approvals, team sign-in, audit records, and reports.

The relay opens one outgoing HTTPS connection to your Besfort server and keeps it.
You open no port. The relay's key is made on this computer and never leaves it.

## What Besfort Cloud sees

This is what passes between your relay and Besfort Cloud, or any other Besfort server that you connect it to:

- **Connected devices.** About once a minute the relay checks them and sends their name, type, address and software
  version, whether they answer and since when, and if not, why. It can add a note, for example about the version.
- **Requests.** What your AI client or a page of the server asks passes through the server: the tool, its
  arguments and who asks.
- **Answers to these requests.** They pass through the server on their way back. An answer is what the
  [tool](tools.md) returns, such as firewall rules or the accounts of a domain. Some tools return what the device says
  with few changes, such as `read_api_path`. Before an answer leaves, the relay removes the passwords and keys that it
  recognizes. It doesn't recognize every one. With each answer, the relay sends the name of the device it asked and whether
  the call failed.
- **What a finding is about.** When the server asks for it with a review, the relay adds the name of each object, such as
  `policy 3` or `user anna`, and a fingerprint of what the check looked at. With too many people in Domain Admins or groups
  in a circle, these are the names of all of them.
- **About the relay itself.** Its name, its version and the list of its tools. When you connect it, also the one-time code
  and the public half of its key.

More about this, and every other connection of the relay: [What leaves my network?](network.md#what-a-besfort-server-gets)

The credentials of your devices stay with the relay. The server doesn't connect to your devices: only the relay
does. [How the connection is protected](threat-model.md#connection-to-a-besfort-server)

Does the relay have to run in Docker? Then follow [its own guide](container.md) instead of this page.

## 1. Connect

On Linux, do steps 1 to 4 as root, also `besfort init` and storing the device tokens. With the
[start guide](start.md) the program is where root and the service find it. If you
built it with Go, copy it there first:

```sh
install -m 755 /home/YOU/go/bin/besfort /usr/local/bin/besfort
```

Set up your devices first: a [FortiGate](fortigate-setup.md), an [OPNsense](opnsense-setup.md), a
[switch](switch-setup.md), a [Veeam backup server](veeam-setup.md), a [UniFi console](unifi-setup.md), a
[directory of Microsoft Entra](entra-setup.md), [Microsoft Azure](azure-setup.md) or a [domain](active-directory-setup.md). On Windows and macOS, `besfort check` must work; on Linux you run it in step 2. On Windows, do everything on this page in a terminal opened with
"Run as administrator", also `besfort init` and storing the device tokens: the service has its own config in
`%ProgramData%\Besfort\relay`, closed for everybody else.

In Besfort, open the page "Relay" and click "Connect a relay". It shows a command with a code that works
once. On the computer with the relay, run it without the code. It asks for the code then:

```sh
besfort connect https://besfort.example.com
```

| Option | What it does |
|---|---|
| `--name NAME` | the name people see on the server, otherwise the name of this computer |
| `--ca-file FILE` | your own certificate authority (PEM), if the server's certificate comes from one. The relay keeps a copy, so when the authority changes, run `besfort disconnect` and connect it again. On Windows, copy FILE to `%ProgramData%\Besfort\relay` first: the relay refuses one that others can change |

The certificate is always checked. Behind a company proxy, read [this](#behind-a-company-proxy) first. An address with
`http://localhost` works only for a server on the same computer, and there is no certificate then. Use it only on a
computer that nobody else uses.

| System | Where the relay's key is kept | Run `connect` as |
|---|---|---|
| Linux | systemd credential, encrypted (`/etc/credstore.encrypted`) | root |
| Windows | encrypted file (DPAPI) that only Administrators and the service can open | Administrator |
| macOS | your keychain | yourself |

### On Windows without internet

The relay needs no internet, only a way to your Besfort server and to your devices.

1. On a computer with internet, [download the zip](start.md#1-download) and `SHA256SUMS` and compare the SHA-256 there. Then carry the zip over.
2. Does this computer not find your server's name, because no name server here knows it? Add it to the hosts file, in PowerShell opened with
   "Run as administrator":

   ```powershell
   notepad "$env:windir\System32\drivers\etc\hosts"
   ```

   One line at the end, with the address and the name of your server: `192.0.2.10 besfort.example.com`
3. Connect as above. If it says `certificate signed by unknown authority`, the authority of your server's certificate can be missing on
   this computer. On the computer with internet, open your server in a browser and look at its certificate: the authority is the topmost
   name in its path. This shows whether it is here, with that name instead of `NAME`:

   ```powershell
   Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*NAME*" | Format-List Subject, Thumbprint, NotAfter
   ```

   No answer? Then export the certificate of that authority in the browser as a Base-64 file (PEM), copy it to
   `C:\ProgramData\Besfort\relay\ca.pem`, and connect with `--ca-file C:\ProgramData\Besfort\relay\ca.pem`. From then on, the relay takes only certificates from this authority for the server.

### Behind a company proxy

Best is a rule that lets this computer reach the address of your Besfort server directly, or at least a proxy that
doesn't open this traffic. Your devices' tokens don't go this way, and the relay sends a change to a device only after an approval.

**1. Name the proxy.** The relay takes it from `HTTPS_PROXY`, the command `connect` as well as the service. On Linux,
put it into a file that only root can read, because it can hold a password. `besfort init` has made the folder:

```sh
install -m 600 /dev/null /etc/besfort/relay/proxy.env
nano /etc/besfort/relay/proxy.env
```

Write this line, without `NAME:PASSWORD@` when the proxy wants no sign-in. The quotation marks are part of it:

```sh
HTTPS_PROXY='http://NAME:PASSWORD@proxy.example.com:8080'
```

In the name and in the password, only the letters a to z, digits and `-` `.` `_` `~` can stay as they are. Everything else
has to be written with `%`, for example `%40` for `@` and `%5C` for the `\` in `DOMAIN\user`. This command asks for a text,
shows nothing while you type, and prints it the right way:

```sh
python3 -c 'import getpass, urllib.parse as u; print(u.quote(getpass.getpass("Text: "), safe=""))'
```

Then connect like this:

```sh
( set -a; . /etc/besfort/relay/proxy.env; besfort connect https://besfort.example.com )
```

For the service, add this line below `[Service]` when you run `systemctl edit besfort` in step 2:

```ini
EnvironmentFile=/etc/besfort/relay/proxy.env
```

On Windows and macOS, set `HTTPS_PROXY` in the terminal before `connect`. In PowerShell,
`[uri]::EscapeDataString((Read-Host))` writes a text the right way. On Windows, the service needs `HTTPS_PROXY` as an
environment variable of the system. Everybody on the computer can read that one, so don't put a password into it.

The relay knows only the simple sign-in with a name and a password. For a proxy that wants a Windows sign-in (NTLM or
Kerberos), ask for an exception for this computer.

**2. Does the proxy open the traffic?** Then `connect` says `certificate signed by unknown authority` and names the
authority. Ask the people who run the proxy whether this is theirs, and for its certificate as a PEM file. Pass it
with `--ca-file`. From then on, the relay takes only certificates from this authority for the server. When the proxy
stops opening the traffic, disconnect and connect again without it. If the computer already trusts the proxy's
authority, you see no message at all.

**3. WebSocket.** The relay keeps one connection open all the time. The proxy has to pass WebSocket connections to the
address of the server, and shouldn't end them after a while. `besfort status` says when it doesn't.

For your devices the relay never uses a proxy. If something between the relay and a device opens the traffic, the
certificate no longer fits, and the relay says so. Then this path needs an exception. Don't change `pin_sha256` for
it.

## 2. Keep it running

`besfort run` stays connected until you stop it, and comes back by itself after a cut.

### Linux

Needs systemd 251 or newer. The service gets a user of its own, `besfort`. First look whether somebody on this
computer has that name already:

```sh
getent passwd besfort; getent group besfort
```

If this shows nothing, go on. If the first line has `Besfort relay` in it, both lines are the relay's own, from an earlier
setup. Go on too, and `useradd` will say that the user exists already. That is fine.

Otherwise the name belongs to somebody else. Then take another name, such as `besfort-relay`, for the user and the group in all
commands of this page, and add `User=besfort-relay` and `Group=besfort-relay` below `[Service]` when you run
`systemctl edit besfort` further down. The service itself keeps its name.

Get [besfort.service](../service/besfort.service), and give the service its user, which can read the config and nothing else:

```sh
curl -fo /etc/systemd/system/besfort.service https://raw.githubusercontent.com/besfort-ai/besfort/main/service/besfort.service
useradd --system --no-create-home --shell /usr/sbin/nologin --comment "Besfort relay" besfort
chown -R root:besfort /etc/besfort
chmod 750 /etc/besfort
chmod 2750 /etc/besfort/relay
chmod 640 /etc/besfort/relay/*.json
```

In `config.json` set `"audit_file": "/var/lib/besfort/audit.jsonl"`, the only place the
service can write to. A device's `ca_file` must be readable for the group of the service.

Tell the service which device tokens it may read. Run `systemctl edit besfort` and write this
between the two comments at the top, with one `LoadCredentialEncrypted` line for each token:

```ini
[Service]
LoadCredentialEncrypted=NAME
```

Check the devices, with one `-p LoadCredentialEncrypted=NAME` for each device token. Only a
service can read them, so systemd starts the check:

```sh
systemd-run --pipe --wait -p User=besfort -p StateDirectory=besfort -p StateDirectoryMode=0700 -p LoadCredentialEncrypted=NAME /usr/local/bin/besfort --config /etc/besfort/relay/config.json check
```

Then start the relay:

```sh
systemctl daemon-reload
systemctl enable --now besfort
```

After some seconds, `besfort status` says `Connected since`.

### Windows

Start `besfort run` with the Task Scheduler, in PowerShell as Administrator:

```powershell
$run = New-ScheduledTaskAction -Execute "C:\Program Files\Besfort\besfort.exe" -Argument "run --log"
$start = (New-ScheduledTaskTrigger -AtStartup),
  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))
$who = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount
$how = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
Register-ScheduledTask -TaskName "Besfort relay" -Action $run -Trigger $start -Principal $who -Settings $how
Start-ScheduledTask -TaskName "Besfort relay"
```

If the relay ever ends, Windows starts it again within five minutes. While it runs, nothing happens.

### Where the relay writes what happens

- **Linux:** in the journal of the service, `journalctl -u besfort`.
- **Windows:** in `%ProgramData%\Besfort\relay\relay.log`, because of `run --log` above. Read it in a terminal
  opened with "Run as administrator". Above 10 MB, the next start of the relay begins a new file and keeps the
  last one as `relay.log.old`. A task that you made without `--log` keeps no messages. Stop it with
  `Stop-ScheduledTask -TaskName "Besfort relay"`, then run the commands above again, with `-Force` after
  `Register-ScheduledTask`.
- **macOS:** in the terminal where `besfort run` runs. With `besfort run --log`, in
  `~/Library/Application Support/besfort/relay/relay.log`.

With a server, it also says when a device can't be reached and why, and when it answers again.

This is not the record of the calls. That one is the audit file.
The relay never deletes anything in the audit file. It holds what somebody asked for, also names of people, and with a server also who asked.
That stays when a colleague leaves. To begin a new file, stop the relay, move the old one to a place that only you can open, and start
the relay again. Delete the old one when your rules say so.

## 3. Look, move, disconnect

- `besfort status` says whether the relay is connected and since when.
- On Windows the relay may say that other people could read its key. An older version stored it that
  way. Then disconnect it here and on the page "Relay" of the server, and connect it again.
- `besfort status` says that the relay is not running, but its service was started: its
  [log](#where-the-relay-writes-what-happens) says why it stops.
- On Windows the relay does not use a config in `%ProgramData%\Besfort\relay` that belongs to somebody
  else on the computer or that they can change. The service, and a terminal opened with "Run as administrator",
  hold to the same for a config, a `ca_file` and a `--ca-file` in any other folder. In a new folder right below `C:\`,
  others can change your files. So keep what the service uses in `%ProgramData%\Besfort\relay`. The message says
  what to do.
- To look at the files in `%ProgramData%\Besfort`, use a terminal opened with "Run as administrator". When you
  click "Continue" in Explorer, your own account gets the right to change them, and the relay refuses the folder. To
  put a file there, copy it. A file that you move keeps the rights from its old folder.
- The service doesn't know you. So it refuses a config in your own profile, and a `ca_file` that your own account
  can change, also when the same config works in your terminal.
- Keep the audit file of the service in `%ProgramData%\Besfort\relay`. In another folder the relay doesn't check who
  can change it.
- `besfort disconnect` deletes the key and forgets the server. Disconnect the relay on the page "Relay" of the server too.
- To take the relay off the computer: [Linux](#4-remove-it-from-linux), [Windows](#5-remove-it-from-windows),
  [macOS](#6-remove-it-from-macos).
- To move to another server, disconnect and connect again, then restart the service.
- To move the relay to another computer, follow [this guide](move.md).
- To take a newer version of the relay, follow [this guide](update.md).
- Before you go back to an older version of the relay, stop it and move the audit file away. A newer
  version can write something into a line that the older one doesn't know. The older one then takes the file for
  changed and doesn't start. Keep the file: the newer version can still check it.
  [All steps](update.md#5-go-back) are in the guide for updates.

If the server removed the relay, `besfort run` ends and says so. Connect it with a new code.
More messages, and what to do: [the connection to a server](problems.md#the-connection-to-a-server)

## 4. Remove it from Linux

Do this as root. Does an AI client on this computer use [the socket](linux-ai-client.md)? Then it stops working too: do
[its removal](linux-ai-client.md#remove-it) first. Then stop the relay:

```sh
besfort disconnect
systemctl disable --now besfort
```

Now the record of all calls is complete. To keep it, copy `/var/lib/besfort/audit.jsonl` to another
folder, because the next commands delete it:

```sh
rm -r /etc/systemd/system/besfort.service /etc/systemd/system/besfort.service.d
systemctl daemon-reload
rm -r /usr/local/bin/besfort /etc/besfort/relay /var/lib/besfort
rmdir /etc/besfort
```

Remove the user of the service. If you took another name in step 2, put it into the first line. This deletes the user only
if it has the mark from step 2, so nobody else's account:

```sh
SERVICE_USER=besfort
getent passwd "$SERVICE_USER" | grep ':Besfort relay:' && userdel "$SERVICE_USER"
```

If this shows nothing, the user was made with an older version of this page, or it belongs to somebody else. Look at it
yourself before you delete it.

The device tokens are still there. Delete the file of each one, with the NAME from step 2:

```sh
rm /etc/credstore.encrypted/NAME
```

Disconnect the relay on the page "Relay" of the server too, and delete the account or key that you made for it on each device.

## 5. Remove it from Windows

Does an AI client on this computer ask the relay [through a socket](windows-ai-client.md)? Then do [Remove it](windows-ai-client.md#remove-it) on that page first,
up to the folder of the socket. Otherwise that relay goes on, and its files can't be deleted.

Do this in PowerShell opened with "Run as administrator". First stop the relay for good:

```powershell
cd "C:\Program Files\Besfort"
.\besfort.exe disconnect
Stop-ScheduledTask -TaskName "Besfort relay"
Unregister-ScheduledTask -TaskName "Besfort relay" -Confirm:$false
for ($i = 0; $i -lt 40 -and (Get-Process besfort -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
cd \
```

Now the record of all calls is complete. To keep it, copy `audit.jsonl` from `C:\ProgramData\Besfort\relay` to
another folder that only you can open. Did you go back to an older version once? Then copy the files `audit-DATE.jsonl` too.
The next command deletes all of them, with the config, the log and the device tokens:

```powershell
Remove-Item -Recurse -Force "C:\Program Files\Besfort", "$env:ProgramData\Besfort"
```

It says that a file is in use? Then an AI client still runs the relay. Close it and run the line again.

- Did you set `HTTPS_PROXY` for the relay, and nothing else uses it? Take it out of the system variables.
- Did you add your server to the hosts file? Take the line out, if nothing else uses it.
- Delete what you downloaded or carried over: the zip, its folder, and a copy of `ca.pem`.
- Did you use the relay with an AI client on this computer too? Then its own config and tokens are in
  `%LOCALAPPDATA%\Besfort`. [Take that out](start.md#remove-it) as well.

Disconnect the relay on the page "Relay" of the server too, and delete the account or key that you made for it on each device.

## 6. Remove it from macOS

End `besfort run` with Ctrl and C. An AI client on this Mac uses the same config and the same keys, so take the relay out
of it too. Then:

```sh
besfort disconnect
```

To keep the record of all calls, copy `audit.jsonl` out of `~/Library/Application Support/besfort/relay` now. Then delete
the stored device tokens. The name is the part of `credential` behind `keychain:`, so repeat the first line for each device,
and for the sign-in to OpenBao or Infisical if it is in the keychain:

```sh
security delete-generic-password -s besfort -a fortigate-fw1
rm -r "$HOME/Library/Application Support/besfort"
sudo rm /usr/local/bin/besfort
```

Disconnect the relay on the page "Relay" of the server too, and delete the account or key that you made for it on each device.

## From the relay alone to a server

You used the relay [alone](claude-desktop.md) and now want a server for your team. The read-only profile on the
device stays.

1. Choose the computer. The relay has to run whenever somebody asks, so a computer that is always on fits
   better than a laptop. On another computer, install the relay, copy `config.json` and use a token or an
   account of its own for each device, with this computer's address where the device asks for one: on a
   FortiGate under Trusted Hosts, on an OPNsense under Source Networks. When it works, delete the old one on the device.
2. On Linux, first copy the program as in [step 1](#1-connect), run `besfort init` as root, put the content of
   your config into the file it names, and do steps 2 and 3 as root. On Linux and Windows, store the token
   again even on the same computer: the service has a
   place of its own ([FortiGate](fortigate-setup.md#2-rest-api-admin)). In the config, `credential` names the
   place on this computer: `systemd:fortigate-fw1` on Linux, `dpapi:fortigate-fw1` on Windows,
   `keychain:fortigate-fw1` on macOS.
3. [Connect](#1-connect) the relay and [keep it running](#2-keep-it-running).
4. In your AI client, take out the relay and add the [Besfort Cloud](https://besfort.ai) address. Not every client that starts a relay can
   connect to a remote MCP server.
   In Claude Code, in the folder where you added the relay:

   ```sh
   claude mcp remove besfort
   claude mcp add --scope user --transport http besfort https://besfort.example.com/mcp
   claude mcp login besfort
   ```

The calls you made before stay in the audit file of the relay. They are not copied to the server.

## When a step doesn't work

Please [open an issue](https://github.com/besfort-ai/besfort/issues) and say which step it was.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
