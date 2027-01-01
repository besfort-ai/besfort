# Update the relay

`besfort --version` shows which version you have, and the [first page](../README.md) names the newest one.

The relay doesn't update itself, and it doesn't look for new versions. To hear of one by mail, open the
[page of the relay](https://github.com/besfort-ai/besfort) on GitHub, signed in, and choose Watch > Custom > Releases.

The order here: first you try the new version beside the old one, which goes on. Then you swap them, which takes seconds.
The old one stays on the computer until you are sure.

**From Homebrew or Scoop?** Then [its page](homebrew-scoop.md) has the update and [the way back](homebrew-scoop.md#go-back), and
you don't follow this one.

**From a Linux package?** Look with `ls /usr/bin/besfort`. If it is there, update the package, with
[step 3 of its page](linux-packages.md#3-update), and don't follow this page. The commands here would put a second program
into `/usr/local/bin`. Your terminal would then show the new version, but the service would go on with the old one.

## 1. Get the new version

1. Read the text of the [release](https://github.com/besfort-ai/besfort/releases/latest). It says what changed, and whether
   you have to do something first.
2. Download the file for your system and check it, as in the [start guide](start.md#1-download). Do this every time: the
   relay holds keys to your devices.
3. Unpack it, but don't copy the program over the old one yet. In the commands below, `FOLDER` is the name of the file
   without `.tar.gz` or `.zip`.

**Does an AI client run on the same Linux computer, and must not get the key?** Then copy, check and unpack the file where the client
can't change it, [as on its page](linux-ai-client.md#the-program), up to the line with `tar`. Do that as yourself, with `sudo` as it
stands there, not in a shell of root. In place of `FOLDER`, write `/usr/local/lib/besfort-new` on this page, also when you
[go back](#5-go-back). Remove that folder when you are done here.

## 2. Linux, as a service

Do this as root, in the folder where you unpacked. Put the new version beside the old one, and let it look at your config
and your devices. Take one `-p LoadCredentialEncrypted=NAME` for each device token, as when you
[set it up](connect.md#linux). If you gave the service another user than `besfort` then, write that name after `User=`:

```sh
install -m 755 FOLDER/besfort /usr/local/bin/besfort-new
systemd-run --pipe --wait -p User=besfort -p LoadCredentialEncrypted=NAME /usr/local/bin/besfort-new --config /etc/besfort/relay/config.json check
```

Go on only when every device says `ok`. Then swap them:

```sh
cp -p /usr/local/bin/besfort /usr/local/bin/besfort-old
mv /usr/local/bin/besfort-new /usr/local/bin/besfort
systemctl restart besfort
besfort --version
```

The service file can change, too. This shows the difference, and nothing when there is none:

```sh
diff /etc/systemd/system/besfort.service FOLDER/besfort.service
```

Your lines from `systemctl edit besfort` are in a file of their own and stay. If you never changed `besfort.service` itself,
take the new one. Otherwise put the new lines into yours:

```sh
install -m 644 FOLDER/besfort.service /etc/systemd/system/besfort.service
systemctl daemon-reload
systemctl restart besfort
```

An [AI client on this computer](linux-ai-client.md) that asks through the socket gets the new version when you start the client
again.

Wait some seconds, then ask:

```sh
besfort status
```

It says `Connected since` with a time from just now. Right after the start it can still say that the relay is not running,
because the relay checks its audit file first. Ask again after a minute. If it still isn't connected then, look into the
journal with `journalctl -u besfort`, and [go back](#5-go-back) if that doesn't help.

## 3. Windows, as a service

Do this in PowerShell opened with "Run as administrator", in the folder where you unpacked. First the new version looks at
your config and your devices:

```powershell
cd FOLDER
Copy-Item .\besfort.exe "C:\Program Files\Besfort\besfort-new.exe"
cd "C:\Program Files\Besfort"
.\besfort-new.exe check
```

Go on only when every device says `ok`. Windows doesn't let anybody replace a program that runs, but it can get another
name. So swap the two first, and then start the relay again:

```powershell
if (Test-Path .\besfort-new.exe) { Move-Item -Force .\besfort.exe .\besfort-old.exe }
Move-Item .\besfort-new.exe .\besfort.exe
Stop-ScheduledTask -TaskName "Besfort relay"
for ($i = 0; $i -lt 40 -and (Get-Process besfort -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
Start-ScheduledTask -TaskName "Besfort relay"
.\besfort.exe --version
```

Wait some seconds, then run `.\besfort.exe status`. As on Linux, it can need a moment until it says `Connected since`, with a
time from just now.

Does a line end with an error? Then another program may still use one of the files, such as an AI client that
runs since the last update, or a virus scanner. Close the client or wait a moment, and run all of these lines again. That
does no harm: what is done already stays as it is, and its line only says that there is no `besfort-new.exe` any more.
An AI client that uses the relay on this computer gets the new version when you start the client again. Does it ask
[through the socket](windows-ai-client.md)? Then run the line that begins with `Stop-ScheduledTask` for
`"Besfort relay for AI clients"` too, before the line with `for`, and at the end the one with `Start-ScheduledTask`.

## 4. Without a server

Your AI client starts the relay itself. So close the client, copy the new program over the old one as in the
[start guide](start.md#2-unpack), run `besfort check`, and open the client again. Keep a copy of the old program first:

| System | Command |
|---|---|
| Linux and macOS | `sudo cp -p /usr/local/bin/besfort /usr/local/bin/besfort-old` |
| Windows, as Administrator | `Copy-Item "C:\Program Files\Besfort\besfort.exe" "C:\Program Files\Besfort\besfort-old.exe"` |

**On a Mac, with the relay under [a user of its own](mac-ai-client.md#update)?** Then the program is in `/Library/Besfort`, and that page
has the update and the way back. The commands here would change another program. For Windows with
[a relay for AI clients](windows-ai-client.md#update) that runs all the time, take that page too.

A relay on macOS that is connected to a server works the same way: end `besfort run`, swap, and start it again.

The [extension for Claude Desktop](claude-desktop-extension.md) is one file. Install the new one over it.

## 5. Go back

**No `besfort-old` there any more?** Get it first, and don't stop the relay before you have it. Download the version you
had from the [list of releases](https://github.com/besfort-ai/besfort/releases), check the file as in the
[start guide](start.md#1-download), and unpack it. `FOLDER` is the name of the file without `.tar.gz` or `.zip`. Must an AI client on this
Linux computer not get the key? Then do it [as in step 1](#1-get-the-new-version), with the copy that only root can change:

| System | Command |
|---|---|
| Linux and macOS | `tar -xzf FOLDER.tar.gz`, then `sudo install -m 755 FOLDER/besfort /usr/local/bin/besfort-old`. macOS may stop its first start: [step 2 of the start guide](start.md#2-unpack) says what to do |
| Windows, as Administrator | Tick Unblock in the properties of the zip. Then, in the folder of the download, `Expand-Archive -Force FOLDER.zip -DestinationPath .` and `Copy-Item .\FOLDER\besfort.exe "C:\Program Files\Besfort\besfort-old.exe"` |

**Back to v0.12.0 or older?** It doesn't know `signatures` and `any_setting` in `changes.json`. With one of them, it changes nothing and goes on reading,
and v0.9.2 or older doesn't start. Without `signatures`, one person is enough for a change. So take it out only when you want that.

**Back to v0.9.2 or older?** It doesn't know `page` and `app_passkeys_until` in `changes.json`, and doesn't start when it finds one of
them. Most files have neither. If yours has one, take out the line `app_passkeys_until` and each passkey with a `page` before you go
back, and keep a copy for later. There, a passkey only counts on the app, so add one that was made there. Without the last day, the
passkeys without a `page` count again. Take out those that you don't want.

**Back to v0.8.2 or older?** It doesn't know the parts `snmp_devices` and `api_devices`, and doesn't start when it finds one of them. So take both
out of `config.json` before you go back, and keep a copy for later.

**Back to v0.7.1 or v0.7.0?** It doesn't know `"only_at_the_relay"` in `changes.json`, and doesn't start when it finds it. So take that line out before you
go back. There, a passkey is then enough for a new comment and for the logging. If you don't want that, take out `passkeys`, too. An older relay changes less: the [guide](change-rules.md) says what.

**Back to v0.5.0?** It doesn't know the part `azure`, and it doesn't know `hide_users_and_public_addresses` for a UniFi console. It doesn't start when
it finds one of them. So take both out of `config.json` before you go back. From then on, the AI client gets the names of the connected clients again.

**Back to v0.4.0?** It doesn't know the part `entra` either, and doesn't start when it finds one. So take it out of `config.json`,
together with what the lines about v0.5.0 name, before you go back. Keep a copy for later. The key and the certificate
that `besfort entra-key` made can stay where they are. The old version doesn't use them. It doesn't know `"auth": "sha1"` of a switch either, so take that switch out, too.

**Back to v0.3.1 or older?** These versions don't know a UniFi console or a Veeam server, and don't start when they find one. So take the
parts `azure`, `entra`, `unifi` and `veeam` out of `config.json` before you go back, and keep a copy of them for later.

**Back to v0.2.0 or older?** These versions don't know the setting `hide_users_and_public_addresses`, and don't start when they
find it. So take that line out of `config.json` before you go back, for each FortiGate that has it. From then on, the AI client
gets users and public addresses again as they are.

**Back to v0.1.0?** It knows even fewer settings, and doesn't start when it finds another one. So do this before you go back:

1. Were keys in OpenBao, in Infisical or in a file? Store each one on this computer with `besfort secret set`, as in the
   [setup guide](fortigate-setup.md), and write its new place into `credential` in `config.json`. v0.1.0 knows
   `keychain:`, `dpapi:`, `systemd:` and `env:`.
2. For the service on Linux, each of these keys also needs its line `LoadCredentialEncrypted=NAME` in
   `systemctl edit besfort`, as when you [set it up](connect.md#linux).
3. In `config.json`, leave only `fortigate`, `audit_file`, `max_result_kb` and `calls_per_minute`. Take out everything else
   on that level, such as `openbao` and `infisical`.
4. Did you connect the relay with `--key-in-file`? Then run `besfort disconnect` with the new version, remove the relay on
   the server, and [connect](connect.md) the old version with a new code when you are done here.

Let the old version look first, and go on only when every device says `ok`:

| Where | Command |
|---|---|
| Linux, as a service | `systemd-run --pipe --wait -p User=besfort -p LoadCredentialEncrypted=NAME /usr/local/bin/besfort-old --config /etc/besfort/relay/config.json check`, as root, with one `-p LoadCredentialEncrypted=NAME` for each device token. Write your name for the user if you took another one |
| Linux and macOS, without a service | `besfort-old check` |
| Windows | `& "C:\Program Files\Besfort\besfort-old.exe" check`, for the service in PowerShell as Administrator |

Then swap them. The new version can write something into the audit file that the old one doesn't know. The old one would
then take the file for changed and not start. So the file moves to another place, and the old version begins a new one. On
Linux:

```sh
systemctl stop besfort
mv -n /var/lib/besfort/audit.jsonl "/root/besfort-audit-$(date +%Y%m%d-%H%M%S).jsonl"
mv /usr/local/bin/besfort-old /usr/local/bin/besfort
systemctl start besfort
```

After some seconds, `besfort status` says `Connected since` again.

On Windows, in PowerShell as Administrator. `besfort check` says where the audit file is. If yours has another place, change
the line for it first. Does an AI client on this computer ask [through the socket](windows-ai-client.md)? Then run the line with
`Stop-ScheduledTask` for `"Besfort relay for AI clients"` too, before the one with `for`, and at the end the one with
`Start-ScheduledTask`. Otherwise that relay goes on with the newer version and the old file.

```powershell
cd "C:\Program Files\Besfort"
if (Test-Path .\besfort-old.exe) { Move-Item -Force .\besfort.exe .\besfort-new.exe }
Move-Item .\besfort-old.exe .\besfort.exe
Stop-ScheduledTask -TaskName "Besfort relay"
for ($i = 0; $i -lt 40 -and (Get-Process besfort -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
Move-Item C:\ProgramData\Besfort\relay\audit.jsonl "C:\ProgramData\Besfort\relay\audit-$(Get-Date -Format yyyyMMdd-HHmmss).jsonl"
Start-ScheduledTask -TaskName "Besfort relay"
```

`besfort-new.exe` is then the version that you left. When a line ends with an error, you can run all of them again, as in step 3.
Without a server, close the AI client first, move both files, and open it again.

**Keep the moved file.** It is the record of your calls. Its name has the date and the time, and `mv -n` replaces no file,
so it never takes the place of one from before. Give it such a name on Windows and macOS too. The newer version can
still check it. In the folder where you unpacked it, run `./besfort audit verify FILE` with the name of the moved file, on
Windows `.\besfort.exe audit verify FILE`. The older one can call the same file changed.

Does the old version say that it doesn't know a setting in `config.json`? Take that one out, only the new version knows it.

Please [tell us](https://github.com/besfort-ai/besfort/issues) what went wrong.

## 6. When all is well

After a few days, delete `besfort-old`. On Linux, look whether the file of the service changed in the new version:

```sh
curl -fsS https://raw.githubusercontent.com/besfort-ai/besfort/main/service/besfort.service | diff /etc/systemd/system/besfort.service - && echo the same
```

Your own lines are in `systemctl edit besfort` and not in this file. So when it changed, you can take the new one as in the
[guide](connect.md#linux), and run `systemctl daemon-reload` and `systemctl restart besfort`.

## What the numbers mean

A version looks like `v0.3.0`: big, middle and small number. We follow [semantic versioning](https://semver.org).

| What goes up | What it means for you |
|---|---|
| small number, `v0.3.0` to `v0.3.1` | Only repairs. Update, there is nothing else to do. |
| middle number, `v0.3.1` to `v0.4.0` | Something new. Before `v1.0.0` it can also need a step from you. |
| big number, from `v1.0.0` on | The update needs a step from you. From then on, only the big number means that. |

From `v0.3.0` on, the notes of every release begin with **What you have to do**. It says "Nothing, just update", or names each step.

A step is needed, for example, when a setting, a command or a tool gets another name or goes away, when the key on a
device needs another right, or when an older system or device version no longer works.

## When a step doesn't work

Please [open an issue](https://github.com/besfort-ai/besfort/issues) and say which step it was.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
