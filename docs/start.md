# Start with the relay

From the download to the first answer. You need a FortiGate, an admin who may create an API key on it,
and a computer that reaches its admin page. For a [switch](switch-setup.md), an [OPNsense](opnsense-setup.md) or a
[domain](active-directory-setup.md), do steps 1 and 2 here and go on with its own guide. So it is with a
[UniFi console](unifi-setup.md) and a [Veeam backup server](veeam-setup.md). To try one on Linux in
a terminal, run `besfort init` as your normal user, not as root: for root it prepares a service instead.
A [directory of Microsoft Entra](entra-setup.md) and [Microsoft Azure](azure-setup.md) have their own guides, too.

**No device at hand?** Run the example firewall with `go run github.com/besfort-ai/besfort/cmd/mock-fortios@latest`,
or check a FortiGate backup offline with `besfort review --backup backup.conf` or at [check.besfort.ai](https://check.besfort.ai).

**One FortiGate, and you want to ask in Claude Desktop** on a Mac or on Windows? Then there is a shorter way,
[the extension](claude-desktop-extension.md). It needs no config file and no program to install. Choose before step 3, because both ways need the key, and the FortiGate shows it once.

## 1. Download

Take the file for your system from the [latest release](https://github.com/besfort-ai/besfort/releases/latest):

| System | File ends with |
|---|---|
| Windows | `windows-amd64.zip` (`windows-arm64.zip` for ARM) |
| Mac with an Apple chip | `macos-arm64.tar.gz` |
| Mac with an Intel chip | `macos-amd64.tar.gz` |
| Linux | `linux-amd64.tar.gz` (`linux-arm64.tar.gz` for ARM). There are [packages](linux-packages.md) too, `.deb` and `.rpm` |

**Which one is mine?** On Windows, [Settings > System > About](https://support.microsoft.com/en-us/windows/32-bit-and-64-bit-windows-frequently-asked-questions-c6ca9541-8dce-4d48-0415-94a3faa2e13d)
says it next to "System type". With ARM in it, take `arm64`. For every other PC it is `amd64`, also with a processor from Intel. On a Mac,
[Apple menu > About This Mac](https://support.apple.com/en-us/116943) has a line "Chip" with an Apple chip, and a line "Processor"
with one from Intel.

In the commands on this page, `FILE` is the whole name of that file, for example `besfort-v0.12.0-windows-amd64.zip`.

Check that it is the file we built. With the [GitHub CLI](https://cli.github.com) in version 2.67 or
newer that you are signed in to, in the folder of the download:

```sh
gh attestation verify FILE --repo besfort-ai/besfort
```

Without it, compare the SHA-256 of the file with the line in `SHA256SUMS` on the same page. In the folder of the download:

| System | Command |
|---|---|
| Windows (PowerShell) | `Get-FileHash FILE` |
| macOS | `shasum -a 256 FILE` |
| Linux | `sha256sum FILE` |

Windows shows capital letters, `SHA256SUMS` has small ones. That makes no difference. If Safari left a file that ends
with `.tar`, switch off "Open safe files after downloading" in its settings and download it again.

On a computer with Linux you can also [build the same file yourself](same-files.md) and compare.

## 2. Unpack

**Windows:** first right-click the zip, choose Properties, and tick Unblock if it is there. Windows marks files from the
internet, and stops programs with that mark.

Then open PowerShell with "Run as administrator". `YOU` is the account that downloaded the file, and `FOLDER` is the name
of the file without `.zip`:

```powershell
cd "C:\Users\YOU\Downloads"
Expand-Archive -Force FILE -DestinationPath .
New-Item -ItemType Directory -Force "C:\Program Files\Besfort"
Copy-Item .\FOLDER\besfort.exe "C:\Program Files\Besfort"
```

**Which PowerShell for the next steps?** For the relay as a [service that connects to a server](connect.md#1-connect), stay in this one, with
"Run as administrator". For an AI client on this computer without a server, close it and open a normal one. The two have different config files.

Type this. The first line lets you write `besfort` as on this page, until you close the window. So type it again in each new one:

```powershell
Set-Alias besfort "C:\Program Files\Besfort\besfort.exe"
besfort --version
```

It answers with `besfort` and the version. If Windows stops it: did you tick Unblock before you unpacked the zip? If not, do it now,
and then the whole step 2 again.

**macOS:** open [Terminal](https://support.apple.com/guide/terminal/open-or-quit-terminal-apd5265185d-f365-44cb-8b09-71a064a42125/mac)
(click Spotlight in the menu bar and type "Terminal"), and go to the folder of the download, usually with `cd ~/Downloads`. `sudo` asks for
the password of your Mac and shows nothing while you type.

**The first start of `besfort` on a Mac can bring a warning,** because the file has no signature from Apple. If you checked the file as in
step 1, don't move it to the Trash. Close the warning, open System Settings > Privacy & Security, scroll down and click
[Open Anyway](https://support.apple.com/en-us/102445). Then run `besfort --version` again. The warning comes once more, now with a
button "Open".

**macOS and Linux,** in the folder of the download. `FOLDER` is the name of the file without `.tar.gz`:

```sh
tar -xzf FILE
sudo mkdir -p /usr/local/bin
sudo install -m 755 FOLDER/besfort /usr/local/bin/besfort
besfort --version
```

It answers with `besfort` and the version.

## 3. Create a key on the FortiGate

The relay needs a REST API admin that can only read. The [FortiGate guide](fortigate-setup.md) shows both
parts, the profile (step 1) and the admin with its trusted host (step 2). The FortiGate shows the
key once, so leave that window open until step 5.

No key yet? You can [review a backup file](backup-review.md) first. That needs neither a key nor a connection
to the FortiGate.

## 4. Tell the relay about your FortiGate

**On Linux, do this as your normal user,** not as root and without `sudo`. For root, `init` prepares the
[service](connect.md) instead, and the next steps don't fit.

Put the address of your FortiGate in place of `https://192.168.1.99`, the way you type it in the browser. If there is a port
in it, it belongs to it, as in `https://192.168.1.99:8443`:

```sh
besfort init
besfort fingerprint https://192.168.1.99
```

`init` writes a config file and says where it is. `fingerprint` shows the SHA-256 of the FortiGate's
certificate. Compare it with the FortiGate itself: System > Settings says which certificate it uses,
and System > Certificates > View Details shows its fingerprint.

When both are the same, open the config file:

| System | Command |
|---|---|
| Windows, for an AI client on this computer (PowerShell) | `notepad "$env:LOCALAPPDATA\Besfort\relay\config.json"` |
| Windows, for the service (PowerShell with "Run as administrator") | `notepad "$env:ProgramData\Besfort\relay\config.json"` |
| macOS | `nano "$HOME/Library/Application Support/besfort/relay/config.json"` |
| Linux | `nano ~/.config/besfort/relay/config.json` |

Change two lines. The quotation marks and the commas stay as they are:

- `url`: the address of your FortiGate
- `pin_sha256`: the fingerprint, which is all that `fingerprint` shows behind `SHA-256:`, with the colons

In `nano`, Ctrl+O and Enter save the file, and Ctrl+X closes it.

## 5. Store the key and check

**macOS:** this asks for the key twice and puts it into your keychain. You don't see it while you paste. No message at the end
means that it is stored.

```sh
besfort secret set keychain:fortigate-fw1
```

**Windows:** this asks for the key and stores it encrypted. For the service, use the PowerShell with "Run as administrator" again. Otherwise only programs that run as you can read it. You don't see it while you
paste. When it is stored, a line that begins with "Stored for" says so.

```powershell
besfort secret set dpapi:fortigate-fw1
```

**Linux:** in a terminal, the relay takes the key from this terminal and stores it nowhere. So you enter it again in each new
one. Run this, paste the key and press Enter. Nothing appears while you paste:

```sh
read -rs FGT_KEY && export FGT_KEY
```

**Every program that you start from this terminal can read the key,** not only the relay. So use a terminal of its own
for `besfort check` and `besfort review`, and close it afterwards. While a program from it runs, your other programs can read
the key too.

To keep it running on Linux, set it up as a service and [connect it to a server](connect.md). The service has a stored key.

**Then, on every system:**

```sh
besfort check
```

`check` says `ok` with the model and firmware. If not, it says what to look at.
[More about errors](fortigate-setup.md#4-check)

When the config has mistakes, `check` names them all, with the device and the setting.

## 6. See what to fix

```sh
besfort review
```

This runs on your computer, without any AI. With several devices in the config, you get
[all of them in one report](tools.md#all-devices-in-one-report). For one only, name it with `--device`.

## 7. Ask your assistant

**First: who can read the key?** An assistant that runs commands on your computer, such as Claude Code or the Code tab of
Claude Desktop, runs them as you. What you can read, they can read:

- **macOS and Windows:** the store gives the key to every program that runs as you and asks for it. That is so since step 5,
  whether or not you add the relay to the assistant. A relay with a user of its own and a new key change
  that, [on a Mac](mac-ai-client.md) and [on Windows](windows-ai-client.md).
- **Linux:** a relay with [a user of its own](linux-ai-client.md) keeps the key away from your programs. Without that, every
  program that you start from the terminal with the key has it, and while one of them runs, your other programs can read it
  too.

The key can only read, and only from the address in its trusted host.

If you don't want an assistant to be able to read the key, don't run it under the account that has the key. To stop here, close
the terminal and everything you started from it on Linux. On macOS and Windows, [delete the stored key](#remove-it).

**Then add the relay.**

- **Linux:** follow [the page for Linux](linux-ai-client.md). It takes some minutes more, and then the assistant can ask, but
  not read the key.
- **macOS and Windows,** for Claude Desktop: [these steps](claude-desktop.md#claude-desktop).
- **macOS,** for Claude Code: [the page that keeps the key away from it](mac-ai-client.md). **Windows,** for Claude Code: [the same there](windows-ai-client.md).
  Or on a Mac, when it may read the key:

  ```sh
  claude mcp add --scope user besfort -- /usr/local/bin/besfort mcp
  ```

Only a short try on Linux, with a key that the assistant may read? Then use the command for macOS, open a new terminal, enter
the key there as in step 5, and start `claude` in it.

For all other clients, see [Connect an AI client](claude-desktop.md). Then ask:
"What should we fix first on our firewall?" The answer should name the same points as `besfort review` in step 6.

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer.

## Remove it

1. Take it out of your AI client: for Claude Code with `claude mcp remove besfort`, for Claude Desktop take the part `"besfort": { ... }`
   out of [its settings file](claude-desktop.md#claude-desktop). Then delete the program: on macOS and
   Linux `sudo rm /usr/local/bin/besfort`, on Windows the folder `C:\Program Files\Besfort`. The download and the
   unpacked folder hold a copy of it, so delete them too.
2. Delete the folder `besfort` in the path that `init` named (on Windows `%LOCALAPPDATA%\Besfort`). It holds the
   config and, if you didn't move it, the audit file. Copy that one first if you want to keep it.
3. Delete the stored key. On Windows it was in the folder of point 2, so it is gone. On macOS, open Keychain Access and search
   for `besfort`. On Linux nothing was stored: close the terminal.
4. Delete the API admin on the FortiGate.

## Newer than the release

The guides here are always the newest ones, so that corrections reach you. So a part can be about something that the newest
release, v0.12.0, doesn't have. Such a part begins with **Not in v0.12.0**. If you need it now, build the relay
yourself, with [Go](https://go.dev/dl/) 1.27.5 or newer:

```sh
go install github.com/besfort-ai/besfort/cmd/besfort@main
```

This is the state of today and not a release. The program is in `~/go/bin`, on Windows in `%USERPROFILE%\go\bin`. Put it where
the downloaded one is, as in step 2. Without a path, `besfort --version` shows which one your terminal finds.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
