# Keep the key away from the AI client on Windows

**This page needs v0.5.0 or newer.** An older relay has no `besfort mcp --listen`. [Update it first](update.md).

An AI client that runs commands on your computer, such as Claude Code, runs them as you. What you can read, it can read, and
Windows also gives it the keys that are stored for you. So here the relay runs as somebody else: Windows starts it as a
service, under its own account SYSTEM, and only that account and Administrators can open the key. The client reaches the relay
through a socket, which is a file in a folder, and can only ask questions.

You need the file from [step 1 of the start page](start.md#1-download), an account that is an Administrator, and a key from
[step 3 there](start.md#3-create-a-key-on-the-fortigate). This page shows a FortiGate with the key `fortigate-fw1`. For other
devices, take the config from [their guides](devices.md).

**Best is an account for your daily work that is no Administrator.** If yours is one, the client can't read the key as long as
you say No when Windows asks "Do you want to allow this app to make changes to your device?". One Yes at the wrong moment, or a Windows that never asks,
and it can. So never say Yes to a window that you didn't open yourself, and never start the client with "Run as administrator".

**Quit the AI client before you begin,** and open it again only in step 4.

## 1. The program, the config and the key

Does the relay run on this computer [as a service for a Besfort server](connect.md#windows) already? Then it has a program, a config and
keys, and the relay for the client uses the same ones. It must be v0.5.0 or newer, so [update it](update.md#3-windows-as-a-service)
first if it isn't. Then go on with step 2.

**The program** gets the key, so it must be the one that we built. A command of the client can change what is in your downloads, also after you
checked it. So copy the file to where only an Administrator gets at it, and check it there. Nobody else can open that folder, because a link
in your downloads could lead to a file that you may not read. Open PowerShell with "Run as administrator". Put your name in
place of `YOU`, and the whole name of the file in place of `FILE`:

```powershell
New-Item -ItemType Directory -Force "C:\Program Files\Besfort\new"
cd "C:\Program Files\Besfort"
icacls new /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
Copy-Item "C:\Users\YOU\Downloads\FILE" new\new.zip
Get-FileHash new\new.zip
```

Open the page of [the release](https://github.com/besfort-ai/besfort/releases/latest) in your browser. Under "Assets", `sha256:` and a checksum stand beside each
file. Capital and small letters make no difference. Is yours not the same? Then stop, and delete the copy with
`Remove-Item -Recurse -Force "C:\Program Files\Besfort\new"`. Go on only when the two are the same:

```powershell
cd "C:\Program Files\Besfort"
Unblock-File new\new.zip
Expand-Archive -Force new\new.zip -DestinationPath new\files
if (Test-Path besfort.exe) { Move-Item -Force besfort.exe besfort-old.exe }
Copy-Item new\files\*\besfort.exe .
Remove-Item -Recurse -Force new
.\besfort.exe --version
```

**The config:**

```powershell
cd "C:\Program Files\Besfort"
.\besfort.exe init
notepad C:\ProgramData\Besfort\relay\config.json
```

Write the address and the fingerprint of your FortiGate into it, as in
[step 4 of the start page](start.md#4-tell-the-relay-about-your-fortigate). As the credential, write `dpapi:fortigate-fw1`. Then store the key and look whether it works:

```powershell
cd "C:\Program Files\Besfort"
.\besfort.exe secret set dpapi:fortigate-fw1
.\besfort.exe check
```

It says `ok` with the model and firmware. The key is encrypted for this computer. But a copy of the whole disk has all that is needed to
read it, so turn on BitLocker and encrypt your backups.

## 2. Who may ask

Open a normal PowerShell, as the person who uses the client, and type `whoami`. It shows a name such as `office-pc\anna`.

Now the PowerShell of the Administrator again. Put that name in place of `WHOAMI`. The folder is for the socket: this person can open it, and
nobody else but Administrators and SYSTEM. The socket gets its rights from the folder. It stands beside the program, because only an
Administrator can make something there. So no command of the client can put a folder of its own, or a link, in its place before you:

```powershell
$person = "WHOAMI"
$folder = "C:\Program Files\Besfort\ask"
New-Item -ItemType Directory -Force $folder
icacls $folder /setowner "*S-1-5-32-544"
icacls $folder /reset
icacls $folder /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${person}:(RX)"
icacls $folder /grant "${person}:(OI)(IO)(R,W)"
```

`S-1-5-18` is SYSTEM and `S-1-5-32-544` the group of the Administrators, in every language of Windows. The lines with
`setowner` and `reset` clear old rights when you do this step again. The relay doesn't start
when the folder is open to a group that Windows made, such as Users or Domain Users.

For a second person, run the first line with that name, the second one, and then this:

```powershell
icacls $folder /grant "${person}:(RX)" "${person}:(OI)(IO)(R,W)"
```

Do that only when the two trust each other. One of them can take all 32 places (eight in v0.8.2 and older) for as long as they want, and the record of calls has only the name that
each client gives itself, not the person.

## 3. Start the relay

In the same PowerShell:

```powershell
$run = New-ScheduledTaskAction -Execute "C:\Program Files\Besfort\besfort.exe" -Argument 'mcp --listen "C:\Program Files\Besfort\ask\mcp.sock" --log'
$start = (New-ScheduledTaskTrigger -AtStartup),
  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))
$who = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount
$how = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
Register-ScheduledTask -TaskName "Besfort relay for AI clients" -Action $run -Trigger $start -Principal $who -Settings $how
Start-ScheduledTask -TaskName "Besfort relay for AI clients"
```

If the relay ever ends, Windows starts it again within five minutes. While it runs, nothing happens. Up to 32 clients can
use it at the same time (eight in v0.8.2 and older).

## 4. The AI client

Close the PowerShell of the Administrator, and open a normal one. For Claude Code:

```powershell
claude mcp add --scope user besfort "--" "C:\Program Files\Besfort\besfort.exe" mcp --socket "C:\Program Files\Besfort\ask\mcp.sock"
```

The quotes around `--` are needed, because PowerShell can take it away otherwise. `--scope user` makes the relay known in all your folders. Did you add a relay with this name before? Run
`claude mcp remove besfort` first, in the folder where you did that. `claude mcp list` should say "Connected".

[Other clients](claude-desktop.md#other-clients) get `"command": "C:\\Program Files\\Besfort\\besfort.exe"` and
`"args": ["mcp", "--socket", "C:\\Program Files\\Besfort\\ask\\mcp.sock"]`.

**Is the key stored for you already,** from the start page? Then a client could have read it. Make a new key on the FortiGate, store
that one as in step 1, and delete the old one there and [on this computer](start.md#remove-it).

## What the client can do now

- It can ask everything that the [tools](tools.md) answer.
- As long as it doesn't become an Administrator, it can't read the key or the config, and it can't change the record of calls. It
  can't send the key to another address, because only an Administrator can change the config.

## After a change

The relay reads the config and the key only when it starts. So quit the client, and start the relay again in PowerShell as
Administrator. The line in the middle waits until the old one is gone. Does the service for a Besfort server run here too?
Then it always waits its 20 seconds, which does no harm:

```powershell
Stop-ScheduledTask -TaskName "Besfort relay for AI clients"
for ($i = 0; $i -lt 40 -and (Get-Process besfort -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
Start-ScheduledTask -TaskName "Besfort relay for AI clients"
```

## Update

Quit the AI client, download the new version, do the part "The program" of step 1 again, and start the relay again as above. If the
service for a Besfort server runs here too, [update that one](update.md#3-windows-as-a-service) instead. Both use the same program.

The old program stays as `besfort-old.exe`. This takes it back, and then the relay has to start again.
[What else to look at when you go back](update.md#5-go-back)

```powershell
cd "C:\Program Files\Besfort"
Move-Item -Force besfort.exe besfort-new.exe
Move-Item besfort-old.exe besfort.exe
```

## When it doesn't work

Ask by hand, as yourself, with `& "C:\Program Files\Besfort\besfort.exe" mcp --socket "C:\Program Files\Besfort\ask\mcp.sock"`.

| Message | What it means | What to do |
|---|---|---|
| `no relay listens at` | The relay doesn't run | `Get-ScheduledTask "Besfort relay for AI clients"` shows whether Windows knows it. Why it ended is in `C:\ProgramData\Besfort\relay\mcp.log`. Read it as Administrator |
| `this user may not ask the relay` | The folder is closed for you | Step 2, with the name that `whoami` shows |
| `the relay stopped before it said anything` | 32 clients use it already (eight in v0.8.2 and older), or it ended just now | Close one of them, or look into the same file |
| `is there already and is no socket of a relay`, in `mcp.log` | Something changed the socket. Somebody who may ask can do that | As Administrator, delete `C:\Program Files\Besfort\ask\mcp.sock`. The relay comes back within five minutes |
| `so others on this computer could ask this relay`, in `mcp.log` | The folder is open to more than you named | Step 2 again |

## Remove it

Quit the AI client first, and take the relay out of it, in a normal PowerShell:

```powershell
claude mcp remove --scope user besfort
```

Then in PowerShell opened with "Run as administrator":

```powershell
Stop-ScheduledTask -TaskName "Besfort relay for AI clients"
Unregister-ScheduledTask -TaskName "Besfort relay for AI clients" -Confirm:$false
Start-Sleep 2
Remove-Item -Recurse -Force "C:\Program Files\Besfort\ask"
```

Does this computer also run the service for a Besfort server? Then you are done, because the rest belongs to that one. Otherwise the next
command deletes the program, the config, the key and the record of all calls. To keep the record, copy
`C:\ProgramData\Besfort\relay\audit.jsonl` before that:

```powershell
cd \
Remove-Item -Recurse -Force "C:\Program Files\Besfort", C:\ProgramData\Besfort
```

Then delete the API admin on the FortiGate.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
