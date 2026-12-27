# Move the relay to another computer

For a relay that is [connected to a server](connect.md). Your people notice almost nothing: the new computer gets ready
while the old one goes on, and then takes its place within seconds.

| What | Goes along? |
|---|---|
| `config.json` and the files it names as `ca_file` | Yes, copy them |
| The tokens of the devices | No, make new ones. The old computer encrypted them for itself |
| The relay's own key, and `server.json` beside the config | No. The new computer gets its own when it connects |
| The way to the server: `HTTPS_PROXY`, and the file you gave to `--ca-file` | Yes, set up both again. The proxy is needed twice, [for `connect` and for the service](connect.md#1-connect). `besfort check` uses neither, so a mistake shows only during the change-over |
| The audit file | It stays a record of its own. Keep a copy, and let the new relay begin a new one |

**On both computers, work as root on Linux.** On Windows, use a terminal opened with "Run as administrator" for every
command, also for `init`, `secret set` and `check`. Otherwise they use your own folder, and the service finds neither
the config nor the tokens. On macOS, work as yourself.

## 1. Make the new computer ready

The old relay runs on during all of this.

1. Install the relay on the new computer ([start guide](start.md)), the same version or a newer one.
2. On each device, make a second account or key for the new computer, with the same rights. On a FortiGate that is a
   second API admin with the read-only profile that is there already, and under Trusted Hosts only the address of the new
   computer ([the steps](fortigate-setup.md#2-rest-api-admin)). On an OPNsense, the group has the
   address of the old computer under Source Networks: add the new one there. If a switch only allows certain addresses,
   do the same there. The old account or key stays until the end.
3. Run `besfort init` on the new computer. It says where the config lies. Put the content of the old `config.json`
   there.
4. Look at three settings in it:
   - `credential`: another system keeps the tokens in another place, `systemd:` on Linux, `dpapi:` on Windows,
     `keychain:` on macOS.
   - `ca_file`: copy the file too, and correct the path.
   - `audit_file`: on Linux always `/var/lib/besfort/audit.jsonl`, because the service can write nowhere else.
     `besfort check` doesn't notice every wrong place. On Windows and macOS, leave it out or take a path on the new
     computer.
5. Store the new tokens with `besfort secret set`, under the names in the config. For a directory of Microsoft Entra, make
   [a new key](entra-setup.md#7-a-new-key) instead, and for Microsoft Azure, too.
6. Check the devices: `besfort check`. On Linux, set up the service first and
   [let systemd start the check](connect.md#linux). Don't start the service yet.

Go on only when every device says `ok`.

## 2. Change over

1. In Besfort, open the page "Relay" and click "Get a code for a new relay" under "Replace it". Don't click
   "Disconnect", or the old relay is off too early. The code works once and for 10 minutes.
2. Go on only if `besfort check` on the new computer said `ok` for every device: `connect` finds mistakes in the config,
   but it doesn't look for the keys, and it doesn't ask the devices. Then run the line from the page on the new computer.
   Add `--ca-file` if the old relay needed it. From this moment the server refuses the old relay. It stops by itself, and
   its log says: "this relay is not known to the server, or it was disconnected there".
3. Start the new relay ([keep it running](connect.md#2-keep-it-running)).
4. `besfort status` says "Connected since", and the page "Relay" says "Connected". Ask a question in your AI client that
   needs a device.

It doesn't work? Until you begin step 3, the old computer can come back: run `besfort disconnect` there, connect it with
a new code from the same button, and start its relay again. Then the server refuses the new one. To try the new one again
later, run `besfort disconnect` on it first. **Each time, do nothing on the server,** although the message says so: you
would switch off the relay that works.

## 3. Switch the old one off for good

Do this when the new relay has worked for a day or two.

1. On each device, delete the **old** account or key, and take the address of the old computer out where you added the
   new one. Now a copy of the old token, for example in a backup of the old
   computer, opens nothing any more.
2. Keep the record. `besfort audit verify` checks the old audit file and shows the number of its events and the last
   hash. Copy the file to a place where you keep records, and note both beside it.
3. On the old computer, stop the relay and run `besfort disconnect`. It deletes the relay's own key. **Do nothing on the
   server,** although the message says so: the server knows only the new relay by now, and you would switch that one
   off.
4. Remove the relay from the old computer, on [Linux](connect.md#4-remove-it-from-linux),
   [Windows](connect.md#5-remove-it-from-windows) or [macOS](connect.md#6-remove-it-from-macos). Leave out `disconnect`, which
   you have done, and the last sentence about the server and the devices: it would hit the new relay.

## If the old computer is broken or stolen

1. In Besfort, open the page "Relay" and click "Disconnect". The old relay gets no more questions.
2. On each device, delete the account or key of the old computer at once, not only at the end.
3. Now the button on the page is called "Connect a relay". Go through [step 1](#1-make-the-new-computer-ready) and
   [step 2](#2-change-over). Without the old `config.json`, write a new one as in the guide for
   your device: [FortiGate](fortigate-setup.md), [OPNsense](opnsense-setup.md), [switch](switch-setup.md),
   [Veeam](veeam-setup.md), [UniFi](unifi-setup.md), [Microsoft Entra](entra-setup.md), [Microsoft Azure](azure-setup.md) or [domain](active-directory-setup.md).

## What was tried

On one Linux computer, with two separate sets of system folders in place of two computers, a simulated FortiGate and a
small test server: step 1 and step 2, going back to the old relay, and from step 3 `audit verify` and `disconnect`. The
old token, copied to the new computer, did not open there. Both sides used the same API token. Not tried: two real
computers, the service itself during the move, Windows and macOS. If a step doesn't work, please
[open an issue](https://github.com/besfort-ai/relay/issues).
