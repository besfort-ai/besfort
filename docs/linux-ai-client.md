# Keep the key away from the AI client on Linux

An AI client that runs commands on your computer, such as Claude Code, runs them as you. What you can read, it can read. So
here the relay runs as somebody else: systemd starts it under the user `besfort` and gives the key only to it. The client
reaches it through a socket and can only ask questions.

You need systemd 251 or newer, `sudo`, the file from [step 1 of the start page](start.md#1-download), and a key from
[step 3 there](start.md#3-create-a-key-on-the-fortigate).
There is a page [for the Mac](mac-ai-client.md) too, but nothing like it for Windows. [What is true there](start.md#7-ask-your-assistant)

This page shows a FortiGate with the key `fortigate-fw1`.

**For an [OPNsense](opnsense-setup.md),** take the config from its guide, with `"credential": "systemd:opnsense-edge"`. The line
with `audit_file` goes above `"opnsense"`. Write `opnsense-edge` wherever this page says `fortigate-fw1`.

**For a [switch](switch-setup.md),** take the config from its guide, with `systemd:sw1-auth` and `systemd:sw1-priv`. The line with
`audit_file` goes above `"switches"`. Leave out `besfort fingerprint`. A switch has two passwords, so these lines are different:

```sh
# step 1, in place of the line with "secret set"
sudo /usr/local/bin/besfort secret set systemd:sw1-auth
sudo /usr/local/bin/besfort secret set systemd:sw1-priv

# step 2, in place of the line with "check"
sudo systemd-run --pipe --wait -p User=besfort -p StateDirectory=besfort -p StateDirectoryMode=0700 -p LoadCredentialEncrypted=sw1-auth -p LoadCredentialEncrypted=sw1-priv /usr/local/bin/besfort --config /etc/besfort/relay/config.json check
```

In the file of step 3, write two lines in place of the one with `LoadCredentialEncrypted=`:

```text
LoadCredentialEncrypted=sw1-auth
LoadCredentialEncrypted=sw1-priv
```

In [Remove it](#remove-it), write `/etc/credstore.encrypted/sw1-auth /etc/credstore.encrypted/sw1-priv` in place of
`/etc/credstore.encrypted/fortigate-fw1`.

**For a [domain](active-directory-setup.md),** take the config from its guide, with `"credential": "systemd:ad-office"`. The
line with `audit_file` goes above `"active_directory"`. Write `ad-office` wherever this page says `fortigate-fw1`, and skip
`besfort fingerprint` when you have a `ca_file`. After `besfort init`, copy that file, in the folder where it is:
`sudo install -m 644 company-ca.pem /etc/besfort/relay/`.

**Can you become root without a password?** Then every program that runs as you can too, also a command of the client, and
this page protects nothing. That is so when `sudo` asks for no password, and also when you are in the group `docker`, `lxd`
or `incus-admin`: whoever may start containers can read every file. `id` shows your groups. Change that first, or run the relay
[on another computer](connect.md).

**Quit the AI client before you begin,** use a terminal of its own for these steps, and close it afterwards. `sudo` doesn't ask
again for some minutes, and a command of the client must not be able to use that.

## The program

Do this also when the program is in `/usr/local/bin` already, because you did [step 2 of the start page](start.md#2-unpack) as
yourself. The relay runs with the key, so its program must not come straight out of your downloads: a command of the client could
have put another one there after you checked the file. So copy the file to where only root can change it, and check it there. `FILE`
is its whole name. `cat` reads it as you and not as root, so a link in your downloads can't lead to a file that you may not read:

```sh
sudo mkdir /usr/local/lib/besfort-new
cat ~/Downloads/FILE | sudo tee /usr/local/lib/besfort-new/FILE > /dev/null
sudo sha256sum /usr/local/lib/besfort-new/FILE
```

Does the first line say that the folder exists? Then remove it with `sudo rm -r /usr/local/lib/besfort-new`, and begin again.

Open the page of [the release](https://github.com/besfort-ai/relay/releases/latest) in your browser. Under "Assets", `sha256:` and a
checksum stand beside each file. **Is yours not the same? Then stop,** and remove the folder with the same line. Go on only when
the two are the same:

```sh
sudo tar -xzf /usr/local/lib/besfort-new/FILE -C /usr/local/lib/besfort-new --strip-components 1
sudo install -m 755 -o root -g root /usr/local/lib/besfort-new/besfort /usr/local/bin/besfort
sudo rm -r /usr/local/lib/besfort-new
```

Is `FILE` a [package](linux-packages.md)? Then install that copy in place of the first two of these lines, for example with
`sudo apt install /usr/local/lib/besfort-new/FILE`. Do all of this for each new version, too.

## 1. The config and the key

If `/etc/besfort/relay/config.json` is there already, because this relay is [connected to a server](connect.md), go on with
step 3. If its service has another user than `besfort`, write that name into the lines of step 3 too.

```sh
sudo /usr/local/bin/besfort init
besfort fingerprint https://192.168.1.99
sudo nano /etc/besfort/relay/config.json
```

Put in the address and the fingerprint, as in [step 4 of the start page](start.md#4-tell-the-relay-about-your-fortigate), and
add a first line for the record of all calls:

```json
{
  "audit_file": "/var/lib/besfort/audit.jsonl",
  "fortigate": [
```

Then store the key. This asks for it and shows nothing while you paste:

```sh
sudo /usr/local/bin/besfort secret set systemd:fortigate-fw1
```

## 2. A user for the relay

Look whether somebody has the name `besfort` already. If this shows something, read
[what to do then](connect.md#linux) first:

```sh
getent passwd besfort; getent group besfort
```

Then make the user. It can read the config, but not change it:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --comment "Besfort relay" besfort
sudo chown -R root:besfort /etc/besfort
sudo chmod 750 /etc/besfort
sudo chmod 2750 /etc/besfort/relay
sudo chmod 640 /etc/besfort/relay/config.json
```

Check the FortiGate. Only a service can read the key, so systemd starts the check:

```sh
sudo systemd-run --pipe --wait -p User=besfort -p StateDirectory=besfort -p StateDirectoryMode=0700 -p LoadCredentialEncrypted=fortigate-fw1 /usr/local/bin/besfort --config /etc/besfort/relay/config.json check
```

It says `ok` with the model and firmware. With `review` in place of `check` you get the review. With several devices,
add `--device` and the name: `review --device fortigate-fw1`.

## 3. The socket

Get the two files, [besfort-mcp.socket](../service/besfort-mcp.socket) and
[besfort-mcp@.service](../service/besfort-mcp@.service):

```sh
for f in besfort-mcp.socket besfort-mcp@.service; do
  sudo curl -fo "/etc/systemd/system/$f" "https://raw.githubusercontent.com/besfort-ai/relay/main/service/$f"
done
```

Say which keys the relay gets. Run `sudo systemctl edit besfort-mcp@.service` and write this between the two comments at the
top, with one line `LoadCredentialEncrypted` for each key:

```ini
[Service]
LoadCredentialEncrypted=fortigate-fw1
```

Two more things can go below it: `User=` and `Group=`, if the user has another name than `besfort`. And if the relay came as
a [package](linux-packages.md), these two lines, because the program is in another place then:

```ini
ExecStart=
ExecStart=/usr/bin/besfort --config /etc/besfort/relay/config.json mcp
```

Say who may ask. Run `sudo systemctl edit besfort-mcp.socket`, with your own user name for `NAME`:

```ini
[Socket]
SocketUser=NAME
```

Then turn it on:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now besfort-mcp.socket
```

## 4. The AI client

For Claude Code, as your normal user:

```sh
sudo -k
claude mcp add --scope user besfort -- /usr/local/bin/besfort mcp --socket /run/besfort-mcp.sock
```

`sudo -k` makes `sudo` ask for your password again, or a command of the client in this terminal could go on using it.
`--scope user` makes the relay known in all your folders. From a [package](linux-packages.md), the program is
`/usr/bin/besfort`.

Did you add a relay with this name before? Run `claude mcp remove besfort` first, in the folder where you did that. An entry
for one folder counts there before the one for all folders. `claude mcp list` should say "Connected".

[Other clients](claude-desktop.md#other-clients) get `"command": "/usr/local/bin/besfort"` and
`"args": ["mcp", "--socket", "/run/besfort-mcp.sock"]`.

**Did you type the key into a terminal before?** While a program from that terminal ran, a client could read the key, also one
in another terminal. Make a new key on the FortiGate, store it as in step 1, and delete the old one there.

## What the client can do now

- It can ask everything that the [tools](tools.md) answer, up to eight clients at the same time. Everybody who is
  `SocketUser` can do that, with any program.
- As long as it can't become root, it can't read the key or the config, and it can't change the record of calls. It can't
  send the key to another address, because only root can change the config.

Check the record with `sudo /usr/local/bin/besfort audit verify`. It is the file `/var/lib/besfort/audit.jsonl`.

## When it doesn't work

`claude mcp list` says that the connection failed? Then ask by hand, as the same user, with
`besfort mcp --socket /run/besfort-mcp.sock`.

| Message | What it means | What to do |
|---|---|---|
| `no relay listens at` | The socket is off, or its path is another one | `systemctl status besfort-mcp.socket` |
| `this user may not ask the relay` | `SocketUser` is somebody else, or it isn't set | Step 3, then `sudo systemctl restart besfort-mcp.socket` |
| `the relay stopped before it said anything` | The relay found a mistake, for example in the config, or it has no key. Or eight clients are connected already | `sudo journalctl -u 'besfort-mcp@*' -n 20` shows its message. Quit a client you don't need |

## Remove it

Quit the AI client first. Then:

```sh
claude mcp remove --scope user besfort
sudo systemctl disable --now besfort-mcp.socket
sudo rm -r /etc/systemd/system/besfort-mcp.socket /etc/systemd/system/besfort-mcp.socket.d
sudo rm -r /etc/systemd/system/besfort-mcp@.service /etc/systemd/system/besfort-mcp@.service.d
sudo systemctl daemon-reload
```

Is this relay connected to a server too? Then stop here, because the service needs the rest.

Did the relay come as a [package](linux-packages.md)? Then its page says how to remove the rest.

If not, take out the program, the config and the key as well. This also deletes the record of all calls. To keep it, copy
`/var/lib/besfort/audit.jsonl` to another folder first:

```sh
sudo rm -r /usr/local/bin/besfort /etc/besfort /var/lib/besfort /etc/credstore.encrypted/fortigate-fw1
```

Last, the user. If you took another name in step 2, put it into the first line. This deletes the user only if it has the mark
from step 2:

```sh
SERVICE_USER=besfort
getent passwd "$SERVICE_USER" | grep ':Besfort relay:' && sudo userdel "$SERVICE_USER"
```

Delete the API admin on the FortiGate too.

## What was tried

On Ubuntu 26.04 with systemd 259 and a simulated FortiGate: the steps with an unpacked program, also with another name for
the user, and the removal. The same with the lines for an OPNsense, for a switch and for a domain, all simulated, with a small
client written for it in place of Claude Code, and with the two service files from `curl`. The lines of "The program" ran by
themselves, in a folder for the test.
While a relay ran, a program of the same person could open neither its memory and variables nor the config, the stored key
and the record. A second person got no answer. That was with builds from December 2026. Not tried: the
lines for a package, `sudo -k`, a `ca_file`, Claude Code itself on that computer, a restart of the computer, and other systems.
