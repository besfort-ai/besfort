# Keep the key away from the AI client on a Mac

**Not in v0.4.0** is only the file `ai.besfort.mcp.plist` of step 3. The relay itself needs nothing new.

An AI client that runs commands on your Mac, such as Claude Code, runs them as you. What you can read, it can read, and also
what your keychain gives to your programs. So here the relay runs as somebody else: macOS starts it under the user `_besfort`,
and only that user can open the key. The client reaches it through a socket and can only ask questions.

You need the file from [step 1 of the start page](start.md#1-download), a user who may use `sudo`, and a key from
[step 3 there](start.md#3-create-a-key-on-the-fortigate). This page shows a FortiGate with the key `fortigate-fw1`. For other
devices, take the config from [their guides](devices.md) and give each key a file of its own.

**Can you become root without a password?** Then every program that runs as you can too, also a command of the client, and
this page protects nothing. `sudo -k; sudo -n true` should end with "a password is required". And whoever knows your password
can become root, so never type it into the AI client.

**The key is not encrypted here.** It is in a file that only root and `_besfort` can open. Somebody who gets at the disk
itself can read it, unless [FileVault](https://support.apple.com/guide/mac-help/protect-data-on-your-mac-with-filevault-mh11785/mac)
is on. A backup has the key too: Time Machine copies this folder. So encrypt the backup disk, or leave the folder out
in System Settings > General > Time Machine > Options.

**Quit the AI client before you begin,** use a terminal of its own for these steps, and close it afterwards. `sudo` doesn't ask again for some minutes, and a
command of the client must not be able to use that.

**Did the client already run commands on this Mac?** Then one of them can have changed the settings of your shell, so that `sudo` is
another program. Begin with a shell that doesn't read them and looks for programs only where macOS keeps its own:
`exec /usr/bin/env -i HOME="$HOME" TERM="$TERM" PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/zsh -f`. That helps, but it is no proof,
because you type it into the old shell. To be sure, sign out and sign in to macOS as another administrator, whose files the client
can't change. Don't become that administrator with `su` in the old terminal: it asks for a password there. Only in step 3, put the number of the user who runs the client in place of `$(id -u)`. `id -u NAME` shows it. Step 4 is for that user again,
like each line that begins with `claude`.

All of this also goes for [an update](#update) and for [removing it](#remove-it).

## 1. A user for the relay

This looks whether the name or the number 470 is taken. It should say `no such user` twice:

```sh
id _besfort; id 470
```

Is the number taken? Then use another one between 450 and 499 in the next line. **Is the name taken?**
Then stop here, because the next lines would change that account. When `dscl . -read /Users/_besfort RealName` says "Besfort relay", you
did this step before: leave out the first line, and type the other two.

```sh
sudo sysadminctl -addUser _besfort -roleAccount -UID 470 -fullName "Besfort relay" -home /var/empty -shell /usr/bin/false
sudo dscl . -delete /Users/_besfort AuthenticationAuthority
sudo dscl . -create /Users/_besfort Password "*"
```

The first line alone makes a user with an empty password. The other two take the password away, so that nobody can sign in as this
user. macOS has it the same way for its own users of this kind.

Does one of the last two lines say `eDSPermissionError`? Then your terminal may need
[Full Disk Access](https://support.apple.com/guide/mac-help/change-privacy-security-settings-on-mac-mchl211c911f/mac).
Give it that, and type the two lines again. Take the access away when you are done with this page. macOS may close the terminal for
that. Then begin the new one as above, before you type `sudo`.

See that it worked: `dscl . -authonly _besfort ""` has to say `eDSAuthMethodNotSupported`. **Is that word not there? Then stop here,**
because the password can still be empty. Do this check once more after a big update of macOS. We don't know whether one can change
this account.

## 2. The program, the config and the key

The relay gets a folder that only root can change. In `private` are the config and the keys, in `record` the relay writes down
all calls:

```sh
sudo mkdir -p /Library/Besfort/private/keys /Library/Besfort/record
sudo chown -R root:wheel /Library/Besfort
sudo chmod 755 /Library/Besfort /Library/Besfort/private/keys
sudo chmod 700 /Library/Besfort/private /Library/Besfort/record
sudo chmod +a "_besfort allow search" /Library/Besfort/private
sudo chown _besfort /Library/Besfort/record
```

**The program** comes out of the file that you downloaded. It must not come from `/usr/local/bin` or from your downloads as it
is: a command of the client could have put another program there, and that one would get the key. So copy the file to where
only root can change it, and check it there. `FILE` is its whole name. `cat` reads it as you and not as root, so a link in
your downloads can't lead to a file that you may not read:

```sh
cat ~/Downloads/FILE | sudo tee /Library/Besfort/new.tar.gz > /dev/null
shasum -a 256 /Library/Besfort/new.tar.gz
```

Open the page of [the release](https://github.com/besfort-ai/relay/releases/latest) in your browser. Under "Assets", `sha256:` and a checksum stand beside each
file. Is yours not the same? Then stop, and delete the copy with `sudo rm /Library/Besfort/new.tar.gz`. Go on only when the
two are the same:

```sh
sudo mkdir -p /Library/Besfort/new
sudo tar -xzf /Library/Besfort/new.tar.gz -C /Library/Besfort/new --strip-components 1
sudo install -m 755 -o root -g wheel /Library/Besfort/new/besfort /Library/Besfort/besfort
sudo xattr -c /Library/Besfort/besfort
sudo rm -r /Library/Besfort/new /Library/Besfort/new.tar.gz
/Library/Besfort/besfort --version
```

`xattr -c` takes off the mark of a download. With it, macOS can stop a program that has no signature from Apple.

**The config:**

```sh
sudo install -m 644 /dev/null /Library/Besfort/private/config.json
sudo nano /Library/Besfort/private/config.json
```

Write this, with the address of your FortiGate. `/Library/Besfort/besfort fingerprint https://192.168.1.99` shows the fingerprint for
`pin_sha256`, and [step 4 of the start page](start.md#4-tell-the-relay-about-your-fortigate) says how to compare it:

```json
{
  "audit_file": "/Library/Besfort/record/audit.jsonl",
  "fortigate": [
    {
      "name": "fw1",
      "url": "https://192.168.1.99",
      "vdom": "root",
      "credential": "file:fortigate-fw1",
      "pin_sha256": "AA:BB:CC:..."
    }
  ]
}
```

**The key.** The first line waits until you have pasted it and pressed Enter, and shows nothing:

```sh
read -rs KEY
sudo install -m 644 /dev/null /Library/Besfort/private/keys/fortigate-fw1
printf %s "$KEY" | sudo tee /Library/Besfort/private/keys/fortigate-fw1 > /dev/null; unset KEY
```

Check the FortiGate as that user:

```sh
sudo -u _besfort env BESFORT_SECRETS=/Library/Besfort/private/keys /Library/Besfort/besfort --config /Library/Besfort/private/config.json check
```

It says `ok` with the model and firmware.

Everybody may read these two files, but only root and `_besfort` get into the folder `private` where they are.

## 3. The socket

Get the file [ai.besfort.mcp.plist](../service/ai.besfort.mcp.plist) and write into it that you may ask:

```sh
sudo curl -fo /Library/LaunchDaemons/ai.besfort.mcp.plist https://raw.githubusercontent.com/besfort-ai/relay/main/service/ai.besfort.mcp.plist
sudo plutil -replace Sockets.Listeners.SockPathOwner -integer "$(id -u)" /Library/LaunchDaemons/ai.besfort.mcp.plist
sudo chown root:wheel /Library/LaunchDaemons/ai.besfort.mcp.plist
sudo chmod 644 /Library/LaunchDaemons/ai.besfort.mcp.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/ai.besfort.mcp.plist
```

macOS shows a message that a program can run in the background now. That is this one.

## 4. The AI client

For Claude Code:

```sh
sudo -k
claude mcp add --scope user besfort -- /Library/Besfort/besfort mcp --socket /var/run/besfort-mcp.sock
```

`sudo -k` makes `sudo` ask for your password again. Is `claude` not found? Then open a new terminal for the second line.
`--scope user` makes the relay known in all your folders. Did you add a relay with this name before? Run
`claude mcp remove besfort` first, in the folder where you did that. `claude mcp list` should say "Connected".

[Other clients](claude-desktop.md#other-clients) get `"command": "/Library/Besfort/besfort"` and
`"args": ["mcp", "--socket", "/var/run/besfort-mcp.sock"]`.

**Is the key in your keychain already,** from the start page? Then a client could have read it. Make a new key on the FortiGate,
store that one as in step 2, and delete the old one there and in Keychain Access.

## What the client can do now

- It can ask everything that the [tools](tools.md) answer.
- As long as it can't become root, it can't read the key or the config, and it can't change the record of calls. It can't
  send the key to another address, because only root can change the config.

Check the record with `sudo /Library/Besfort/besfort --config /Library/Besfort/private/config.json audit verify`.

Each client gets a relay of its own. Unlike on Linux, there is no limit to how many.

## Update

Quit the AI client, download the new version, and keep the old one:

```sh
sudo cp -p /Library/Besfort/besfort /Library/Besfort/besfort-old
```

Then do the part "The program" of step 2 again, and open the client. A program in `/usr/local/bin` has nothing to do with
this relay. To go back, quit the client and type the next line. [What else to look at when you go back](update.md#5-go-back)

```sh
sudo mv -f /Library/Besfort/besfort-old /Library/Besfort/besfort
```

## When it doesn't work

Ask by hand, as yourself, with `/Library/Besfort/besfort mcp --socket /var/run/besfort-mcp.sock`.

| Message | What it means | What to do |
|---|---|---|
| `no relay listens at` | The socket is off | Step 3. `sudo launchctl print system/ai.besfort.mcp` shows what macOS knows about it |
| `this user may not ask the relay` | The number in the file is another user's | Step 3, from the second line on. Before that, `sudo launchctl bootout system/ai.besfort.mcp` |
| `the relay stopped before it said anything` | The relay found a mistake, for example in the config, or it has no key | `sudo tail -n 5 /Library/Besfort/record/relay.log` shows its message |

## Remove it

Quit the AI client first. This also deletes the record of all calls. To keep it, copy `/Library/Besfort/record/audit.jsonl`
before that:

```sh
claude mcp remove --scope user besfort
```

```sh
sudo launchctl bootout system/ai.besfort.mcp
sudo rm -f /Library/LaunchDaemons/ai.besfort.mcp.plist /var/run/besfort-mcp.sock
sudo rm -r /Library/Besfort
sudo sysadminctl -deleteUser _besfort -keepHome
```

`id _besfort` should say `no such user` now. If not, let your terminal have
[Full Disk Access](https://support.apple.com/guide/mac-help/change-privacy-security-settings-on-mac-mchl211c911f/mac), run the last line again, and
take the access away.

Then delete the API admin on the FortiGate.

For each new version, a test runs these commands on a Mac of GitHub, with a simulated FortiGate. Nobody has tried them with a
real AI client.
