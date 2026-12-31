# Install the relay from a Linux package

There is a `.deb` for Debian and Ubuntu and an `.rpm` for Fedora, Red Hat Enterprise Linux, its free relatives and
openSUSE, each for `amd64` and `arm64`. Both bring the program, `/usr/bin/besfort`, the file of the service, and the
user `besfort` for it. Nothing starts by itself: the service stays off until you turn it on.

There is no package source that your system could ask for updates.

## 1. Install

Download the file for your system from the [release](https://github.com/besfort-ai/besfort/releases/latest) and check it as
in the [start guide](start.md#1-download). The packages have no signature of their own, so only this check tells you where
the file comes from. Then, as root, in the folder of the download:

| System | Command |
|---|---|
| Debian, Ubuntu | `apt install ./FILE.deb` |
| Fedora, Red Hat | `dnf install ./FILE.rpm` |
| openSUSE | `zypper install --allow-unsigned-rpm ./FILE.rpm` |

**Is there an AI client on this computer** that must not get the key? Then don't install it out of your downloads, but from
[a copy that only root can change](linux-ai-client.md#the-program). That also goes for each update and for the way back.

Now go on with the [start guide](start.md#3-create-a-key-on-the-fortigate), or
[connect the relay to a server](connect.md). Two things are different with a package:

- **The program is in `/usr/bin`.** Wherever a guide says `/usr/local/bin/besfort`, write `/usr/bin/besfort`.
- **The file of the service and its user are there already.** In [connect.md](connect.md#linux), leave out the lines with
  `curl` and `useradd`. The lines with `chown` and `chmod` are still needed, after `besfort connect`.

The package says something about the user `besfort`? Then this computer has a user or a group with that name and without the
sign of the relay, and the package leaves it alone. There are two reasons for that:

- You made the user yourself, for the relay, with an older version of the guide. Then all is well. Go on.
- The name belongs to somebody or something else. Then give the service another user before you start it, as in
  [connect.md](connect.md#linux).

## 2. From an earlier setup by hand

A program in `/usr/local/bin` and a service file in `/etc/systemd/system` come before those of the package. The package
says so when it finds them, and changes nothing about them. When the package is installed, take them out, as root:

```sh
rm /usr/local/bin/besfort /etc/systemd/system/besfort.service
systemctl daemon-reload
systemctl restart besfort
hash -r
besfort --version
```

The config, the keys, the record of calls and your lines from `systemctl edit besfort` stay and go on working. An AI
client on this computer that starts `/usr/local/bin/besfort` needs the new path. With
[a socket for the client](linux-ai-client.md#3-the-socket), its service needs the new path too.

## 3. Update

Read the text of the release, download and check the new file, and install it with the same command as in step 1. A relay that
runs starts again with the new version. One that is off stays off.

To let the new version look at your config first, before it takes over, unpack the `.tar.gz` of the same release and do the
first part of [step 2 of the update guide](update.md#2-linux-as-a-service). With an AI client on this computer,
[step 1 there](update.md#1-get-the-new-version) says where to unpack it.

To go back, install the older file: `apt install --allow-downgrades ./FILE.deb`, `dnf downgrade ./FILE.rpm`, or
`zypper install --oldpackage --allow-unsigned-rpm ./FILE.rpm`. Stop the relay before that, and move the audit file, because
the older version can take a newer file for changed. [The update guide](update.md#5-go-back) says more about it. Afterwards
start the relay again:

```sh
systemctl stop besfort
mv -n /var/lib/besfort/audit.jsonl "/root/besfort-audit-$(date +%Y%m%d-%H%M%S).jsonl"
```

Now install the older file. Then:

```sh
systemctl start besfort
```

## 4. Remove

`apt remove besfort-relay`, `dnf remove besfort-relay` or `zypper remove besfort-relay` stops the service and takes the
program out. The rest stays, also after `apt purge`, because nobody can bring it back:

| What | Where |
|---|---|
| Config | `/etc/besfort` |
| Stored keys, encrypted | `/etc/credstore.encrypted` |
| The record of all calls | `/var/lib/besfort` |
| Your own lines for the service | `/etc/systemd/system/besfort.service.d` |
| The user of the service | `besfort` |

[Step 4 of connect.md](connect.md#4-remove-it-from-linux) says how to take these out, and what to do on the server and on
your devices. Do that before you remove the package, because `besfort disconnect` needs the program. There, `rm` says that
the two files of an earlier setup by hand don't exist. That is fine.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
