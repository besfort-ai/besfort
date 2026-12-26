# When something does not work

What you see on your own Besfort server, why, and what to do, in the order of the [setup](setup.md). All
commands run on the server in the folder `besfort/deploy`. Begin with `./healthy.sh`. It says
[in plain sentences](setup.md#is-all-well) what is fine and what needs you. These two show more:

```sh
docker compose ps -a
docker compose logs --tail 50 app web roles migrate
```

In the first list, `app`, `db` and `web` are up, and `roles` and `migrate` have ended with 0. That is right: those two
only prepare the database. With the backup every night, `backup` is up too.

## The address does not open

| You see | Why | What to do |
|---|---|---|
| The browser finds no such address | The DNS record is missing or new | Run `./setup.sh`. It compares the record with this server |
| The browser waits, then gives up | The server is off, or something in front of it blocks ports 80 and 443 | If you can't sign in to the server either, start it at your provider. Otherwise open both ports in the firewall of your provider and on the server |
| A warning about the certificate, or an error about a secure connection | There is no certificate yet | Look for `could not get certificate` in `docker compose logs web`. The reason stands behind it |
| `502` right after a start or an update | The web server is there before the app, which waits for the database first | Wait a minute and open the page again. After that, the next line helps |
| `502`, or an empty page | The app is not running. [Behind your own web server](setup.md#behind-your-own-web-server), the page can also say that `X-Real-IP` is missing | Look at `docker compose ps -a` and at the log of `app`, `roles` and `migrate` |
| Not available right now, on every page, and `database not reachable` at `/readyz` | The database stopped while the app ran | `docker compose logs db` says why, for example [a full disk](#the-disk-is-full). Then `docker compose restart db` |
| Besfort is starting, for more than a minute, and `starting` at `/readyz` | The app cannot reach the database, or the sign-in service of Microsoft or Google | `docker compose logs app` has a line `not ready yet` with the reason |
| Besfort is away for some seconds, and that comes back | The memory can be full | [Look whether it was](#the-memory-is-full) |

Is Besfort [behind your own web server](setup.md#behind-your-own-web-server)? Then that one has the certificate,
so look there. Caddy and Traefik write into their log why they can't get one. With nginx, look at the program that renews
it, for example certbot.

Otherwise the certificate comes from Let's Encrypt, which opens the address from the internet. So it needs a right DNS record and
an open port 80. After you corrected something, run `docker compose restart web`: the next try is then at once.

Is the server [only in your own network](own-network.md)? Then [that page](own-network.md#when-it-does-not-work) has the reasons
for a warning about the certificate.

## The certificate ends

On the page "Home", admins read when the certificate of the server ends soon: when only a sixth of its
time is left, about two weeks of 90 days, and at most 30 days before. `./healthy.sh` says it too. What to do depends on where it comes from:

- **You did not choose one:** then it comes from Let's Encrypt, and Besfort renews it by itself, weeks before its end.
  Something is in the way. `docker compose logs web` says what, behind `could not get certificate`. Mostly the internet no
  longer reaches port 80 and 443 of the server, or the name leads to another address. After the repair, run
  `docker compose restart web`.
- **`./setup.sh` made it, for only your own network:** run `./setup.sh && docker compose up -d`. That takes the next one.
- **It is from your company:** put the new files into the folder `certificate`, see
  [A certificate of your company](own-network.md#a-certificate-of-your-company).
- **Your own web server has it, and you set `BESFORT_CERTIFICATE_FROM`:** renew it there. The part
  [above](#the-address-does-not-open) says where to look with Caddy, Traefik and nginx.

The app looks once an hour, so the line can stay for that long afterwards. With `compose.behind.yaml`, the page says
nothing, because the certificate is your own web server's business there.

## Sign-in with Microsoft

| The page says | What to do |
|---|---|
| Microsoft did not say whether you used multi-factor authentication | The claim `amr` is missing: [step 1](setup.md#1-register-the-app-in-microsoft-entra), point 4 |
| Nobody can become the admin yet | The claim `acct` is missing: [step 1](setup.md#1-register-the-app-in-microsoft-entra), point 4. It can take some minutes until Microsoft sends it. Then sign in again |
| Microsoft signed you in without multi-factor authentication | Sign in again in a private window, with a passkey or the Microsoft Authenticator app. If the page comes back, require MFA for Besfort in Microsoft Entra |
| Your organization may not sign in to Besfort | The ID of your directory is not in `BESFORT_ALLOWED_TENANT_IDS` in `.env`. Correct it and run `docker compose up -d`. Is this person a guest in your directory? Then don't add theirs, or everybody there gets in: [Who may sign in](setup.md#who-may-sign-in) |
| Sign-in failed | Mostly the client secret: it ran out, or `.env` holds its ID and not its value. [Renew it](setup.md#renew-the-secret). `docker compose logs app` has a line `sign-in failed` with the answer of Microsoft. `AADSTS7000222` means that the secret ran out, `AADSTS7000215` that the value is wrong. Does it say `token is expired` or `before the nbf`? Then [the clock is wrong](#the-clock-is-wrong) |
| Sign-in is not available right now | The app does not reach its database: see [above](#the-address-does-not-open) |
| Sign-in was stopped or refused | Somebody clicked "Cancel", or Microsoft refused. The line `identity provider returned an error` in the log of `app` has its short reason |
| This sign-in link is not from this browser or has expired | Start again at the address of your server, not from a bookmark of Microsoft's page. The browser has to accept cookies |
| You have no access | An admin removed this person. Another admin lets them in again on the page "Users" |

An error on Microsoft's own page has a number that begins with `AADSTS`:

| Number | What to do |
|---|---|
| `AADSTS50011` | The redirect URI has to be exactly `https://<your address>/auth/callback/microsoft` |
| `AADSTS700016` | The application (client) ID in `.env` is wrong |
| `AADSTS50194` | The app is registered for one directory only: [step 1](setup.md#1-register-the-app-in-microsoft-entra) |
| `AADSTS50105` | "Assignment required?" is on, and this person is not added: [Who may sign in](setup.md#who-may-sign-in) |
| `AADSTS65001`, or a page that asks for an admin | Click "Grant admin consent" in the app registration. Is this person from another directory? Then [an admin of that one](setup.md#who-may-sign-in) has to agree |

Microsoft has a [list of all numbers](https://learn.microsoft.com/entra/identity-platform/reference-error-codes).
For Google, see [Sign in with Google](google.md#when-it-does-not-work).

If nobody is Admin any more, or if only guests use Besfort and it says "There is no admin yet", [make somebody an admin on the server](setup.md#no-admin-left).

## The relay does not connect

**When you connect it**, the line from the page "Relay" says why it does not work:

| `besfort connect` says | What to do |
|---|---|
| this code is wrong, was used already or has expired | Get a new one on the page "Relay" |
| this relay is already connected to ... | It is connected, so it only has to [run](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#2-keep-it-running). To connect it again, run `besfort disconnect` first |
| the server cannot be reached | The reason stands at the end of the line. Open the address of the server in a browser on that computer. Behind a proxy, set `HTTPS_PROXY` |
| ... certificate signed by unknown authority | A firewall or proxy between the relay and the server opens encrypted connections. Exclude the address of your server there. If your server really has a certificate of your own authority, connect with [`--ca-file`](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#1-connect) |
| the server answered with status 502 or 503 and not as a Besfort server does | Besfort is not running or still starting: see [above](#the-address-does-not-open) |
| the server answered with another status and not as a Besfort server does | Something else answers at this address, for example a proxy or a login page in front of it |
| something went wrong at the other end | The database of Besfort does not answer: see [above](#the-address-does-not-open) |
| the relay and the server do not speak the same version | Update the older one of the two |

**When it was connected** and the page "Relay" says "Not connected", look on that computer with `besfort status`:

- **The relay runs and tries again:** the reason stands behind "trying again". Mostly the server or the way to it is
  gone, and the relay connects by itself when it is back. With "another relay connected with the same key", it
  [runs twice](#the-relay-connects-again-and-again).
- **The relay is not running:** [its messages](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#where-the-relay-writes-what-happens)
  say why it stopped. After one of these it does not try again:

| The relay's last message | What to do |
|---|---|
| the server did not accept the proof of who this relay is | Run `besfort disconnect`, and click "Disconnect" on the page "Relay". Then connect it with the line from that page, not with another name of the same server |
| the relay and the server do not speak the same version | Update the older one of the two |
| this relay is not known to the server, or it was disconnected there | Somebody disconnected it on the page "Relay", or another relay took its place. If another one is in use, leave this one off. Otherwise run `besfort disconnect` and connect it with a new code |

**The address of Besfort changed?** The relay is tied to the old one. So run `besfort disconnect` on its computer, click
"Disconnect" on the page "Relay", and connect it with the line from that page. All accepted findings are open again then.
Each AI client needs the new address too: people add Besfort there again, as the page "AI clients" shows.

## The relay connects again and again

The page "Relay" says that the relay connected many times in the last 30 minutes. If nobody restarted it, it mostly runs
twice with the same key: in a terminal and as a service, on a copied virtual machine, or in a container whose folder was
copied. Each new connection ends the other one, so the two take turns, first every few seconds, later every few minutes.

**An answer can come from either one.** If they don't know the same devices, a device seems to come and go. And some
calls end in the middle.

1. **Find the other one.** `besfort status` says "another relay connected with the same key" on both, again and again.
   Look at the service, at open terminals and at copies of this computer or container.
2. **On the same computer,** end one of the two. Both use the same files, so don't run `besfort disconnect` here.
3. **On another computer,** stop the relay there and run `besfort disconnect`. That deletes the key only there. Its last
   sentence says to remove the relay on the server too. Don't, because that would shut out the one you keep.
4. **Nobody knows where the other one is?** Then somebody may have a copy of the key. Shut it out at once: click "Get a
   code for a new relay" on the page "Relay", run `besfort disconnect` on the one you keep and connect it with the code.
   The old key no longer works then. All accepted findings are open again. A copy of the whole computer or container
   can have the keys of your devices too, and those go on working. So make new ones, and delete the old ones on each
   device.

The page stops saying it a few minutes after only one is left.

Is there only one? Then the connection between the relay and the server breaks again and again. The reason stands behind
"trying again" in `besfort status`.

## The AI client gets no tools

| You see | Why | What to do |
|---|---|---|
| No relay of this organization is connected | Without a relay there are no tools | See above, then reconnect Besfort in the AI client, in Claude Code with `/mcp` |
| All AI access of this organization is paused | An admin paused it | An admin clicks "Resume" on any page. Then reconnect Besfort in the AI client |
| The client says that it needs a sign-in | The connection has ended. It lasts [at most 30 days](ai-clients.md#how-long-it-lasts) | Sign in again, in Claude Code with `claude mcp login besfort` |
| Nothing works since the address of Besfort changed | Each client is tied to the address that it was connected with | Add Besfort there again, with the address on the page "AI clients" |
| this AI client may not read a device with this name | It was not chosen for this client, or the name is another one | Whoever connected the client opens the page "AI clients" and clicks "Choose devices" |
| the call took longer than 60 seconds | The relay or the device is away, or the question was too large | Wait two minutes and look at the page "Devices". Is all well there? Then ask for less at once |
| Besfort cannot check your access, or could not write this call into the audit trail | The database does not answer | See [above](#the-address-does-not-open) |
| "This AI client can't connect", and that Besfort cannot read its description | The server cannot open the client's website | Allow the server outgoing HTTPS and try again. Only through a proxy? [Tell it to Besfort](setup-other.md#out-only-through-a-proxy) |
| "This AI client can't connect", and that Besfort cannot use its description | This kind of client [cannot connect](ai-clients.md#for-the-person-who-runs-the-server), or its description has a mistake | Update the AI client, or use another one |
| "This AI client can't connect", and that the client did not ask for this address | The client uses another address than the server knows | Add the address that stands on the page |

## A device cannot be read

The page "Devices" says why, behind "Why it can't be read:". It is the text of the relay. `besfort check` on the relay's
computer asks the devices again. On Linux, [systemd starts the check](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#linux),
because only it can read the keys. The page of a review says the same when the relay can't read the device. For a FortiGate, most reasons are the token, its trusted hosts or the profile of the API admin:
see [Set up your FortiGate](https://github.com/besfort-ai/relay/blob/main/docs/fortigate-setup.md). For the others, the guide
that you set them up with explains the messages, too: [OPNsense](https://github.com/besfort-ai/relay/blob/main/docs/opnsense-setup.md),
[a switch](https://github.com/besfort-ai/relay/blob/main/docs/switch-setup.md),
[Active Directory](https://github.com/besfort-ai/relay/blob/main/docs/active-directory-setup.md),
[Veeam](https://github.com/besfort-ai/relay/blob/main/docs/veeam-setup.md) and
[UniFi](https://github.com/besfort-ai/relay/blob/main/docs/unifi-setup.md).

## The clock is wrong

The records in the audit trail get a wrong time. When the clock is off by more than some minutes, often nobody can
sign in. When it runs ahead by 8 hours or more, everybody is signed out. Compare the clock of the server with your own:

```sh
timedatectl
```

If it is wrong, `sudo timedatectl set-ntp true` lets the server set it by itself. Was it days behind? Then the records
from that time look older than they are, and Besfort can delete them early.

**The page "Devices" shows a time that has not come yet?** Then mostly the clock of the computer with the relay is wrong.
Compare that one the same way, set it, and start the relay again.

Every hour, Besfort deletes records that are older than 7 days. A clock that runs days ahead makes every record look
old, so Besfort first compares it with the time in an answer of Microsoft or Google. Is it off by more than 10
minutes, or does nobody answer? Then it deletes nothing, and `docker compose logs app` has a line `nothing old was
deleted` with the reason.

## The disk is full

Pages can still open for a while. But a new AI client cannot connect, and the others get no answers, because Besfort
gives an answer only when it can write a record of it. If the database restarts, it often does not come up again, and every
page says "Not available right now". The log of `db` has `No space left on device`, and an update stops with it. Look with
`df -h /`. Most of it is usually left over from building:

```sh
docker builder prune
```

When there is space again, start the database anew. Docker can believe that it still runs, so `up` alone is not enough:

```sh
docker compose restart db
docker compose up -d
```

An update and a restore build the app again and need about 3 GB of free space for it, or 1 GB
[without building](setup-other.md#load-besfort-instead-of-building-it). Old backups in `besfort/deploy` need space too.
Move them to another computer. Never delete the volume `besfort-server_database`: it holds everything.

## The memory is full

Then Linux ends a program, and Docker starts that part again by itself. Besfort is away for some seconds, or a build
stops with `signal: killed`. This shows what was ended, as far back as the log of the server goes:

```sh
sudo dmesg -T | grep -i "out of memory"
```

Nothing? Then it was most likely something else. The name in brackets at `Killed process` says which program it was:

- **`Memory cgroup out of memory`, and the name is `besfort-server`:** the app reached its own limit of 1 GB. It
  [normally needs far less](setup-other.md#how-much-a-small-server-carries), so please
  [open an issue](https://github.com/besfort-ai/besfort/issues).
- **Only `Out of memory`:** the whole server had too little. `free -h` shows how much there is. The guide asks
  for 2 GB, and other programs on this server need their own. If it happened during a build, let the server
  [load the app instead](setup-other.md#load-besfort-instead-of-building-it).

This shows for each part whether it was ended for that, and how often Docker started it again:

```sh
docker inspect -f '{{.Name}} OOMKilled={{.State.OOMKilled}} restarts={{.RestartCount}}' $(docker compose ps -aq)
```

`OOMKilled=true` stays only while the part is off. As soon as it runs again, it says `false`, so trust the first command.

## After an update

| You see | What to do |
|---|---|
| `./update.sh` stops | It says why. Correct that and run it again: it goes on from there. If the new version did not start, it also says how to go back, and `./healthy.sh` says what runs now |
| `docker compose up` ends with an error about `BESFORT_DB_APP_PASSWORD` | Run `./setup.sh`. It adds what the new version needs. Then start again |
| `a newer version of Besfort has already changed this database` in the log of `migrate` | You started an older version. Go back to the newer one, or [restore the backup](setup.md#restore) from before the update |
| `git pull` ends with "Please move or remove them before you merge" or "Please commit your changes or stash them before you merge", after an update that ran out of space | [Make space](#the-disk-is-full), then do the steps below |
| An AI client finds no tools for a moment | The relay is on its way to the new version. Reconnect Besfort in the AI client after a minute |

**When `git pull` stops at files that are in the way,** Git lists them. If one of them is your own, or you changed it, keep
a copy first. Then this writes over them. `.env` and your backups stay:

```sh
git fetch && git reset --hard origin/main
```

Go on with `./setup.sh` as in the [guide](setup.md#update).

## Nothing of this fits

1. Make a file about this server, in the folder `besfort/deploy` (not in v0.1.0):

   ```sh
   ./support.sh
   ```

   It takes up to some minutes, says where the file lies, and sends it to nobody. It also works when the database, the app
   or Docker is down, or when `.env` is missing: the file then says what could not be read, and why.
2. **Read the file.** In it are the versions, how Besfort is set up, the state of its parts, what `./healthy.sh` says, the
   last backup, some numbers such as how many people there are, and warnings and errors from the logs. Of the settings it
   shows the names and whether they are set, and the value only of a few harmless ones. Secrets, names, mail and IP
   addresses, the address of your server and the audit trail are not in it. `[...]` stands for something left out.
3. [Open an issue](https://github.com/besfort-ai/besfort/issues), say what you did and what you saw, and attach the file.
   Everybody can read an issue.

With v0.1.0, write the version from `git log -1 --format=%h` instead. Look through log lines before you post them: they
hold internet addresses of visitors.

A security problem does not belong there. [SECURITY.md](../SECURITY.md) says where to report it.
