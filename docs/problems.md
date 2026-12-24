# When something does not work

What you see on your own Besfort server, why, and what to do, in the order of the [setup](setup.md). All
commands run on the server in the folder `besfort/deploy`. These two show the most:

```sh
docker compose ps -a
docker compose logs --tail 50 app web roles migrate
```

In the first list, `app`, `db` and `web` are up, and `roles` and `migrate` have ended with 0. That is right: those two
only prepare the database.

## The address does not open

| You see | Why | What to do |
|---|---|---|
| The browser finds no such address | The DNS record is missing or new | Run `./setup.sh`. It compares the record with this server |
| The browser waits, then gives up | Something in front of the server blocks ports 80 and 443 | Open both in the firewall of your provider and on the server |
| A warning about the certificate, or an error about a secure connection | There is no certificate yet | Look for `could not get certificate` in `docker compose logs web`. The reason stands behind it |
| `502`, or an empty page | The app is not running | Look at `docker compose ps -a` and at the log of `app`, `roles` and `migrate` |
| Not available right now, on every page, and `database not reachable` at `/readyz` | The database stopped while the app ran | `docker compose logs db` says why, for example [a full disk](#the-disk-is-full). Then `docker compose up -d` |
| Besfort is starting, for more than a minute, and `starting` at `/readyz` | The app cannot reach the database or Microsoft | `docker compose logs app` has a line `not ready yet` with the reason |

The certificate comes from Let's Encrypt, which opens the address from the internet. So it needs a right DNS record and
an open port 80. After you corrected something, run `docker compose restart web`: the next try is then at once.

## Sign-in with Microsoft

| The page says | What to do |
|---|---|
| Microsoft did not say whether you used multi-factor authentication | The claim `amr` is missing: [step 1](setup.md#1-register-the-app-in-microsoft-entra), point 4 |
| Microsoft signed you in without multi-factor authentication | Sign in again in a private window, with a passkey or the Microsoft Authenticator app. If the page comes back, require MFA for this app in Microsoft Entra |
| Your organization cannot sign in to this portal | The ID of your directory is not in `BESFORT_ALLOWED_TENANT_IDS` in `.env`. Correct it and run `docker compose up -d` |
| Sign-in failed | Mostly the client secret: it ran out, or `.env` holds its ID and not its value. [Renew it](setup.md#renew-the-secret). `docker compose logs app` has a line `sign-in failed` with the answer of Microsoft |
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
| `AADSTS50105` | "Assignment required" is on, and this person is not added |
| `AADSTS65001`, or a page that asks for an admin | Click "Grant admin consent" in the app registration |

Microsoft has a [list of all numbers](https://learn.microsoft.com/entra/identity-platform/reference-error-codes).
For Google, see [Sign in with Google](google.md#when-it-does-not-work).

If nobody is Admin any more, [make somebody an admin on the server](setup.md#4-sign-in).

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
  gone, and the relay connects by itself when it is back. With "another relay connected with the same key", the relay runs
  twice, for example in a terminal and as a service. The two take turns, so the page mostly says "Connected". An
  organization has one relay, so stop one of them and leave it off. If you can't reach the other one, connect the one you
  keep with a new code: that shuts the other one out.
- **The relay is not running:** [its messages](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#where-the-relay-writes-what-happens)
  say why it stopped. After one of these it does not try again:

| The relay's last message | What to do |
|---|---|
| the server did not accept the proof of who this relay is | Run `besfort disconnect`, and click "Disconnect" on the page "Relay". Then connect it with the line from that page, not with another name of the same server |
| the relay and the server do not speak the same version | Update the older one of the two |
| this relay is not known to the server, or it was disconnected there | Somebody disconnected it on the page "Relay", or another relay took its place. If another one is in use, leave this one off. Otherwise run `besfort disconnect` and connect it with a new code |

## The AI client gets no tools

| You see | Why | What to do |
|---|---|---|
| No relay of this organization is connected | Without a relay there are no tools | See above, then reconnect Besfort in the AI client, in Claude Code with `/mcp` |
| All AI access of this organization is paused | An admin paused it | An admin clicks "Resume" on any page. Then reconnect Besfort in the AI client |
| The client says that it needs a sign-in | The connection has ended. It lasts [at most 30 days](ai-clients.md#how-long-it-lasts) | Sign in again, in Claude Code with `claude mcp login besfort` |
| "This AI client can't connect", and that the description cannot be read | The server cannot open the client's website, or this kind of client [cannot connect](ai-clients.md#for-the-person-who-runs-the-server) | Allow the server outgoing HTTPS and try again |
| "This AI client can't connect", and that the client did not ask for this server | The client uses another address than the server knows | Add the address that stands on the page |

## A device cannot be read

The page "Devices" says why, behind "Why it can't be read:". It is the text of the relay. `besfort check` on the relay's
computer asks the devices again. On Linux, [systemd starts the check](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#linux),
because only it can read the keys. For a FortiGate, most reasons are the token, its trusted hosts or the profile of the API admin:
see [Set up your FortiGate](https://github.com/besfort-ai/relay/blob/main/docs/fortigate-setup.md).

## The disk is full

Pages can still open for a while. But a new AI client cannot connect, and the others get no answers, because Besfort
gives an answer only when it can write a record of it. If the database restarts, it does not come up again, and every
page says "Not available right now". The log of `db` has `No space left on device`, and an update stops with it. Look with
`df -h /`. Most of it is usually left over from building:

```sh
docker builder prune
```

Then run `docker compose up -d`. Old backups in `besfort/deploy` need space too. Move them to another computer.
Never delete the volume `besfort-server_database`: it holds everything.

## After an update

| You see | What to do |
|---|---|
| `docker compose up` ends with an error about `BESFORT_DB_APP_PASSWORD` | Run `./setup.sh`. It adds what the new version needs. Then start again |
| `a newer version of Besfort has already changed this database` in the log of `migrate` | You started an older version. Go back to the newer one, or [restore the backup](setup.md#restore) from before the update |
| An AI client finds no tools for a moment | The relay is on its way to the new version. Reconnect Besfort in the AI client after a minute |

## Nothing of this fits

[Open an issue](https://github.com/besfort-ai/besfort/issues) with what you did, what you saw and the version from
`git log -1 --format=%h`. Look through log lines before you post them: they hold internet addresses of visitors.
A security problem does not belong there. [SECURITY.md](../SECURITY.md) says where to report it.
