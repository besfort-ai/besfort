# Set up Besfort on your own server

From an empty Linux server to a signed-in portal with HTTPS. This is the part that you host, for example
on a small cloud server. The relay, which reads your devices, goes on a computer in your network
([step 5](#5-connect-a-relay)). [How Besfort is secured](security.md) says what each of them can and can't do.

Besfort runs in three containers:
the app, PostgreSQL and a small web server ([Caddy](https://caddyserver.com)) that gets the
certificate by itself. Two more prepare the database at every `docker compose up`, and end. When the
server restarts, Besfort comes back by itself.

## What you need

- A Linux server with a public address, 2 GB of memory and 10 GB of free disk space. Ports 80 and
  443 have to be reachable from the internet, because the certificate comes from Let's Encrypt.
  Cloud providers often have a firewall of their own, where you open them. Does another web server use
  these ports already? Then Besfort goes [behind it](#behind-your-own-web-server).
  The server's processor is Intel, AMD or 64-bit ARM, as in a Raspberry Pi 5. ARM is only tried in a simulator, see
  [What was tried](#what-was-tried).
- A name for it, like `besfort.example.com`, with a DNS record that points to the server.
- [Docker Engine](https://docs.docker.com/engine/install/) with Compose, and Git. On Ubuntu and Debian
  take the way "Install using the `apt` repository". You don't need Docker Desktop. Then let your
  account use Docker, sign out of the server and in again. All commands here work without `sudo` then:

  ```sh
  sudo usermod -aG docker $USER
  ```

  Whoever is in this group can do everything on the server, like an administrator.
- An admin of your Microsoft Entra directory.

## 1. Register the app in Microsoft Entra

1. Entra admin center > App registrations > New registration. Your people see the name when they sign
   in, so choose one they know, like "Besfort". Accounts: any Entra ID directory (multitenant). Besfort
   signs people in at Microsoft's address for all directories, and that does not work with "this
   directory only". It still lets in only the directory whose ID you give to `setup.sh` later.
2. Redirect URI, type Web: `https://<your address>/auth/callback/microsoft`. Leave the boxes for
   access tokens and ID tokens off.
3. API permissions: `openid`, `profile`, `email` (Microsoft Graph, delegated). Then click "Grant admin
   consent". You need the role Cloud Application Administrator or a higher one for it. `User.Read` can be
   there already. Besfort does not use it.
4. Manage > Manifest: ask for the claims `amr` and `acct`. `amr` tells Besfort that MFA was used. Without
   it nobody can sign in. `acct` tells it who is a guest in your directory, so that no guest becomes the
   first admin. If the text has a line with `optionalClaims` already, put this in its place, and
   keep other entries that stand in it. If not, put it directly behind the first `{` of the text. Behind the
   last `}` of this block there has to be a comma when another entry follows. Then save.

   ```json
   "optionalClaims": {
     "idToken": [
       { "name": "amr", "essential": false },
       { "name": "acct", "essential": false }
     ]
   }
   ```

5. Certificates & secrets: create a client secret. Copy its **Value**, not its ID. Microsoft
   shows it only once. Microsoft lets it run out after the time you choose there, two years at most. Put
   the day into your calendar: from then on nobody can sign in, until you [renew it](#renew-the-secret).

You should have three things now: the directory (tenant) ID and the application (client) ID from
the overview page, and the value of the secret.

Besfort asks Microsoft for MFA at every sign-in and refuses a sign-in without it. So your
people need a passkey or the Microsoft Authenticator app before they start. They set it up at
[aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo).

Everybody in your directory can sign in to Besfort, as Viewer. To choose who may, switch on "Assignment
required" for the app under Enterprise applications > Properties, and add the people there.

## 2. Prepare the server

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort/deploy
./setup.sh
```

It asks for the address and the three things from step 1. Then it makes the passwords for the
database, writes everything to `.env`, which only you can read, and checks the server.

It also asks whether it should [make a backup every night](#every-night).

You should see `Everything is ready`. Otherwise it says what is wrong. Correct that and run it
again: it keeps `.env` and only checks. Most cloud servers know only their private address. Then it
asks you to compare: look up the public address of the server at your provider. When it is the one that
`setup.sh` shows, run `./setup.sh --address-is-right`.

Keep a copy of `.env` in a safe place, for example your password manager. It holds the client secret and
the passwords of the database, and everybody who has the file can read them.

All commands below run in this folder, `besfort/deploy`. The `compose.yaml` one folder up is for
trying Besfort on your own computer.

## 3. Start

```sh
docker compose up -d --build
```

The first time this builds the app from the source and takes a few minutes. Wait until the command
ends. Before that the browser shows an error. Then open `https://<your address>/readyz`.

You should see `ready`, or "starting" for a moment. If it does not come within a minute, look here:

```sh
docker compose logs --tail 50 app web roles migrate
```

[When something does not work](problems.md) helps with what you find there. Some lines [are normal](#the-log).

## 4. Sign in

Open `https://<your address>` and choose "Sign in with Microsoft".

**Sign in yourself first.** The first person who is not a guest in your directory becomes Admin, everyone
else Viewer. You should see "You are Admin". If somebody was faster, they can make you an admin on the
page "Users". If only guests use Besfort, [make one of them an admin on the server](#no-admin-left).
[What each role may do](#who-may-do-what) is further below.

Without the claim `acct` from step 1, Besfort does not know who is a guest, and the first person becomes
Admin in any case.

People can also [sign in with Google](google.md).

## 5. Connect a relay

The [relay](https://github.com/besfort-ai/relay) runs on a computer in your network, not on this server, and reads
your devices.

1. [Install it](https://github.com/besfort-ai/relay#install) there. On Linux, copy the program to
   `/usr/local/bin` and do steps 2, 4 and 5 as root. Otherwise the service in step 5 does not find
   the settings. On Windows, do them as Administrator, on macOS as yourself.
2. Run `besfort init`. It writes an example of the settings and says where. Then
   [set up your FortiGate](https://github.com/besfort-ai/relay/blob/main/docs/fortigate-setup.md).
3. As an admin, open the page "Relay" in Besfort and click "Connect a relay".
   You get one line with a code that works once and for 10 minutes.
4. Run that line where the relay is installed.
5. [Keep the relay running](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#2-keep-it-running).

You should see "Connected" on the page "Relay".

The relay opens an HTTPS connection to the address of this server and keeps it open. It needs no
open port on your network.

## 6. Connect an AI client

The page "AI clients" shows the address to add to your AI client.
[Connect an AI client](ai-clients.md) says how it goes on and what works in this version.

## Is all well?

In the folder `besfort/deploy`:

```sh
./healthy.sh
```

It says in plain sentences how your server is: the version that runs and whether there is a newer one, its parts,
the certificate, the disk, the database, the newest backup, the relay and the sign-in service. Lines that need you begin
with `look at`. It changes nothing and shows no password. It ends with 0 only when all is well, so your monitoring can run it.
What to do about a line, [When something does not work](problems.md) says.

It looks for backups in this folder and in `backups`. Whether the client secret is still good, only a sign-in shows.

**With a monitoring tool**, such as Uptime Kuma: let it open `https://<your address>/readyz`, without a sign-in.

| Answer | What it means |
|---|---|
| 200 | Besfort runs and reaches its database |
| 503 | It can't reach its database, or it is starting. The start waits until the database and your sign-in service, Microsoft or Google, answer |
| 502 | Besfort itself does not run. [Behind your own web server](#behind-your-own-web-server) it can also mean that `X-Real-IP` is missing: open the address in a browser, it says so |
| no answer | The server, its web server, the network or the certificate has a problem |

Nobody learns a version, a name or an address of yours there. Once a minute is often enough. An update makes it fail for a moment,
so let the tool warn you after two or three misses. [The address does not open](problems.md#the-address-does-not-open) says
what to do then.

This address does not notice a relay that is away, an old backup or a client secret that ran out. For the relay and the backup, let `./healthy.sh` run once a day.

## Behind your own web server

Does nginx, Traefik or Caddy already serve other pages on this server? Then it keeps the ports 80 and 443 and the
certificate, and passes everything for the address of Besfort on. In step 2, run this in place of `./setup.sh`:

```sh
./setup.sh --behind
```

Then Besfort listens on `127.0.0.1:8080`, which only programs on this server can reach. This needs Docker 28 or newer:
before, other computers in the same network could reach it too. For another port, put a
line like `BESFORT_PORT='8081'` into `.env`. All other steps of this guide stay the same.

Your web server has to do four things:

- send the address of the visitor in the header `X-Real-IP`, and replace one that the visitor sent. Without it,
  Besfort answers with an error that says so. Besfort believes this header.
- let WebSockets through on `/relay/link`, or no relay can connect
- wait at least 100 seconds for an answer, because a firewall review can take 90
- keep what stands behind the question mark of an address out of its log. During a sign-in, that is a secret code.

**nginx:** put this into the `http` part of its settings, with your address and certificate:

```nginx
server {
  listen 443 ssl;
  server_name besfort.example.com;
  ssl_certificate /etc/letsencrypt/live/besfort.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/besfort.example.com/privkey.pem;
  server_tokens off; # so nobody learns the version of nginx
  # The logs would have the codes of sign-ins, the one for errors while Besfort is away.
  access_log off;
  error_log /var/log/nginx/error.log crit;

  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 120s;
    proxy_buffering off;
  }

  # The relay keeps this connection open.
  location = /relay/link {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 120s;
  }
}
```

**Caddy:** add this to its `Caddyfile`. It gets the certificate by itself. The first block belongs at the top of the
file. If there is one already, put its `log` part into that one:

```caddy
{
	# Errors go into the log with the address, and it can have the code of a sign-in.
	log {
		format filter {
			wrap json
			fields {
				request>uri regexp \?.* ?...
				request>headers delete
			}
		}
	}
}

besfort.example.com {
	reverse_proxy 127.0.0.1:8080 {
		header_up X-Real-IP {remote_host}
	}
}
```

**Traefik 3.3 or newer**, with settings in a file. An older one doesn't know `observability` and then ignores the whole
file, also what it says about your other pages. When Traefik reads a folder of settings, it ignores all files in it
then. Traefik sends `X-Real-IP` and lets WebSockets through by itself. If your settings have `forwardedHeaders`, it
keeps the `X-Real-IP` of everybody whom they trust. With `insecure: true` that is every visitor, and Besfort then
believes a made-up address. In place of `https`, write the name that you gave the entry point for port 443. Put your own
certificate or `certResolver` under `tls`:

```yaml
http:
  routers:
    besfort:
      rule: Host(`besfort.example.com`)
      entryPoints: [https]
      service: besfort
      tls: {}
      observability:
        accessLogs: false # the log would have the codes of sign-ins
  services:
    besfort:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:8080
```

Does your web server run in a container? Then it needs the network of the server (`--network host`), or it can't reach
`127.0.0.1`.

If you [restore](#restore) Besfort on a new server with this `.env`, it needs your web server there too.

Is something else in front of your web server, such as a load balancer? Then `X-Real-IP` needs the address of the visitor and
not that of the load balancer. We have not tried this.

## Good to know

You can read this later. The start works without it.

### The log

Some lines are normal: `lookup app` and `not ready yet` are from the first seconds, before every part was
there. Soon you also see strangers who ask for addresses like `/.env`. Every server on the internet gets
those, and Besfort has nothing there.

The log says which address on the internet asked for which page and when, so it is personal data. Docker keeps
at most 30 MB for each part and removes the oldest lines first. When an update or a restore replaces a
part, its log is gone.

### Who may do what

| | Admin | Viewer |
|---|---|---|
| Read devices with an AI client | yes | yes |
| Review a firewall | yes | yes |
| See the devices and the audit trail | yes | yes |
| Connect or disconnect the relay | yes | no |
| Pause and resume all AI access | yes | no |
| Lower the limits of an AI client | yes | no |
| Change roles, sign people out, remove them, let them in again | yes | no |

Roles and people are on the page "Users". A removed person is signed out at once and cannot sign in
again until an admin lets them. The last admin cannot be removed or made a viewer.

### No admin left

After the first admin, nobody becomes Admin by signing in. If the only admin has left your organization, or only
guests use Besfort, make somebody an admin on the server. They have to have signed in once. In the folder
`besfort/deploy`, with their email address:

```sh
docker compose exec app /besfort-server make-admin you@example.com
```

It says who is an admin now, and who else is one. Has one of them left? Then remove them on the page "Users". The
new admin doesn't have to sign in again. The change stands in the audit trail, as made by "Command on the server".

If nobody has this address, or two people do, it changes nothing and shows who there is. With two, run it again with
the ID from the first column in place of the address. Only somebody with access to the server can do this. No page of
Besfort can.

### What the page "Devices" shows

The page "Devices" shows what the relay says about its devices, about once a minute: name, type,
address, software version, since when each one answers or not, and why the relay can't read it. It
also says when a software version is not a tested one. When the relay starts again, these times start
again too. Besfort does not store the list and never gets the credentials or settings of a device.

With more than 10 devices, the page has a search by name, type, address or version. The devices that
the relay can't read come first, and the others are grouped by type.

### One relay

An organization has one relay. A new one takes the place of the one before. "Disconnect" ends the
connection at once, and that relay needs a new code to come back.

### Only one copy

Run only one copy of the app for a database. The compose file starts one. A relay is connected to
one copy, and another one could not reach it. If your platform starts the new copy next to the old one
during an update, that is fine: when the new copy is ready, the relay moves to it by itself. A call
that runs at that moment ends with a text that says to try again.

## Back up

```sh
backup=besfort-$(date +%F-%H%M).dump
(umask 077; docker compose exec -T db pg_dump -U postgres -Fc besfort > "$backup") &&
  docker compose exec -T db pg_restore -f /dev/null < "$backup" &&
  sha256sum "$backup" > "$backup.sha256" && echo "The backup $backup is ready"
```

You should get a file like `besfort-2027-01-15-1830.dump`, and next to it its checksum, which ends in `.sha256`. If it
does not say that the backup is ready, don't use it. Look at the error and make a new one.

The file holds the names and email addresses of your people, which AI clients they connected, and the
records of AI calls, so store it like other personal data, and not only on this server. To fetch it, run
`scp "<server>:besfort/deploy/<file>*" .` on your computer. That brings the checksum too. Keep your copy of `.env`
as safe as them, and note how many records the [check below](#restore) counts.

`./update.sh` does this before every update. Do it as often as you need: a restore loses everything after the last
backup.

### Every night

Did you say yes in step 2? Then Besfort makes a backup every night after 1 o'clock UTC, into the folder
`besfort/deploy/backups`. It reads each one back, and keeps the newest seven. When a night was missed, it comes soon
after the server runs again. To turn it on later:

```sh
./setup.sh --backup-every-night
docker compose up -d
```

The first one comes at once, or at 1 o'clock when it is just after midnight UTC. On a new server it comes
at most two hours after somebody signed in for the first time. This shows it:

```sh
docker compose logs backup
```

`./healthy.sh` says when the newest one is two days old or can't be read. For a [restore](#restore), write the folder in front of
the name: `backup=backups/besfort-nightly-2027-01-15.dump`.

**These backups are on the same disk as Besfort.** When the server is lost, they are lost too. And after a week, a
mistake that nobody noticed is in all seven. So fetch one now and then with
`scp "<server>:besfort/deploy/backups/<file>*" .`, or let the tool that saves your other servers take the folder. They
don't hold `.env` and the certificate. Keep a copy of `.env` apart from them. The certificate comes again by itself.

To turn it off, delete the line with `COMPOSE_PROFILES` in `.env` and run `docker compose rm -sf backup`. The backups that are
there stay.

## Restore

**On a new server:**

1. If the old server still runs, run `docker compose stop web app` there, in the folder `besfort/deploy`. Nobody can
   use Besfort from now on, so the backup holds everything, also the newest sign-ins of the AI clients. Then
   [make a new backup](#back-up) and fetch it. While the app is stopped, this counts the records:
   `docker compose run --rm --no-deps app audit verify`. At the end run `docker compose down`. That keeps the data there.
2. Point the DNS record to the new server.
3. On the new server, get everything from "What you need" and clone Besfort as in step 2. Put your copy of `.env`,
   the backup and its checksum into the folder `besfort/deploy`, and run `./setup.sh`. It keeps the settings in `.env`.
4. **Don't start Besfort yet**, although `setup.sh` says so: the block below starts it. Until then the database is
   empty. The relay would give up there and can stay off, and the first person who signs in would become Admin.

With the same address, you change nothing in Microsoft Entra, and the relay connects again by itself. If it does not,
start its service again.

**On any server**, the block below **deletes** what Besfort has there now. Is there anything in it that you need? Then
make a new backup first. Besfort is away until the block ends. In the folder `besfort/deploy`:

```sh
backup=besfort-2027-01-15-1830.dump # the name of the file you want back
echo "$(cut -c 1-64 "$backup.sha256")  $backup" | sha256sum -c &&
  docker compose run --rm -T --no-deps --entrypoint pg_restore roles -f /dev/null < "$backup" &&
  docker compose down &&
  docker volume rm -f besfort-server_database &&
  docker compose run --rm -T roles &&
  docker compose exec -T db pg_restore -U postgres -d besfort --exit-on-error < "$backup" &&
  docker compose exec -T db psql -U postgres -qAtX besfort -c "SELECT count(*) FROM tenants" | grep -vx 0 &&
  docker compose up -d --build
```

The first two commands check the backup. If one of them fails, nothing is deleted. Then copy both files again from where
you made them, or use another backup. Before Besfort starts, the block shows how many organizations came back, and stops
when there are none.

If a later step than the first two fails, Besfort stays off. Don't start it then: the database can be empty, and the
first person who signs in would become Admin. Correct the reason, or take another backup, and run the whole block again.

**An older backup without a checksum:** never leave the check out, because a damaged file can end in an empty Besfort.
First look whether this finds `TABLE DATA public users`:

```sh
docker compose run --rm -T --no-deps --entrypoint pg_restore roles -l < "$backup" | grep users
```

If it does, make the checksum with `sha256sum "$backup" > "$backup.sha256"`. This finds a backup that lost its
content, but not every kind of damage. So if you have a newer backup with a checksum, take that one.

You should see `ready` at `/readyz` again. Then check the [records of AI calls](audit.md):

```sh
docker compose exec app /besfort-server audit verify
```

It should say `ok` and as many records as at the time of the backup. Besfort deletes records older than 7
days right after the start, so with an old backup there are fewer. The guide about records says
[what the check cannot notice](audit.md#what-it-does-not-protect-against).

Everything is as it was at the time of the backup. People and AI clients that somebody removed later are
back, roles are the old ones, and whoever was signed in then still is, for up to 8 hours after they signed in.
Look through the pages "Users" and "AI clients" and remove what should not have access.

After a move with step 1 above, AI clients can go on without a new sign-in. Otherwise one that was used after the backup
usually has to sign in again, in Claude Code with `claude mcp login besfort`. The backup does not know its newest
token. Its old line stays on the page "AI clients" until you remove it, or for 30 days at most.

## Update

In the folder `besfort/deploy`, with `--address-is-right` behind it if you needed that in step 2:

```sh
./update.sh
```

It shows which version you have and what is new, and asks once. After your "yes" it makes
[a backup](#back-up), builds the new version, starts it and [checks the server](#is-all-well).
Before that it changes nothing that runs. It also checks the settings first, like `./setup.sh`. If something
is in the way, it stops and says what to do. At the end it says how to go back, so keep that line.

This takes a few minutes. Besfort stays there while the new version is built, and is away for some seconds at
the end. Everything is still there, and nobody has to sign in again.

The backup stays in this folder. Copy it to another computer. `setup.sh` adds a setting that the new version
needs. If it says so, keep a new copy of `.env`.

**Is there no `update.sh` in the folder?** Then your version is older than the script. Update once by hand.
[Make a backup](#back-up) first and write down the version you have, `git log -1 --format='%h from %cs'`
shows it. Then, with `--address-is-right` behind `./setup.sh` if you needed that in step 2:

```sh
git pull &&
  ./setup.sh &&
  docker compose up -d --build &&
  docker compose restart web # it reads its settings only at the start
```

You should see `ready` at `/readyz`. The role that was called "Owner" is now "Admin".

Each update leaves files of the build behind. When the disk gets full, `docker builder prune` deletes them.

**To go back**, do what `./update.sh` says behind "To go back". After an update by hand, run `git checkout` with the
version from before, and restore the backup from before the update as the guide of that version says. What
happened after the backup is lost then. Before the next update, run `git switch main`. A newer version can
change the database, and an older one then does not start: `docker compose up` ends with an error, no page
opens, and `docker compose logs migrate` says why. **Never start a version from before 24 December 2026 with
a newer database.** It does not notice, and it can let people in again who were removed.

## Renew the secret

The client secret from step 1 runs out. Then nobody can sign in: the page says "Sign-in failed. Try
again.", and `docker compose logs app` shows `invalid_client`. `/readyz` still says `ready`. Whoever is signed
in stays so for the rest of their 8 hours. You can renew it before that day. Besfort is away for a few seconds:

1. In the app registration, Certificates & secrets: create a new secret and copy its **Value**.
2. In the folder `besfort/deploy`, open `.env` in an editor and put the value between the quotes behind
   `BESFORT_ENTRA_CLIENT_SECRET=`. Keep a new copy of the file.
3. Check it and start the app with it:

   ```sh
   ./setup.sh
   docker compose up -d
   ```

Sign in once yourself. Then delete the old secret in the app registration. If you needed
`--address-is-right` in step 2, add it here too.

## Remove

This **deletes** the database, the certificate and the settings. In the folder `besfort/deploy`:

```sh
docker compose down --volumes --rmi all
rm .env
```

Your backups in this folder and in `backups` stay, and they hold names and email addresses. Delete them and your copies of
`.env` too when you no longer need them. `docker builder prune` deletes what is left of the build. Delete
the app registration in Microsoft Entra as well.

## When something does not work

[When something does not work](problems.md) goes through what you can see and what to do, in the order of this guide.

## All settings of the app

`deploy/compose.yaml` sets these. You need them only if you run the app in another way, for example
without Docker, with your own PostgreSQL and a web server that ends HTTPS and passes on to port 8080.
That web server has to let WebSockets through on `/relay/link`, or no relay can connect.

If you set `BESFORT_PROXIES`, that web server has to write the address of the visitor into the header
`X-Forwarded-For`, or add it at the end. If it only passes the header on, visitors choose the address
in the log. A network may hold only web servers, because the app believes everybody in it.

From one address on the internet the app takes at most 100 open requests at the same time and 60
started sign-ins in a minute. An IPv6 network of the size /64 counts as one address, and the calls of AI
clients that were let in do not count. Private addresses, such as `10.0.0.7`, have no limit. So name
**every** web server in front of the app in `BESFORT_PROXIES`. For one that is missing there:

- With a private address, the limits do not work at all.
- With an address on the internet, everybody who comes through it counts as one visitor. Then one
  person can use up the sign-ins of all.

The containers of this guide have no IPv6 among themselves. Docker then may hand on everybody who
comes over IPv6 with a private address of its own. The limits don't work for them, and the log has the
address of Docker. We have not tried it. Without IPv6 on your server it cannot happen.

| Variable | Value |
|---|---|
| `BESFORT_STAGE` | `prod` |
| `BESFORT_PUBLIC_URL` | `https://<your address>` |
| `BESFORT_DATABASE_URL` | `postgres://user:password@host:5432/besfort?sslmode=verify-full` |
| `BESFORT_MIGRATE_DATABASE_URL` | The same database with the role that owns the tables, see [below](#two-database-roles) |
| `BESFORT_DB_CONNECTIONS` | How many connections to the database the app keeps open at most, from 2 to 100, default 5. More help when many people work at the same time. The database has to allow them. With the compose file, put it into `.env` |
| `BESFORT_ENTRA_CLIENT_ID` | Application (client) id |
| `BESFORT_ENTRA_CLIENT_SECRET` | The client secret |
| `BESFORT_ALLOWED_TENANT_IDS` | Your directory (tenant) id. Several: separate with commas |
| `BESFORT_GOOGLE_CLIENT_ID`, `BESFORT_GOOGLE_CLIENT_SECRET`, `BESFORT_GOOGLE_DOMAINS` | [Sign in with Google](google.md), off by default |
| `BESFORT_ADDR` | Listen address, default `:8080` |
| `BESFORT_PROXIES` | Your web server, as an address, a network like `10.0.0.0/24` or a name, so that the log and the limits use the address of the visitor. Several: separate with commas. Without it the log has the address of the web server |

`BESFORT_INACTIVE_MENU` adds greyed-out entries that lead nowhere, behind "Not active" below the menu, for example
`[{"name":"Example","text":"One sentence."}]`. At most 8, with 40 characters for a name and 120
for a text. It is off by default, and ignored when `BESFORT_STAGE` is `prod`.

Use normal database roles. A superuser, or a role with `BYPASSRLS`, skips the rules that keep
organizations apart.

`BESFORT_ALLOWED_TENANT_IDS=*` lets every Entra directory in, each with its own workspace.
Only for a service that is open to everyone. The app registration then has to accept
accounts from any directory.

When you take a directory off the list and start the app again, its people are signed out with their next
click and their AI clients get no more answers. Nothing is deleted.

On Azure you can leave out both secrets: set `AZURE_CLIENT_ID` to the client id of a
managed identity. For the database, set `BESFORT_DB_AUTH=azure`, `PGHOST`, `PGDATABASE`
and `PGUSER`. For the sign-in, trust the identity with a federated credential on the app
registration and leave `BESFORT_ENTRA_CLIENT_SECRET` empty.

### Your own PostgreSQL

Do you already run PostgreSQL 16 or newer, with backups and updates of your own? Then Besfort can use a database there.
This is for a new Besfort. It does not bring over what you have in the database of this guide.

As an administrator of your database, run this in `psql`:

```sql
CREATE ROLE besfort LOGIN;
CREATE ROLE besfort_app LOGIN;
CREATE DATABASE besfort OWNER besfort;
```

At a cloud provider, where the administrator is no superuser, run `GRANT besfort TO CURRENT_USER;` before the last line.

Then give both roles a new password, with `\password besfort` and after it `\password besfort_app`. Enter them one at a
time. Each asks for the password twice and doesn't show it. Take letters and digits only, because both go into an
address below.

Run `./setup.sh` as in step 2, but don't start Besfort yet. Put the certificate of the authority that made the one of your
database server into `besfort/deploy/database-ca.pem`, and run `chmod a+r database-ca.pem`. Next to it, make the file
`own-database.yaml`. This needs Docker Compose 2.24.4 or newer:

```yaml
services:
  db: !reset null
  roles: !reset null
  backup: !reset null
  migrate:
    depends_on: !reset null
    networks: !override [outside]
    environment:
      BESFORT_DATABASE_URL: ${APP_DATABASE_URL}
      BESFORT_MIGRATE_DATABASE_URL: ${OWNER_DATABASE_URL}
    volumes: ["./database-ca.pem:/database-ca.pem:ro"]
  app:
    networks: !override [outside, web]
    environment:
      BESFORT_DATABASE_URL: ${APP_DATABASE_URL}
    volumes: ["./database-ca.pem:/database-ca.pem:ro"]
```

Add these lines to `.env`, with the name of your database server and the two passwords. Is there a `COMPOSE_FILE` already,
because Besfort is [behind your own web server](#behind-your-own-web-server)? Then add no second one: write
`:own-database.yaml` at the end of that one.

```sh
COMPOSE_FILE='compose.yaml:own-database.yaml'
APP_DATABASE_URL='postgres://besfort_app:<password of besfort_app>@db.example.com:5432/besfort?sslmode=verify-full&sslrootcert=/database-ca.pem'
OWNER_DATABASE_URL='postgres://besfort:<password of besfort>@db.example.com:5432/besfort?sslmode=verify-full&sslrootcert=/database-ca.pem'
```

Then start it with `docker compose up -d --build`. What is different from now on:

- **You make the backups**, with the tools that you have for your database, as a superuser or a role with `BYPASSRLS`.
  The role `besfort` can't read all rows. A restore on another database server needs both roles first. The parts "Back
  up" and "Restore" don't work, and a backup every night from `./setup.sh` doesn't either. Keep a copy of
  `own-database.yaml` and `database-ca.pem` together with that of `.env`.
- **There is no `db` and no `roles` any more.** Leave out `roles` when you look at the logs:
  `docker compose logs --tail 50 app web migrate`.
- **`./update.sh` stops**, because it asks the database of this guide. For an update, make a backup of your own, then run
  the block in [Update](#update) that begins with `git pull`.
- **`./healthy.sh` can't be used**, also not for monitoring: it always finds something wrong, and it doesn't know whether
  the relay is connected or how your backup is. Watch `/readyz`, and look at the page "Relay".
- **"Remove" doesn't delete your database.** The names, email addresses and records stay in it, until an administrator
  runs `DROP DATABASE besfort;`, `DROP ROLE besfort_app;` and `DROP ROLE besfort;` there.

### Two database roles

One role owns the tables and changes them when a new version needs it. The app works with another
one, which can read and write what the app needs, but cannot switch off the protection of the
[records of AI calls](audit.md). The compose file sets this up, also when you
[update](#update) an installation that had one role. With only `BESFORT_DATABASE_URL`, one
role does both, and the log says so at every start.

To change over an app that runs in another way, keep the role that you have. It stays the owner.
The example calls it `besfort`:

1. Make a backup.
2. Create a role for the app, as an administrator of the database, in `psql`:

   ```sql
   CREATE ROLE besfort_app LOGIN;
   REVOKE CREATE ON SCHEMA public FROM PUBLIC;
   GRANT CREATE ON SCHEMA public TO besfort;
   ```

   Then enter `\password besfort_app`. It asks for a new password and doesn't show it. The last two
   lines above are for a database that comes from PostgreSQL 14 or older. There everybody may create
   things. They change nothing in a newer one. Don't add the new role to another role.

3. Stop the app. Put the old address into `BESFORT_MIGRATE_DATABASE_URL`, and the address with the new
   role into `BESFORT_DATABASE_URL`. Run `besfort-server migrate` once with both. It gives the new role
   its rights.
4. Remove `BESFORT_MIGRATE_DATABASE_URL` from the settings of the app and start it. The line about
   one role is gone from the log.

Run the command from step 3 again before you start a newer version. If you forget it, `/readyz` does
not say "ready" and the log names the command. You can also leave `BESFORT_MIGRATE_DATABASE_URL`
in the settings of the app. Then it does this by itself at every start, but whoever takes over the app
finds the owner's password there.

This does not work with `BESFORT_DB_AUTH=azure`.

`/healthz` says that the process runs. `/readyz` says that the database and the sign-in are
ready too. Until then every page answers "starting".

## What was tried

On 23 December 2026 an AI assistant that knew only this guide followed it on an empty server in the cloud,
with Ubuntu 26.04 and 2 GB of memory. The app registration was there already. Tried: Docker, setup,
certificate, sign-in with Microsoft, a relay with a simulated FortiGate, a question from Claude Code,
backup, restore, a restart of the server, an update from an older version, the removal, and a change of the
client secret. Installing Docker and starting Besfort took about 5 minutes. What it found is corrected here.

On 24 December 2026 these were tried in two separate Docker environments on one computer, with a made-up
organization, the simulated sign-in for tests and a made-up certificate: a restore on another server with the same
address, an update from the first version with this guide, going back to it and updating again, and a restore with
broken backup files. In one Docker environment, Besfort moved to a new folder without data, with steps 1, 3 and 4
of the restore, again with a made-up organization, sign-in and certificate. The relay kept running and connected again.
A script stood in for two AI clients, and its questions went on without a new sign-in.

**ARM, only in a simulator:** the tests of the app and its database ran with the app built for 64-bit ARM,
except one: a question that goes through the app and the real relay to a firewall. A script also opened some
pages in a browser, with a stand-in for the relay that has made-up devices. The database was not an ARM one.
The images that this guide uses exist for 64-bit ARM, but none of them was started there, and the build with
Docker was not tried. Nobody has tried this guide on a real ARM computer yet, or with a 32-bit system.

**Podman instead of Docker:** this guide is made for Docker. With Podman 5.7.0 as the administrator, its command `docker`
and Compose from Docker, these worked on 24 December 2026 in a simulated server: setup, build, start, `./healthy.sh`, a
relay, questions from a script that stands in for two AI clients, backup and restore. The certificate was a made-up one.
Know these before you choose it:

- **After a restart of the server**, Besfort does not come back by itself with Podman 5.7: its service `podman-restart`
  starts only containers with the rule `always`, and this guide uses `unless-stopped`. From 5.8 on it should start those
  too, when the service is switched on. We read this in the source of Podman and did not try it. `docker compose up -d`
  starts Besfort.
- Podman lets systemd do its health checks. The simulated server has no systemd, so a script did them there.
- Compose needs the socket of Podman to be on. If you call `docker-compose` directly, `DOCKER_HOST` has to name it.
- `./setup.sh --behind` stops, because it takes the version of Podman for an old one of Docker. That is read, not tried.
- Not tried: Podman without an administrator's rights, `podman-compose`, `./update.sh` and the backup every night.

**Your own PostgreSQL:** the steps [above](#your-own-postgresql) were tried on 24 December 2026 with PostgreSQL 16 and 18,
each in a container that stands for another server. Not tried: one on another computer, or at a cloud provider.

**Memory:** the build and the start also worked when all containers together, with the build, had 768 MB and
no swap. The system of the server comes on top of that. Tried on a fast Intel computer, with a database that
was set up already.

Not tried: a restore on another server with a real certificate, the sign-in with Microsoft and a changed DNS record; a
restore with another address; and a server with IPv6. If a step doesn't work, please
[open an issue](https://github.com/besfort-ai/besfort/issues).
