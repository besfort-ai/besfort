# Other ways to set up Besfort

Most people don't need this page: [the guide](setup.md) goes from an empty server to the first answer. Here is what is
different when you already have a web server or a PostgreSQL, or run the app in another way.

- [Only in your own network](own-network.md)
- [Load Besfort instead of building it](#load-besfort-instead-of-building-it)
- [Behind your own web server](#behind-your-own-web-server)
- [Out only through a proxy](#out-only-through-a-proxy)
- [Your own PostgreSQL](#your-own-postgresql)
- [Podman instead of Docker](#podman-instead-of-docker)
- [ARM instead of Intel or AMD](#arm-instead-of-intel-or-amd)
- [All settings of the app](#all-settings-of-the-app), also without Docker
- [Two database roles](#two-database-roles)
- [Only one copy](#only-one-copy)
- [How much a small server carries](#how-much-a-small-server-carries)
- [What was tried](#what-was-tried)

## Load Besfort instead of building it

By default your server builds the app from the source in this folder, so you can read what runs. It can also load the
app that GitHub built from the same source. That is a file of about 30 MB: the start takes seconds instead of minutes,
and an update needs 1 GB of free disk space instead of 3.

In [step 2](setup.md#2-prepare-the-server) of the guide, run this in place of `./setup.sh`:

```sh
./setup.sh --ready-made
```

All other steps and commands stay the same. `./update.sh` loads the new version then.

- **It is exactly the right one.** `compose.image.yaml` holds the fingerprint of the image. Docker refuses any other
  one, also when somebody changes the image where it is stored.
- **It can be a little older** than the newest source. An update goes to the newest release, and each one names its image.
  `./healthy.sh` says when there is a newer one.
- **We look every week** whether Go, the base image or a part of Besfort has a security fix. If one matters for Besfort,
  a new image follows within a week. Your server gets it with `./update.sh`, not by itself.
- **The server loads it from** `ghcr.io` and `pkg-containers.githubusercontent.com`. Nobody has to sign in there.

**For a server that builds it so far,** run `git pull`, then the same line, then `docker compose up -d --build`. When your folder is
newer than the newest image, `setup.sh` takes it back to the files of that image. It first asks your database: when a
newer version has changed it already, nothing is changed, and you try again after the next image. It also stops when
the database does not answer, when Compose files of your own need a line in `.env` first, and when your folder has
commits of its own. Each time it says what to do.

**Not possible with [your own PostgreSQL](#your-own-postgresql).** There `setup.sh` can't see whether the image fits your
database. Your server builds the app as before.

**To [restore](setup.md#restore) a backup on a new server,** set that server up without `--ready-made`, and first delete
`:compose.image.yaml` in the line `COMPOSE_FILE` of the `.env` that you bring along. The backup can be from a newer version
than the image, and then the app from the image does not start. Change to the image afterwards, with the line above.

**Do you go back to a ready-made image from before v0.1.0?** Until 26 December 2026 the image was called `besfort`, and
nobody can load that one any more. The command behind "To go back" works only while the image is still on your server, so
don't delete images before you are sure. Is it gone? Then put `sed -i 's/:compose.image.yaml//' .env && ` in front of the
command. Your server builds that version then.

**To build it yourself again,** delete `:compose.image.yaml` in the line `COMPOSE_FILE` in `.env`, and run `./update.sh`.

## Behind your own web server

Does nginx, Traefik or Caddy already serve other pages on this server? Then it keeps the ports 80 and 443 and the
certificate, and passes everything for the address of Besfort on. In [step 2](setup.md#2-prepare-the-server) of the
guide, run this in place of `./setup.sh`:

```sh
./setup.sh --behind
```

Then Besfort listens on `127.0.0.1:8080`, which only programs on this server can reach. This needs Docker 28 or newer:
before, other computers in the same network could reach it too. For another port, put a
line like `BESFORT_PORT='8081'` into `.env`. All other steps of the guide stay the same.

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

If you [restore](setup.md#restore) Besfort on a new server with this `.env`, it needs your web server there too.

Is something else in front of your web server, such as a load balancer? Then `X-Real-IP` needs the address of the
visitor and not that of the load balancer. We have not tried this.

## Out only through a proxy

Can your servers reach the internet only through a proxy of your company? Then tell it to three programs before step 2
of the guide. The examples use `http://proxy.example.com:3128`.

1. **Your terminal**, for `git`, `./setup.sh`, `./update.sh` and `./healthy.sh`. Put these lines into `~/.profile`, sign out
   and in again:

   ```sh
   export https_proxy=http://proxy.example.com:3128 http_proxy=http://proxy.example.com:3128
   export no_proxy=localhost,127.0.0.1
   ```

2. **Docker, for its downloads.** Put this into `/etc/docker/daemon.json`, and run `sudo systemctl restart docker`:

   ```json
   {
     "proxies": {
       "http-proxy": "http://proxy.example.com:3128",
       "https-proxy": "http://proxy.example.com:3128",
       "no-proxy": "localhost,127.0.0.1"
     }
   }
   ```

3. **The parts of Besfort**, while they are built and while they run. Put this into `~/.docker/config.json` of the account
   that starts Besfort. `app` and `db` have to stand there, because the proxy can't reach them:

   ```json
   {
     "proxies": {
       "default": {
         "httpProxy": "http://proxy.example.com:3128",
         "httpsProxy": "http://proxy.example.com:3128",
         "noProxy": "localhost,127.0.0.1,app,db"
       }
     }
   }
   ```

Is there something in one of these files already? Then add only the part `proxies`.

Does Besfort run already? Then its containers get the proxy only when they are made again:
`docker compose up -d --build --force-recreate`.

If `./setup.sh` says that your address has no address in DNS, although it has one, this server can't look up names of the
internet. Compare the DNS record yourself, and run `./setup.sh --address-is-right`.

**Does the proxy open encrypted connections to look inside?** It then shows a certificate of your company, which the
parts of Besfort don't accept. Ask for an exception for these names:

| Name | What for |
|---|---|
| `proxy.golang.org`, `storage.googleapis.com` | Building Besfort |
| `login.microsoftonline.com` | Signing in with Microsoft |
| `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` | [Signing in with Google](google.md) |
| `acme-v02.api.letsencrypt.org` | The certificate of your server |
| `claude.ai` | Letting in Claude Code. Another AI client has another name, which its maker knows |

Docker and Git use the certificates of the server. So they also work when the authority of your company is installed
there. Restart Docker after that.

**Let the proxy refuse the addresses of your own network.** Besfort reads the description of an AI client from the website
that the client names, and a link can name any website. Without a proxy, Besfort sees each address that it connects
to, and refuses internal ones. Behind a proxy, only the proxy sees them. Besfort then sends it only port 443, and no
address or name that it knows as an internal one. But a name of the internet can lead to an address in your network, and
only the proxy can stop that.

The proxy is only for the way out. People, the relay and Let's Encrypt still have to reach your server from outside, as in
[What you need](setup.md#what-you-need).

## Your own PostgreSQL

Do you already run PostgreSQL 16 or newer, with backups and updates of your own? Then Besfort can use a database there.
This is for a new Besfort. It does not bring over what you have in the database of the guide.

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

Run `./setup.sh` as in [step 2](setup.md#2-prepare-the-server), but don't start Besfort yet. Answer no to
the backup every night, because it can't save this database. Put the certificate of the authority that made the one of
your database server into `besfort/deploy/database-ca.pem`, and run `chmod a+r database-ca.pem`. Next to it, make the file `own-database.yaml`. This needs Docker Compose 2.24.4 or newer:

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

Add these lines to `.env`, with the name of your database server and the two passwords. Is there a `COMPOSE_FILE`
already, because Besfort is [behind your own web server](#behind-your-own-web-server)? Then add no second one: write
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
- **`./update.sh` stops**, because it asks the database of the guide. For an update, make a backup of your own, then run
  the block in [Update](setup.md#update) that begins with `git pull`. It takes the newest commit, which can be a little
  newer than the newest release.
- **`./healthy.sh` can't be used**, also not for monitoring: it always finds something wrong, and it doesn't know whether
  the relay is connected or how your backup is. Watch `/readyz`, and look at the page "Relay".
- **[Removing Besfort](remove.md) doesn't delete your database.** The names, email addresses and records stay in it,
  until an administrator runs `DROP DATABASE besfort;`, `DROP ROLE besfort_app;` and `DROP ROLE besfort;` there.

## Podman instead of Docker

The [guide](setup.md) is made for Docker. With Podman 5.7.0 as the administrator, its command `docker`
and Compose from Docker, these worked on 24 December 2026 in a simulated server: setup, build, start, `./healthy.sh`, a
relay, questions from a script that stands in for two AI clients, backup and restore. The certificate was a made-up one.
Know these before you choose it:

- **After a restart of the server**, Besfort does not come back by itself with Podman 5.7: its service `podman-restart`
  starts only containers with the rule `always`, and Besfort uses `unless-stopped`. From 5.8 on it should start those
  too, when the service is switched on. We read this in the source of Podman and did not try it. `docker compose up -d`
  starts Besfort.
- Podman lets systemd do its health checks. The simulated server has no systemd, so a script did them there.
- Compose needs the socket of Podman to be on. If you call `docker-compose` directly, `DOCKER_HOST` has to name it.
- `./setup.sh --behind` stops, because it takes the version of Podman for an old one of Docker. That is read, not tried.
- Not tried: Podman without an administrator's rights, `podman-compose`, `./update.sh` and the backup every night.

## ARM instead of Intel or AMD

The server can also have a 64-bit ARM processor, as in a Raspberry Pi 5. That is only tried in a simulator. The tests
of the app and its database ran with the app built for 64-bit ARM, except one: a question that goes through the app
and the real relay to a firewall. A script also opened some pages in a browser, with a stand-in for the relay that has
made-up devices. The database was not an ARM one. The images that Besfort uses exist for 64-bit ARM, but none of them
was started there, and the build with Docker was not tried. Nobody has tried the guide on a real ARM computer yet, or
with a 32-bit system.

## All settings of the app

`deploy/compose.yaml` sets these from your answers. Only `BESFORT_DB_CONNECTIONS`, `BESFORT_SHOW_VERSION` and the three of Google are for you
to add to `.env`. The others you need only if you run the app in another way, for example without Docker, with your
own PostgreSQL and a web server that ends HTTPS and passes on to port 8080. That web server has to let WebSockets
through on `/relay/link`, or no relay can connect.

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

The containers of the guide have no IPv6 among themselves. Docker then may hand on everybody who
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
| `BESFORT_ENTRA_SECRET_ENDS` | The last day of the client secret, like `2028-12-24`. From 30 days before, admins read it on the page "Home". Empty by default |
| `BESFORT_ALLOWED_TENANT_IDS` | Your directory (tenant) id. Several: separate with commas |
| `BESFORT_GOOGLE_CLIENT_ID`, `BESFORT_GOOGLE_CLIENT_SECRET`, `BESFORT_GOOGLE_DOMAINS` | [Sign in with Google](google.md), off by default |
| `BESFORT_ONLY_INSIDE` | `yes` when the internet can't reach the server. The page "AI clients" then says which clients can't either, and the page "Users" that your colleagues need your network |
| `BESFORT_CERTIFICATE_FROM` | Your web server, as a name or an address with a port, like `web:443`. The app looks there once an hour when the certificate ends. When it ends soon, admins read it on the page "Home". Empty by default, and `compose.behind.yaml` keeps it empty |
| `BESFORT_SHOW_VERSION` | `yes` adds the version to the answer of `/healthz`. Everybody who reaches the server can read it there, so set it only when something of yours needs it, like a deploy that waits for the new version |
| `BESFORT_ADDR` | Listen address, default `:8080` |
| `BESFORT_PROXIES` | Your web server, as an address, a network like `10.0.0.0/24` or a name, so that the log and the limits use the address of the visitor. Several: separate with commas. Without it the log has the address of the web server |

`BESFORT_INACTIVE_MENU` adds greyed-out entries that lead nowhere, behind "Not active" below the menu, for example
`[{"name":"Example","text":"One sentence."}]`. At most 8, with 40 characters for a name and 120
for a text. It is off by default, and ignored when `BESFORT_STAGE` is `prod`.

Use normal database roles. A superuser, or a role with `BYPASSRLS`, skips the rules that keep
organizations apart.

`BESFORT_ALLOWED_TENANT_IDS=*` lets every Entra directory in, each with its own workspace. Only for a service that is
open to everyone. `./setup.sh` does not take it as an answer. The app registration then has to accept accounts from
any directory.

When you take a directory off the list and start the app again, its people are signed out with their next
click and their AI clients get no more answers. Nothing is deleted.

On Azure you can leave out both secrets: set `AZURE_CLIENT_ID` to the client id of a
managed identity. For the database, set `BESFORT_DB_AUTH=azure`, `PGHOST`, `PGDATABASE`
and `PGUSER`. For the sign-in, trust the identity with a federated credential on the app
registration and leave `BESFORT_ENTRA_CLIENT_SECRET` empty.

## Two database roles

One role owns the tables and changes them when a new version needs it. The app works with another
one, which can read and write what the app needs, but cannot switch off the protection of the
[records of AI calls](audit.md). The compose file sets this up, also when you
[update](setup.md#update) an installation that had one role. With only `BESFORT_DATABASE_URL`, one
role does both, and the log says so at every start.

To change over an app that runs in another way, keep the role that you have. It stays the owner.
The example calls it `besfort`:

1. Make a backup.
2. Create a role for the app, as an administrator, in `psql` connected to the database of Besfort:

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

## Only one copy

Run only one copy of the app for a database. The compose file starts one. A relay is connected to
one copy, and another one could not reach it. If your platform starts the new copy next to the old one
during an update, that is fine: when the new copy is ready, the relay moves to it by itself. A call
that runs at that moment ends with a text that says to try again.

## How much a small server carries

**The relay is the first limit, not the server.** One relay lets through 60 calls a minute, for everybody together, and
more when it has more than 10 devices. `calls_per_minute` in its config raises that, to 600 at most. More calls are
refused, on a server of any size.

The server itself can do more. We measured what one processor and 2 GB of memory can do, with 200 people signed in, each
with one AI client. A simulated relay without a limit of its own gave each answer after 0.15 seconds.

| AI clients | Each one asks | Answers a minute | Half of them within | 95 of 100 within | Refused | Processor |
|---|---|---|---|---|---|---|
| 10 | every 6 seconds | 100 | 0.2 seconds | 0.2 seconds | none | 8 % |
| 50 | every 6 seconds | 499 | 0.2 seconds | 0.2 seconds | none | 18 % |
| 200 | every 6 seconds | 1,996 | 0.2 seconds | 0.2 seconds | none | 49 % |
| 200 | every 3 seconds | 3,499 | 0.2 seconds | 1.7 seconds | 12 of 100 | 87 % |

- **A slow firewall means refused calls too.** At most 16 calls run at the same time for one relay, and the next
  one is refused. With 200 AI clients that ask every 6 seconds, 24 of 100 calls were refused when each answer took
  half a second, and 55 of 100 when it took a second. The processor was half free. So a bigger server does not help here.
- **Memory was not the limit:** the programs together used up to 168 MB, without what the system keeps of files.
- **The app gets 1 GB at most.** If it ever takes more, the system ends it and Docker starts it again. The database
  goes on. `sudo dmesg | grep -i "out of memory"` shows whether that happened. Some systems can't limit the memory of a
  container, for example a Raspberry Pi as it comes. Docker says so with a warning at the start, and there is no limit then.
- **How it was measured:** on 25 December 2026, for 90 seconds each, with one processor of a fast Intel computer, 1.7 GB of
  memory and no swap. People signed in with the simulated sign-in for tests, and also opened pages now and then. The
  programs that asked and the simulated relay used the same processor. A small server in the cloud can have a slower one.

## What was tried

On 23 December 2026 an AI assistant that knew only [the guide](setup.md) of that day followed it on an empty server in
the cloud, with Ubuntu 26.04 and 2 GB of memory. The app registration was there already. Tried: Docker, setup,
certificate, sign-in with Microsoft, a relay with a simulated FortiGate, a question from Claude Code, backup, restore,
a restart of the server, an update from an older version, the removal, and a change of the client secret. Installing
Docker and starting Besfort took about 5 minutes. What it found is corrected.

On 24 December 2026 these were tried in two separate Docker environments on one computer, with a made-up
organization, the simulated sign-in for tests and a made-up certificate: a restore on another server with the same
address, an update from the first version with the guide, going back to it and updating again, and a restore with
broken backup files. In one Docker environment, Besfort moved to a new folder without data, with steps 1, 3 and 4
of the restore, again with a made-up organization, sign-in and certificate. The relay kept running and connected again.
A script stood in for two AI clients, and its questions went on without a new sign-in.

**From an old version straight to the newest:** on 24 December 2026, from the first one with this setup, a day old, and with
made-up data: 3 organizations, 110 people and 100,300 records in the audit trail. The people, sign-ins, AI connections,
relays and the audit trail were the same afterwards, and `audit verify` found every record unchanged. The database had 60 MB, its backup 10 MB.

**The ready-made image:** on 25 December 2026 a separate Docker environment without a sign-in and without data loaded it as
above, with a made-up organization and certificate. `./setup.sh --ready-made`, the start, `./healthy.sh` and
`./update.sh` worked, nothing was built, and Besfort was ready after 15 seconds on a fast connection. That was on an Intel
computer. The ARM image was started only where GitHub builds it.

**Your own PostgreSQL:** the steps [above](#your-own-postgresql) were tried on 24 December 2026 with PostgreSQL 16 and
18, each in a container that stands for another server. Not tried: one on another computer, or at a cloud provider.

**Memory:** the build and the start also worked when all containers together, with the build, had 768 MB and
no swap. The system of the server comes on top of that. Tried on a fast Intel computer, with a database that
was set up already.

Not tried: a restore on another server with a real certificate, the sign-in with Microsoft and a changed DNS record; a
restore with another address; and a server with IPv6. If a step doesn't work, please
[open an issue](https://github.com/besfort-ai/besfort/issues).
