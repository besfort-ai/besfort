# Set up Besfort on your own server

From an empty Linux server to a signed-in portal with HTTPS. Besfort runs in three containers:
the app, PostgreSQL and a small web server ([Caddy](https://caddyserver.com)) that gets the
certificate by itself. Two more prepare the database at every start, and end.

## What you need

- A Linux server with a public address, 2 GB of memory and 10 GB of free disk space. Ports 80 and
  443 have to be reachable from the internet, because the certificate comes from Let's Encrypt.
- A name for it, like `besfort.example.com`, with a DNS record that points to the server.
- [Docker](https://docs.docker.com/engine/install/) with Compose, and Git.
- An admin of your Microsoft Entra directory.

## 1. Register the app in Microsoft Entra

1. Entra admin center > App registrations > New registration. Accounts: any Entra ID directory
   (multitenant). Besfort signs people in at Microsoft's address for all directories, and that does not
   work with "this directory only". It still lets in only the directory that you enter in step 2.
2. Redirect URI, type Web: `https://<your address>/auth/callback/microsoft`
3. API permissions: `openid`, `profile`, `email` (Microsoft Graph, delegated). Grant consent.
4. Manifest: ask for the `amr` claim. It tells Besfort that MFA was used. Without it
   nobody can sign in.

   ```json
   "optionalClaims": {
     "idToken": [{ "name": "amr", "essential": false }]
   }
   ```

5. Certificates & secrets: create a client secret. Copy its **Value**, not its ID. Microsoft
   shows it only once.

You should have three things now: the directory (tenant) ID and the application (client) ID from
the overview page, and the value of the secret.

Besfort asks Microsoft for MFA at every sign-in and refuses a sign-in without it. So your
people need a passkey or the Microsoft Authenticator app before they start.

## 2. Prepare the server

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort/deploy
./setup.sh
```

It asks for the address and the three things from step 1. Then it makes the passwords for the
database, writes everything to `.env`, which only you can read, and checks the server.

You should see `Everything is ready`. Otherwise it says what is wrong. Correct that and run it
again: it keeps `.env` and only checks. Most cloud servers have a private address behind a public
one. Then it asks you to compare the address yourself and to run `./setup.sh --address-is-right`.

Keep a copy of `.env` in a safe place.

All commands below run in this folder, `besfort/deploy`. The `compose.yaml` one folder up is for
trying Besfort on your own computer.

## 3. Start

```sh
docker compose up -d --build
```

The first time this builds the app from the source and takes a few minutes. Then open
`https://<your address>/readyz`.

You should see `ready`. A page that says "starting" is fine in the first minute. If it stays, or if
the browser shows an error, look here:

```sh
docker compose logs --tail 50 app web roles migrate
```

Run only one copy of the app for a database. The compose file starts one. A relay is connected to
one copy, and another one could not reach it.

## 4. Sign in

Open `https://<your address>` and choose "Sign in with Microsoft".

**Sign in yourself first.** The first person becomes Admin, everyone after that Viewer. You should
see "You are Admin".

| | Admin | Viewer |
|---|---|---|
| Read devices with an AI client | yes | yes |
| See the devices and the audit trail | yes | yes |
| Connect or disconnect the relay | yes | no |
| Pause and resume all AI access | yes | no |
| Change roles, remove people, let them in again | yes | no |

The page "Users" does the last one. A removed person is signed out at once and cannot sign in
again until an admin lets them. The last admin cannot be removed or made a viewer.

## 5. Connect a relay

The [relay](https://github.com/besfort-ai/relay) runs on your own network and reads your devices.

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

The page "Devices" shows what the relay says about its devices, about once a minute: name, type, address,
software version, and since when each one answers or not. When the relay starts again, these times start
again too. Besfort does not store the list and never gets the credentials or settings of a device.

An organization has one relay. A new one takes the place of the one before. "Disconnect" ends the
connection at once, and that relay needs a new code to come back.

## 6. Connect an AI client

The page "AI clients" shows the address to add to your AI client.
[Connect an AI client](ai-clients.md) says how it goes on and what works in this version.

## Back up

```sh
(umask 077; docker compose exec -T db pg_dump -U postgres -Fc besfort > besfort-$(date +%F-%H%M).dump)
```

You should get a file like `besfort-2027-01-15-1830.dump` that is not empty. It holds the names and
email addresses of your people, which AI clients they connected, and the records of AI calls, so store it like
other personal data, and not only on this server. Keep your copy of `.env` with it.

## Restore

On a new server do step 2 first. This **deletes** what Besfort has on this server now. Run it in the
folder `besfort/deploy`, with the name of your backup:

```sh
docker compose down
docker volume rm -f besfort-server_database
docker compose run --rm roles
docker compose exec -T db pg_restore -U postgres -d besfort --exit-on-error < besfort-2027-01-15-1830.dump
docker compose up -d --build
```

You should see `ready` at `/readyz` again, and your audit trail after signing in. To check that
nobody changed the [records of AI calls](audit.md):

```sh
docker compose exec app /besfort-server audit verify
```

People and AI clients that somebody removed after the backup was made are back too, and roles are as
they were then. Look through the pages "Users" and "AI clients" and remove what should not have access.

## Update

Make a backup first. A newer version can change the database. An older one then does not start: `docker
compose up` ends with an error, no page opens, and `docker compose logs migrate` says why. To go back,
check out the old version and restore the backup as its own guide says. **Never start a version from
before 24 December 2026 with a newer database.** It does not notice, and it can let people in again who
were removed. In the folder `besfort/deploy`:

```sh
git pull
./setup.sh
docker compose up -d --build
docker compose restart web # it reads its settings only at the start
```

`setup.sh` adds a setting that the new version needs. If it says so, keep a new copy of `.env`. If you
needed `--address-is-right` in step 2, add it here too. You should see `ready` at `/readyz`. Everything
is still there, and nobody has to do anything.

## Remove

This **deletes** the database, the certificate and the settings. In the folder `besfort/deploy`:

```sh
docker compose down --volumes --rmi all
rm .env
```

Delete the app registration in Microsoft Entra as well.

## All settings of the app

`deploy/compose.yaml` sets these. You need them only if you run the app in another way, for example
with your own PostgreSQL (16 or newer) and a web server that ends HTTPS and passes on to port 8080.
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
| `BESFORT_ENTRA_CLIENT_ID` | Application (client) id |
| `BESFORT_ENTRA_CLIENT_SECRET` | The client secret |
| `BESFORT_ALLOWED_TENANT_IDS` | Your directory (tenant) id. Several: separate with commas |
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

On Azure you can leave out both secrets: set `AZURE_CLIENT_ID` to the client id of a
managed identity. For the database, set `BESFORT_DB_AUTH=azure`, `PGHOST`, `PGDATABASE`
and `PGUSER`. For the sign-in, trust the identity with a federated credential on the app
registration and leave `BESFORT_ENTRA_CLIENT_SECRET` empty.

### Two database roles

One role owns the tables and changes them when a new version needs it. The app works with another
one, which can read and write what the app needs, but cannot switch off the protection of the
[records of AI calls](audit.md). The compose file sets this up, also when you
[update](#update) an installation that had one role. With only `BESFORT_DATABASE_URL`, one
role does both, and the log says so at every start.

To change over an app that runs in another way, keep the role that you have. It stays the owner.
The example calls it `besfort`:

1. Make a backup.
2. Create a role for the app, as an administrator of the database:

   ```sql
   CREATE ROLE besfort_app LOGIN PASSWORD '<a new password>';
   REVOKE CREATE ON SCHEMA public FROM PUBLIC;
   GRANT CREATE ON SCHEMA public TO besfort;
   ```

   The last two lines are for a database that comes from PostgreSQL 14 or older. There everybody may
   create things. They change nothing in a newer one. Don't add the new role to another role.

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

Nobody has followed this guide from start to end on an empty server yet. Not tried: building and
starting the containers together, a certificate from Let's Encrypt, and a sign-in with Microsoft on
such a server.

Tried without Docker, one part after the other: PostgreSQL 18 with the start script, the app behind
Caddy with a test certificate, an update from an older version, a backup and its restore, and the two
database roles. If a step doesn't work, please
[open an issue](https://github.com/besfort-ai/besfort/issues).
