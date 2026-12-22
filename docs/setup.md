# Set up Besfort on a server

You need a server with Docker, a PostgreSQL 16 (or newer) database, a web address with
HTTPS (your reverse proxy ends TLS and passes on to port 8080), and an admin of your
Microsoft Entra directory.

## 1. Register the app in Microsoft Entra

1. Entra admin center > App registrations > New registration. Accounts: this directory only.
2. Redirect URI, type Web: `https://<your address>/auth/callback/microsoft`
3. API permissions: `openid`, `profile`, `email` (Microsoft Graph, delegated). Grant consent.
4. Manifest: ask for the `amr` claim. It tells Besfort that MFA was used. Without it
   nobody can sign in.

   ```json
   "optionalClaims": {
     "idToken": [{ "name": "amr", "essential": false }]
   }
   ```

5. Certificates & secrets: create a client secret.

Besfort asks Microsoft for MFA at every sign-in and refuses a sign-in without it. So your
people need a passkey or the Microsoft Authenticator app before they start.

## 2. Settings

| Variable | Value |
|---|---|
| `BESFORT_STAGE` | `prod` |
| `BESFORT_PUBLIC_URL` | `https://<your address>` |
| `BESFORT_DATABASE_URL` | `postgres://user:password@host:5432/besfort?sslmode=verify-full` |
| `BESFORT_ENTRA_CLIENT_ID` | Application (client) id |
| `BESFORT_ENTRA_CLIENT_SECRET` | The client secret |
| `BESFORT_ALLOWED_TENANT_IDS` | Your directory (tenant) id. Several: separate with commas |
| `BESFORT_ADDR` | Listen address, default `:8080` |

`BESFORT_INACTIVE_MENU` adds greyed-out entries that lead nowhere, behind "Not active" below the menu, for example
`[{"name":"Example","text":"One sentence."}]`. At most 8, with 40 characters for a name and 120
for a text. It is off by default, and ignored when `BESFORT_STAGE` is `prod`.

Use a normal database role that owns the database. A superuser, or a role with
`BYPASSRLS`, skips the rules that keep organizations apart.

`BESFORT_ALLOWED_TENANT_IDS=*` lets every Entra directory in, each with its own workspace.
Only for a service that is open to everyone. The app registration then has to accept
accounts from any directory.

On Azure you can leave out both secrets: set `AZURE_CLIENT_ID` to the client id of a
managed identity. For the database, set `BESFORT_DB_AUTH=azure`, `PGHOST`, `PGDATABASE`
and `PGUSER`. For the sign-in, trust the identity with a federated credential on the app
registration and leave `BESFORT_ENTRA_CLIENT_SECRET` empty.

## 3. Start

```sh
docker build -t besfort .
docker run -d --name besfort --restart unless-stopped --env-file .env -p 127.0.0.1:8080:8080 besfort
```

Sign in yourself first: the first person becomes Owner, everyone after that Viewer.

`/healthz` says that the process runs. `/readyz` says that the database and the sign-in are
ready too. Until then every page answers "starting".

`besfort-server audit verify` checks the [records of AI calls](audit.md).

## 4. Connect a relay

**The published relay does not have the command `besfort connect`, so this step does not work with
it.** The server's side is there and works as follows.

The [relay](https://github.com/besfort-ai/relay) runs on your own network and reads your devices.
An Owner opens the page "Relay", clicks "Connect a relay" and gets one line to run there. The
code in that line works once and for 10 minutes.

The relay opens an HTTPS connection to `BESFORT_PUBLIC_URL` and keeps it open. It needs no open
port on your network. Two things on the server's side matter:

- A web server in front of Besfort has to let WebSockets through on `/relay/link`.
- Run one copy of Besfort. A relay is connected to one copy, and the others cannot reach it.

An organization has one relay. A new one takes the place of the one before. "Disconnect" ends the
connection at once, and that relay needs a new code to come back.
