# Besfort

Connect AI assistants to your IT, with you in control. The
[relay](https://github.com/besfort-ai/relay) talks to your devices and keeps their
credentials on your network.

**Early version.** It has the portal, the sign-in and the server's side of the connection to a
relay. [AI clients can connect](docs/ai-clients.md), but they find no tools, and the published
relay has no command to connect to it. To let an AI assistant read a device, use the relay on
its own.

Supported devices, through the relay: FortiGate (read-only).

- Sign in with Microsoft, multi-factor authentication required
- No passwords stored; sessions end after 8 hours
- A page to connect one [relay](docs/setup.md#5-connect-a-relay) per organization, from the inside, so no port has to be opened.
  The published relay does not have the command for it
- AI clients sign in through your browser: no API keys, and you agree to each one
- Each organization's data kept apart in the database
- One small container and PostgreSQL
- An audit trail page and [records of AI calls](docs/audit.md) that show later changes,
  [within limits](docs/audit.md#what-it-does-not-protect-against). They stay empty as
  long as AI clients find no tools

## Try it

Needs Docker.

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort
docker compose up --build
```

Open http://localhost:8080 and choose "Dev sign-in". This is for your own computer only.

[Set it up on a server](docs/setup.md)

## Build

Needs Go 1.27.5 or newer.

```sh
make fast    # build, vet, short tests
make check   # everything
```

## Licence

MIT, see [LICENSE](LICENSE). Paid features in [`cx/`](cx/README.md) are under the
[Besfort Commercial License](cx/LICENSE). [`internal/mcpserver`](internal/mcpserver) is under
[Apache-2.0](internal/mcpserver/LICENSE).
The [Besfort name and logo](TRADEMARKS.md) are not included.
[Contributing](CONTRIBUTING.md), [security reports](SECURITY.md), [third-party licences](THIRD_PARTY_NOTICES).

Microsoft and Entra are trademarks of Microsoft. FortiGate is a trademark of Fortinet, Inc.
This project is not affiliated with or endorsed by either.
