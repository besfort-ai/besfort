# Besfort

A place on your own server where AI assistants reach your firewall, behind your own
sign-in. The [relay](https://github.com/besfort-ai/relay) reads the firewall and keeps its
credentials on your network.

**Early version.** It has the portal and the sign-in. You cannot connect a relay or an AI
client to it. To review a FortiGate, use the relay on its own.

- Sign in with Microsoft, multi-factor authentication required
- No passwords stored; sessions end after 8 hours
- Each organization's data kept apart in the database
- One small container and PostgreSQL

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
[Besfort Commercial License](cx/LICENSE).
The [Besfort name and logo](TRADEMARKS.md) are not included.
[Contributing](CONTRIBUTING.md), [security reports](SECURITY.md), [third-party licences](THIRD_PARTY_NOTICES).

Microsoft and Entra are trademarks of Microsoft. FortiGate is a trademark of Fortinet, Inc.
This project is not affiliated with or endorsed by either.
