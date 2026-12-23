# Besfort

Connect AI assistants to your IT, with you in control.

![An AI assistant asks what to fix on a FortiGate and gets an answer. When it should change something, Besfort refuses. An owner pauses all AI access. The audit trail lists every call.](docs/how-it-works.svg)

People sign in, connect their AI client and ask about your devices. The server passes each
question to the [relay](https://github.com/besfort-ai/relay) on your network. The relay reads the
device and keeps its credentials there.

**Early version.** Supported devices, through the relay: FortiGate (read-only). Tried with Claude
Code and a real FortiGate with FortiOS 7.4.14.
[Which other AI clients can connect](docs/ai-clients.md#for-the-person-who-runs-the-server).

- Sign in with Microsoft, multi-factor authentication required. No passwords stored; sessions end after 8 hours
- Connect one [relay](docs/setup.md#5-connect-a-relay) per organization, from the inside, so no port has to be opened
- [AI clients](docs/ai-clients.md) sign in through your browser: no API keys. You agree to each one and can remove it at any time
- Read-only: the server and the relay both refuse a tool that changes something
- An owner can [pause all AI access](docs/ai-clients.md#pause-all-ai-access) with one button. Running calls stop at once
- An audit trail of the last 7 days: who asked what, and whether it was allowed. The
  [records](docs/audit.md) show later changes, [within limits](docs/audit.md#what-it-does-not-protect-against).
  Answers from devices are passed on and not stored
- Each organization's data kept apart in the database
- The app is one small container and needs PostgreSQL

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
[Besfort Commercial License](cx/LICENSE). [`internal/gateway`](internal/gateway) is under
[Apache-2.0](internal/gateway/LICENSE).
The [Besfort name and logo](TRADEMARKS.md) are not included.
[Contributing](CONTRIBUTING.md), [security reports](SECURITY.md), [third-party licences](THIRD_PARTY_NOTICES).

Microsoft and Entra are trademarks of Microsoft. FortiGate is a trademark of Fortinet, Inc.
This project is not affiliated with or endorsed by either.
