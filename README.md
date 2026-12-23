# Besfort

**Connect AI assistants to your IT, with you in control.**

![An AI assistant asks what to fix on a FortiGate and gets an answer. When it should change something, Besfort refuses. An admin pauses all AI access. The audit trail lists every call.](docs/how-it-works.svg)

Somewhere in your firewall is a rule that was meant to be temporary. An AI assistant is good at
finding it. But it shouldn't get your password, and it shouldn't touch anything.

Besfort goes in between. Your people ask in their AI client. Besfort knows who is asking, lets the
assistant read, refuses everything else, and writes it down.

## See it

![Claude Code asks to come in, and a person allows it. The audit trail lists three calls that were allowed. A call that wanted to change a rule is refused. Then the person pauses all AI access with one button.](docs/tour.gif)

<sub>The real app with a simulated FortiGate. The people are made up.</sub>

## What you get

| | |
|---|---|
| **A door that you open** | People sign in with Microsoft and multi-factor authentication. Each [AI client](docs/ai-clients.md) asks before it comes in, and you can remove it at any time. No API keys, no Besfort passwords |
| **Read, and nothing else** | The server and the relay both refuse a tool that changes something |
| **Credentials that stay home** | A small program on your network, the [relay](https://github.com/besfort-ai/relay), reads the devices and keeps their credentials there. It connects from the inside, so you open no port |
| **A list of every call** | Who asked what in the last 7 days, and whether it was allowed. The [records](docs/audit.md) show later changes, [within limits](docs/audit.md#what-it-does-not-protect-against). Answers are passed on and not stored |
| **A stop button** | An admin can [pause all AI access](docs/ai-clients.md#pause-all-ai-access). Running calls stop at once |

## What works today

This is an early version. It supports **FortiGate**, made for FortiOS 7.4 and tested on 7.4.14.
Other versions are untested. It was tried with Claude Code and a real FortiGate.
[Which other AI clients can connect](docs/ai-clients.md#for-the-person-who-runs-the-server).

Only want to ask from your own computer? You don't need this server. The
[relay](https://github.com/besfort-ai/relay) also works alone.

## Try it

Needs Docker.

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort
docker compose up --build
```

Open http://localhost:8080 and choose "Dev sign-in". This is for your own computer only.

Ready for your team? [Set it up on a server](docs/setup.md). It's one small container and a
PostgreSQL database.

## Build

Needs Go 1.27.5 or newer.

```sh
make fast    # build, vet, short tests
make check   # everything
```

## License

MIT, see [LICENSE](LICENSE). Paid features in [`cx/`](cx/README.md) are under the
[Besfort Commercial License](cx/LICENSE). [`internal/gateway`](internal/gateway) is under
[Apache-2.0](internal/gateway/LICENSE).
The [Besfort name and logo](TRADEMARKS.md) are not included.
[Contributing](CONTRIBUTING.md), [security reports](SECURITY.md), [third-party licences](THIRD_PARTY_NOTICES).

Microsoft and Entra are trademarks of Microsoft. FortiGate is a trademark of Fortinet, Inc.
Google is a trademark of Google LLC.
This project is not affiliated with or endorsed by any of them.
