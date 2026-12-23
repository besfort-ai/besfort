# Besfort

**The server for your team. You host it, people ask their AI assistant about your IT, and you stay in control.**

Besfort knows who is asking, lets the assistant read, refuses everything else, and writes it down.

![Claude Code asks to come in, and a person allows it. The audit trail lists three calls that were allowed. A call that wanted to change a rule is refused. Then the person pauses all AI access with one button.](docs/tour.gif)

<sub>The real app with a simulated FortiGate. The people are made up.</sub>

## Where each part runs

![Claude Code runs on your people's computers and connects to your server. The server, besfort, checks who asks and writes down every call. The relay runs in your network, reads your devices, keeps their keys and connects out to the server.](docs/where-it-runs.svg)

- **besfort**, this repo, is the server. You host it yourself, for example on a small cloud server. It needs
  a name and an address that your people and the relay can reach.
- The **[relay](https://github.com/besfort-ai/relay)** is a small program on a computer in your network. It
  reads your devices and keeps their keys. It connects out to the server, so you open no port.

## With the server, or without it

The relay also works alone, on the computer where you use your AI assistant. Without the server,
everybody who asks needs a key to your devices on their own computer. With it there is one key in
one place, and people sign in as themselves.

| | Relay alone | Relay and server |
|---|---|---|
| Can't change your devices | yes | yes |
| Takes out passwords and keys that it recognizes | yes | yes |
| Finds risky firewall rules | yes | yes |
| Who can ask | you, on that computer | your team, from their own computers |
| The key to your devices | on the computer of everybody who asks | on one computer in your network |
| Record of the calls | a file on that computer | one list for everybody |
| Sign-in with Microsoft | no | yes |
| A pause button for everybody | no | yes |

Not sure about a server? [Start with the relay alone](https://github.com/besfort-ai/relay#install). You can
[add the server later](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#from-the-relay-alone-to-a-server).

## What you get

| | |
|---|---|
| **A door that you open** | People sign in with Microsoft and multi-factor authentication. Each [AI client](docs/ai-clients.md) asks before it comes in, and you can remove it at any time. No API keys, no Besfort passwords |
| **Read, and nothing else** | The server and the relay both refuse a tool that changes something |
| **A firewall review with one click** | What is wrong with the rules, how bad it is, why it matters, how to fix it, and what was not checked. No AI client needed |
| **A list of every call** | Who asked what in the last 7 days, and whether it was allowed. The [records](docs/audit.md) show later changes, [within limits](docs/audit.md#what-it-does-not-protect-against). Answers are passed on and not stored |
| **A stop button** | An admin can [pause all AI access](docs/ai-clients.md#pause-all-ai-access). Running calls stop at once |

**Why does this go through the internet, and what if somebody takes over the server?** Whoever has the
server can ask and read. They can't change your devices through it, and the keys aren't there.
[How Besfort is secured](docs/security.md) has the whole answer, with the limits.

## What works today

This is an early version. It supports **FortiGate**, made for FortiOS 7.4 and tested on 7.4.14.
Other versions are untested. It was tried with Claude Code and a real FortiGate.
[Which other AI clients can connect](docs/ai-clients.md#for-the-person-who-runs-the-server).

## Try it

Needs Docker.

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort
docker compose up --build
```

Open http://localhost:8080 and choose "Dev sign-in". This is for your own computer only.

Ready for your team? [Set it up on a server](docs/setup.md).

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
