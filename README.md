# Besfort

**The server for your team. You host it, people ask their AI assistant about your IT infrastructure, and you stay in control.**

Besfort knows who is asking, lets the assistant read, refuses everything else, and writes it down.

The newest release is [v0.1.0](https://github.com/besfort-ai/besfort/releases/tag/v0.1.0). [Set it up](docs/setup.md), or
[update](docs/setup.md#update).

![Somebody asks Claude Code: What should we fix first on our firewall? It finds a rule that allows remote desktop from any source. Told to delete the rule, it can't, because it can only read. The audit trail lists every call. Then an admin pauses all AI access.](docs/tour.gif)

<sub>A real recording with a test firewall. The people are made up. [Click through the whole setup](https://besfort.ai/#setup)</sub>

## Where each part runs

![Claude Code runs on your people's computers and connects to your server. The server, besfort, checks who asks and writes down every call. The relay runs in your network, reads your devices, keeps their keys and connects out to the server.](docs/where-it-runs.svg)

- **besfort**, this repo, is the server. You host it yourself, for example on a small cloud server. It needs
  a name and an address that your people and the relay can reach. It can also stay
  [inside your own network](docs/own-network.md), with no port open to the internet.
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
| **A door that you open** | People sign in with Microsoft and multi-factor authentication. Each [AI client](docs/ai-clients.md) asks before it comes in. You [choose the devices](docs/ai-clients.md#choose-the-devices) it may read, and you can remove it at any time. No API keys, no Besfort passwords |
| **Read, and nothing else** | The server and the relay both refuse a tool that changes something |
| **A review with one click** | What is wrong with the rules of a FortiGate or an OPNsense, the ports of a switch or the accounts of an Active Directory, how bad it is, why it matters, how to fix it, and what was not checked. An admin can [accept a finding](docs/setup.md#accept-a-finding) that is meant that way. No AI client needed |
| **A list of every call** | Who asked what in the last 7 days, and whether it was allowed. The [records](docs/audit.md) show later changes, [within limits](docs/audit.md#what-it-does-not-protect-against). Answers are passed on and not stored |
| **A stop button** | An admin can [pause all AI access](docs/ai-clients.md#pause-all-ai-access). Running calls stop at once |

**Why does this go through the internet, and what if somebody takes over the server?** Whoever has the
server can ask and read. They can't change your devices through it, and the keys aren't there.
[How Besfort is secured](docs/security.md) has the whole answer, with the limits.

## What works today

This is an early version. It can read what your relay can read:
[which devices that is today](https://github.com/besfort-ai/relay#what-works-today).
It was tried with Claude Code, from the sign-in to the answers. On Linux, Goose, OpenCode and Kilo Code could sign in
and make one call, with a made-up AI model. Codex, Hermes Agent and Zed could sign in and get the list of tools.
[Which other AI clients can connect](docs/ai-clients.md).

## Try it

Needs Docker.

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort
docker compose up --build
```

Open http://localhost:8080 and choose "Dev sign-in". This is for your own computer only.

**No device at hand?** [Try it without a device](docs/try.md) has every step with a simulated firewall, up to the first review.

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
[Contributing](CONTRIBUTING.md), [security reports](SECURITY.md), [third-party licenses](THIRD_PARTY_NOTICES).

Microsoft and Entra are trademarks of Microsoft. Google is a trademark of Google LLC.
Other product names belong to their owners. This project is not affiliated with or endorsed by any of them.
