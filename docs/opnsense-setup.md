# OPNsense setup: an API key for the relay

The relay reads OPNsense firewalls through their API, from version 26.7 on, and port forwards from 26.7.4 on. It was
tried with OPNsense 26.7.11 in a virtual machine with made-up rules, and with a simulated firewall made from
the [public source](https://github.com/opnsense/core). Nobody has used it on a firewall in real use yet.

**OPNsense has no key that can only read.** One with rights to read could also be used to do more. So:

- The relay itself only reads. It sends nothing but GET, and only to nine addresses.
- The right "System: Deny config write" in step 1 makes OPNsense refuse changes to its settings with this key.
- Somebody who steals the key could still make the firewall load its saved settings again: the rules, the
  routes, and any interface, also the one to the internet. They could also read every setting of the
  interfaces, and that can be a secret for the internet line, for example for DHCPv6. With the right for
  aliases, they could read the sign-in that is saved for a web page which fills an alias. The relay leaves
  both out. With the rights for VPN they could also end VPN connections. Keep the key as safe as a password.

No relay yet? Do steps 1 and 2 of [the start page](start.md) first. On Windows, type
the line with `Set-Alias` from step 2 in each new window, also in one that you open as administrator.

## 1. The user and the key

1. **System > Access > Groups:** make a group, for example `besfort-relay`, with these rights and no others:

   | Right | For |
   |---|---|
   | System: Deny config write | refuses changes to the settings with this key |
   | Lobby: Dashboard | name and version |
   | System: Gateways | gateways |
   | Status: Interfaces | interfaces |
   | Firewall: Rules. Before 26.7.11: **Firewall: Rules [new]** | rules and their counters |
   | Firewall: NAT: Destination NAT | port forwards |
   | Firewall: Aliases | lists of addresses and ports |
   | Status: IPsec, Status: OpenVPN, VPN: WireGuard: Status | VPN. Leave out what you don't use |

   Put the address of the relay's computer into **Source Networks** of the group, with `/32` at the end. The
   rights then count only from there.

2. **System > Access > Users:** make a user for the relay, with a long random password that nobody needs.
   Put it into this group and into no other.
3. Make an API key for this user, on the same page. OPNsense gives you a file with `key=` and `secret=`,
   [only once](https://docs.opnsense.org/development/how-tos/api.html).

## 2. The certificate

OPNsense makes its own certificate. Pin it:

```sh
besfort fingerprint https://192.0.2.1
```

Compare the SHA-256 with the one your browser shows for the admin page, from a computer you trust. Click the sign in front
of the address and open the certificate there: it is the "SHA-256 fingerprint". If the firewall has a certificate from your own authority, use `ca_file` instead of `pin_sha256`.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. Its example is a FortiGate: if you
have none, take the whole `fortigate` part out, and skip the next steps that `init` prints. To try the relay on Linux, run it
as your normal user, not as root and without `sudo`.

```json
{
  "opnsense": [
    {
      "name": "edge",
      "url": "https://192.0.2.1",
      "user": "the key from the file, without key=",
      "credential": "dpapi:opnsense-edge",
      "pin_sha256": "..."
    }
  ]
}
```

**The secret** stands in the file behind `secret=`. Where the relay gets it, `credential` says. It depends on the system:

| System | `credential` | What to do |
|---|---|---|
| Windows, in the [right terminal](fortigate-setup.md#2-rest-api-admin) | `dpapi:opnsense-edge` | `& "C:\Program Files\Besfort\besfort.exe" secret set dpapi:opnsense-edge` |
| macOS | `keychain:opnsense-edge` | `besfort secret set keychain:opnsense-edge` |
| Linux, to try it in a terminal | `env:OPN_SECRET` | `read -rs OPN_SECRET && export OPN_SECRET`, then paste it and press Enter |
| Linux, for the [service](connect.md) or [an AI client](linux-ai-client.md), as root | `systemd:opnsense-edge` | `besfort secret set systemd:opnsense-edge` |

On Linux, every program that you start from this terminal has the secret then. Close it afterwards.

Now check:

```sh
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

With `systemd:`, this command can't read the secret. Let systemd start the check, for the [service](connect.md#linux) or for
[an AI client](linux-ai-client.md#2-a-user-for-the-relay). When it says `ok`, delete the key file that you got from OPNsense.

If your company keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read this one from there.
`besfort check` also says on which day the relay stored it, and from 180 days on it advises a new one. For some stores it
[doesn't know the day](fortigate-setup.md#2-rest-api-admin).

The relay's computer has to reach the admin page of the firewall. A rule for this one computer is enough.

## 4. Ask

**Without any AI:** `besfort review --device edge` looks through the rules and says what to fix. When a check has no answer for
a rule, the report names it, and the command ends with exit code 3. With `systemd:`, let systemd start it, like the check above.

Connect your AI client as in the [guide for AI clients](claude-desktop.md). On Linux, take
[the way that keeps the secret from the client](linux-ai-client.md). If the relay is connected to a Besfort
server, the client [connects to the server](https://github.com/besfort-ai/besfort/blob/main/docs/ai-clients.md) instead.
Start with these:

- "Which rules and port forwards on edge let somebody in from the internet, and to where?"
- "What do the aliases in these rules hold?"
- "Which rules use the alias Web_servers?"
- "Can 192.0.2.20 reach 198.51.100.7 on port 443, and which rule decides?"
- "Which VPN connections on edge are down?"

Compare the first answers with the firewall. The relay can't change anything there: it only reads, and the group
from step 1 refuses changes to the settings.

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer.

## Good to know

- **A port forward that is set to "Pass" lets traffic in without a rule,** so the list of rules doesn't show it.
  Ask for the port forwards too. The relay doesn't read one-to-one NAT, the translation of traffic that goes out,
  and ports that programs open over UPnP.
- **Some rules in the old form are missing.** OPNsense doesn't send those that are switched off, and it can
  leave out one whose schedule was not active when the rules were last loaded. Every answer with rules says so.
- **Rules in the new form are the saved ones,** also with a change that nobody has applied yet. From 26.7.9 on,
  rules in the old form and those of OPNsense itself are as they were when the rules were last loaded.
- When the packet filter is switched off in the settings of OPNsense, the relay doesn't see that.
- A name such as `lan` or `opt1` as a source is the network of that interface, and `lanip` is its address. The
  list of interfaces has these names as `id`.
- **"Review my OPNsense firewall"** looks for rules that are too open, and for rules that never apply because
  another one comes first. [The checks](checks.md) say what each finding means, and what is not looked at.
- Rules in the new form whose interface doesn't exist any more are marked `not_applied`.
- OPNsense counts packets for each rule, but doesn't say when a rule was last used. The numbers can be 5 minutes
  old.
- OPNsense calls an IPsec connection "connected" while it only tries. The relay says `up` only when there is
  a tunnel for traffic. One tunnel is enough for that: others of the same connection can still be missing.
- OPNsense lists IPsec and WireGuard only while the service runs. When there is none, the answer says so.
  An instance of WireGuard is listed on its own when it is down, or when it has no peer.
- Without the right "System: Gateways", `besfort check` and `get_device_status` still give the name and the
  version, and a note names the right.
- For rules of a group of interfaces, OPNsense doesn't say which interfaces are in it. The answer says how many
  such rules there are.
- An OpenVPN client without an address in the VPN is `unknown`: it may only be trying to sign in.
- An alias can come from a web page. The relay shows only the name of that web server, because a password or a
  key can stand anywhere in the rest of the address. When an entry of the alias can be a part of such an
  address, the relay shows none of its web addresses.
- `HTTP 403` names the right that the key needs. If the group has that right, the relay may come from an address that
  **Source Networks** leaves out. Over a VPN it is often another one. OPNsense gives the same answer for both. `HTTP 401` means that the key, the secret or the user is wrong.

## With many rules

Tried with a simulated OPNsense that answers at once, on a desktop processor from 2017 (Intel i7-8700K). Memory is the most
that the relay had in use:

| | 500 rules, 100 aliases | 5,000 rules, 500 aliases | 9,900 rules, 3,000 aliases |
|---|---|---|---|
| list of rules, the rule that decides, or the uses of an alias | less than 0.1 seconds, 30 MB | 0.2 seconds, 60 MB | 0.5 seconds, 95 MB |
| review | 0.1 seconds, 35 MB | 3 seconds, 75 MB | 16 seconds, 150 MB |

- The time of a real OPNsense comes on top. The relay asks it one question after the other, up to seven of them for the rule
  that decides. When each took 5 seconds, that answer took 35 seconds, and the review with 5,000 rules took 29.
- For each question, the relay waits 20 seconds for OPNsense (`timeout_seconds` in the config changes that). A call from an AI
  client may take two minutes in all, and then the relay stops it and says so. `besfort review` has no such limit.
- OPNsense sends at most 9,999 entries of a list, and the rules that it makes itself count too. With more rules than that,
  there is no list of rules, no review, no rule that decides and no uses of an alias, but an error.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
