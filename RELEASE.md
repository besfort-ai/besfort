# v0.12.0

## What you have to do

**Update soon** if one of these is true for you:

- **The relay may change an OPNsense,** so one stands in your `changes.json`. Then also give the first key of this OPNsense, the one for reading, one more right: **Firewall: NAT: Source NAT**. Without it, the relay deletes no alias there, and takes back no change that made one. Everything else works without this right. [Where to add it](https://github.com/besfort-ai/besfort/blob/main/docs/opnsense-setup.md#1-the-user-and-the-key)
- **One of these private keys may stand in what the relay reads,** for example in a comment or a description on a FortiGate, an OPNsense or another device:
  - a key of OpenVPN, PuTTY or SSH2, a `PGP SECRET KEY BLOCK`, or a PEM key with a digit in the name of its kind, such as `TSS2 PRIVATE KEY`
  - a PEM or PGP private key whose first line is in small letters
  - a private key of one of these kinds, or any other PEM or PGP private key, whose lines are several entries of a list

  v0.11.0 and older hide these as a whole only in a field that is named like a secret. From any other field, your AI client could get them, and they can still stand in its chats. The update doesn't change that. **So replace each of these keys that may have been in an answer:** treat it as known to others, make a new one, and make sure that the old one no longer works. When you aren't sure, replace it too.

**Everybody else:** nothing, just update. [How to update](https://github.com/besfort-ai/besfort/blob/main/docs/update.md)

Homebrew and Scoop can offer this version later than this page. `besfort --version` shows which one you have.

## Repaired

- **An alias on an OPNsense stays while address translation uses it.** Before the relay deletes an alias, it now also looks at the Source NAT rules, and at the alias in which a rule puts addresses with too many connections ("overload"). It looks when it prepares the change, and again right before it deletes. When something uses the alias, the alias stays, and the relay names what uses it. When the relay can't read all of this, it deletes no alias. For other address translation, OPNsense itself refuses. This was tested with a simulated OPNsense, not with a real one.
- **The relay hides OpenVPN keys in its answers, whatever the field is called.** The same goes for private keys of PuTTY and SSH2, and for more kinds of PEM and PGP keys, also with a first line in small letters. A key is also hidden when its end is missing, or when its lines are several entries of a list. Certificates and public keys stay readable. **A private or preshared WireGuard key looks like a public one,** so the relay hides it only when its name stands in the text or on the field. [What the relay hides, and what not](https://github.com/besfort-ai/besfort/blob/main/docs/threat-model.md#threats-and-controls)

## New

- **Install with Homebrew on macOS and Linux, or with Scoop on Windows.** This is for the program on your own computer, not for a service that runs all the time. [The guide](https://github.com/besfort-ai/besfort/blob/main/docs/homebrew-scoop.md)
- **Devices with an API can have an address in `100.64.0.0/10`.** Overlay networks such as Tailscale use these addresses. Some internet providers use them too, so make sure that the address in your config is the one of your device. [Which addresses count](https://github.com/besfort-ai/besfort/blob/main/docs/api-device-setup.md#which-addresses-count)
- **"Which rule decides?" works for an address from the internet without the name of the interface on which it comes in.** The relay takes the interface of the firewall's own route back to this address, and says so in the answer. On a FortiGate, this works for IPv4. When the route doesn't lead to exactly one interface, the relay lists those that you can name. Traffic can also come in another way than this route. If you know of one, name the interface.

## Better

- **More errors tell your AI assistant what to do next.** When the name of a device is missing or wrong, the error names the devices that work, and a call that works. When changes are off for a device, it says who can allow them, and where that is described.
- **A change is easier to ask for.** Your assistant can name a firewall rule by its name when only one rule on the device has it. The text that you approve still has the number or ID of the rule. This doesn't work for a FortiGate with `hide_users_and_public_addresses`. For a wrong word, the error says which ones the relay takes.
- **When the relay takes back a change on an OPNsense by itself,** an alias that is still in use no longer holds back the other steps. The result says why the alias stays.
- **`besfort approver add` looks at the rights of your files first.** When others on the computer have too many rights on the config, `changes.json` or a folder above them, or when one of these doesn't belong to root, it says so and adds nothing.

## Going back

**Do you have a device in `api_devices` with an address in `100.64.0.0/10`?** v0.11.0 starts with it, but doesn't read it. So before you go back, take this device out of `config.json` and keep a copy for later. Does the relay also reach it at a private address, such as `192.168.1.60`? Then you can write that one into `url` instead.

Otherwise, you can go back to v0.11.0 without a change to your files. The two repairs are then gone: v0.11.0 can show the keys above again, and looks at less before it deletes an alias on an OPNsense.

For v0.9.2 and older, `page` and `app_passkeys_until` [have to be taken out of `changes.json`](https://github.com/besfort-ai/besfort/blob/main/docs/update.md#5-go-back).

## Checked

No package and no action of the build changed since v0.11.0. The workflow that builds a release did: it now also publishes the release, after all tests and a review. We read this change. An update from v0.11.0 and the way back were tried with made-up devices.
