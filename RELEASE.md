# v0.11.0

## What you have to do

Nothing, just update. [How to update](https://github.com/besfort-ai/relay/blob/main/docs/update.md)

## Better

- **An error of a device says what to do next.** For FortiGate, OPNsense, UniFi, Veeam, SNMP and devices with an API of their own, the message names the next step: make a new key, give a right, check the address, or update the device. Before, some of them ended with only a number such as `HTTP 405`.
- **A change that the device refused says what you can do about it.** For example, that the key for changes may not do this, and where to give it the right.
- **Nobody knows whether a change arrived?** Then the relay says so clearly, and asks you to look at the device before anybody tries again.
- When OPNsense saves a change and then refuses to put it into use, the relay says exactly that, and tries once to take the change back.
- `besfort search` says for a device without SNMP that the relay can also read it over an API of its own.
- After the day in `app_passkeys_until`, the relay takes no new passkey for the app any more. Such a passkey could not approve anything. The message says what to do.

## For the Besfort server

The relay now tells the server which passkeys of a person count and on which page, and where a new passkey can be made. Server v0.6.0 and older don't ask for it, and work with this relay as before.

## Going back

You can go back to v0.10.0 without a change to your files. For v0.9.2 and older, `page` and `app_passkeys_until` [have to be taken out of `changes.json`](https://github.com/besfort-ai/relay/blob/main/docs/update.md#5-go-back).

## Checked

No package and no action of the build changed since v0.10.0. An update from v0.10.0 and the way back were tried with made-up devices.
