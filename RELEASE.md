# v0.10.0

## What you have to do

**The relay only reads, and there is no `changes.json`?** Nothing, just update.

**The relay may change rules?** Look at these three before you update:

- **Two different keys for each FortiGate.** If the same key is stored under two names, one for reading and one for changes, changes are off on all devices until this FortiGate has a second key. The relay goes on reading, and its log names the FortiGate. [Make a second key](https://github.com/besfort-ai/relay/blob/main/docs/change-rules.md#1-make-a-second-key)
- **The key for reading reads everything now, also for a change.** If its profile may not read all that a change needs, the relay prepares nothing and says which right is missing.
- **Nothing behind the last bracket of `changes.json`.** Older versions ignored text there. Now changes are off until you take it out.

[How to update](https://github.com/besfort-ai/relay/blob/main/docs/update.md)

## New

- **The list of devices says when SNMP isn't encrypted.** Switches and other devices that are read over SNMP v2c have a note there.

## Better

- `besfort approver add` replaces the older passkeys of the same person. It asks first, and `yes` keeps them.
- When the relay can't understand `changes.json`, for example because a comma is missing, changes are off and the relay goes on reading. The log says what is wrong. Before, the relay didn't start.
- The relay prepares and sends no change when the FortiGate marks an answer as limited by the rights of the key.
- The relay finds its own keys in a text also when they are written in wide letters or in many letters that look like ours, and removes the text.
- A device that answers only SNMP v1 gets a clear message. Before, it said that the device did not answer in time.

## Going back

`changes.json` can have two new settings, `page` and `app_passkeys_until`. v0.9.2 and older don't start with them. [Take them out first](https://github.com/besfort-ai/relay/blob/main/docs/update.md#5-go-back).

## Checked

No package and no action of the build changed since v0.9.2. An update from v0.9.2 and the way back were tried with made-up devices.
