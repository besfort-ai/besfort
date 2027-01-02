# v0.13.0

## What you have to do

- **You installed the relay with Homebrew or Scoop from `github.com/besfort-ai/relay`?** The repository is now `github.com/besfort-ai/besfort`, and the old address no longer works. So you get no update from there. Take the program away, and install it from the new address, as [the guide](https://github.com/besfort-ai/besfort/blob/main/docs/homebrew-scoop.md) shows. Your config, your keys and the record of calls stay.
  - Homebrew: `brew uninstall --force besfort`, then `brew untap besfort-ai/relay`
  - Scoop: `scoop uninstall besfort`, then `scoop bucket rm besfort`
- **You use `go install`, or Go code of your own that imports packages of the relay?** The module is now `github.com/besfort-ai/besfort`. The command is `go install github.com/besfort-ai/besfort/cmd/besfort@v0.13.0`. Go doesn't take v0.12.0 and older under the new name.
- **You have a `changes.json`?** When one of these is true, changes are off for all devices after the update, and the relay goes on reading. Its log and `besfort approve` say what is wrong. Repair it, then restart the relay.
  - The same passkey stands there under two people. Take out the wrong one.
  - The key for reading or the key for changes of a device in this file has fewer than 8 characters, or is one character repeated. The same goes for the secret with which the relay signs in to OpenBao or Infisical. Take a longer one.
  - `only_at_the_relay`, `app_passkeys_until` or the `page` of a passkey has the value `null`. Write a real value, or take the line out.
- **A script of yours starts `besfort review`?** Without `--device` and with more than one device in the config, it now writes one report about every device that has a review, also with `--json`. That is another format than for one device. For one device, write `besfort review --device NAME`. A word without an option in front, as in `besfort review fw1`, is now an error.
- **A program of yours reads `change_status` without a number?** Finished changes stand there in short now, without `text` and `prepared_at`, except those that ended as `different`. When not all changes fit into one answer, `text` can be missing for the others too, and `waiting_left_out` says how many of those that wait are not in the list. Ask with the number of a change to get both, and with a device to list only its changes.

**Everybody else:** nothing, just update. [How to update](https://github.com/besfort-ai/besfort/blob/main/docs/update.md)

Homebrew and Scoop can offer this version later than this page. `besfort --version` shows which one you have.

## Repaired

- **The relay looks for shorter keys of its own.** It takes the keys that it uses out of every answer, error and line of the record. v0.12.0 and older did that only for keys with at least 16 letters and digits. Now 8 characters are enough, when they are not one character repeated. `besfort check` says how many keys are too short for that.
- **The relay recognizes more hidden ways to write a secret:** letters with extra marks on them, more letters that look like ours, and its own keys in UTF-16. It also takes secrets out of tables that come as `columns` and `rows`, and out of pairs of `attribute` and `current_value`. It still can't find every secret. [What it hides, and what not](https://github.com/besfort-ai/besfort/blob/main/docs/threat-model.md#threats-and-controls)
- **One passkey counts for one person only.** `besfort approver add` refuses a passkey that another person in `changes.json` has already.
- **The part that changes an OPNsense sends only over HTTPS, and only to the address in your config.** It now checks this again right before each request, as the part that reads does.

## New

Changes are still off until an administrator turns them on, and a person approves each one. What is new about changes was tested with simulated firewalls, not with real ones.

- **Turn changes on with one command.** `besfort changes on` asks which FortiGate and what may be changed there, takes the second key and looks at its rights. Then it shows what it would write, and asks. `besfort changes off` turns changes off, also for an OPNsense. Both are for root on Linux, at the relay's own computer. For an OPNsense, you still turn changes on by hand. [How it works](https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md#turn-it-on)
- **Two people can have to sign a change.** This is off by default. With `"signatures": 2` in `changes.json`, a change starts only after the one who asked and another person signed it with their passkeys. They have 10 days. Taking a change back needs both, too. An administrator at the relay's own computer can still approve alone. [Let two people sign](https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md#let-two-people-sign)
- **Change other settings of a FortiGate,** such as a route or the time servers: edit a page, or add, edit, delete or move an entry of a table. **This is off by default, and nobody has tried it on a real FortiGate.** Each preview says so. It needs `"any_setting": true` for this FortiGate in `changes.json`, and a second key with the rights for it. The relay always refuses passwords and keys, accounts and rights, high availability, certificates, firmware, commands, IPsec tunnels, and who reaches the FortiGate itself. It also refuses every such change while `hide_users_and_public_addresses` is on. Some of these changes can cut the relay off. The preview warns, and the relay doesn't take such a change back by itself. [Read this first](https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md#change-any-other-setting)
- **A finding can bring the change that repairs it.** Where changes are on, some findings of the firewall review have the exact change, such as logging for a rule that logs nothing. When only a person can know what is right, the finding has a question. Nothing happens by itself. [Which findings](https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md#4-ask)
- **More changes on an OPNsense.** A new rule takes any interface that `list_interfaces` shows with an `id`, also one that no other rule uses yet. And the relay can change where an alias gets its list from: web addresses, countries or network numbers. Nobody sees in the preview what is in such a list, and it can change later without an approval.
- **"Which rule decides?" works for ping,** on a FortiGate and an OPNsense. Ask with `icmp` and without a port.
- **A container image comes with this release:** `ghcr.io/besfort-ai/besfort:v0.13.0`, for Linux on Intel and ARM. It can be there some minutes after this page. [How to get it](https://github.com/besfort-ai/besfort/blob/main/docs/container.md#1-get-the-image)
- **Look at the tools without a device.** `besfort mcp --catalog` lists the tools that read. It needs no config and no key. The `Dockerfile` at the top of the repository builds an image that does the same. [More](https://github.com/besfort-ai/besfort/blob/main/docs/container.md#only-look-at-the-tools)
- **`BESFORT_CONFIG` names the config file,** for every command. `--config` counts before it.
- **For people who build on the relay:** `cmd/besfort-wasm` does the review of a FortiGate backup file inside a web page. You build it yourself: it is not among the files of this release. [How](https://github.com/besfort-ai/besfort/blob/main/docs/backup-review.md#in-a-web-page) And `besfort approver check` says whether a passkey signed a text.

## Better

- **Each review begins with a short summary:** how many findings there are, the most severe ones, and first of all whether something could not be checked. For a FortiGate, it also says how many checks didn't run completely.
- **The FortiGate review finds the way to the internet without the role WAN.** When no interface has this role and SD-WAN has no member, the interface of the default route counts. The report says that this is inferred. So you can get findings that you didn't see before. A backup file doesn't show this route, so nothing changes there.
- **`besfort review` covers every device** that has a review, when you name none. Names of devices in this report are checked for keys, too.
- **More calls for teams.** The relay takes 300 calls a minute in all, and 60 for each person and each device. It was 60 in all. With more than 10 devices, it is more. Did you set `calls_per_minute`? Then your number still counts for all together. [More about the limits](https://github.com/besfort-ai/besfort/blob/main/docs/fortigate-setup.md#several-fortigates)
- **Larger networks.** One answer about a UniFi console has up to 500 sites, not 50. Up to 100 changes can wait for each person, not 20. When a device has no call left, `list_end_dates` names it and still answers for the others.
- **A running relay looks at `changes.json` before each change,** when changes were on at its start. A device that you take out is off at once. A passkey from `besfort approver add` counts without a restart. A new device, another key or other settings still need one.
- **`besfort approve` asks for a new random code each time,** and ignores what was typed before the question. When the relay can't read its file `server.json`, changes are off.
- **The relay offers to take a change back only when it can,** as far as it knows without asking the device. Otherwise your assistant and `besfort approve` say why not. After a rule was deleted to repair a finding, the relay now says that the finding is gone.
- **Your assistant can read more paths of devices with an API,** such as `last-reboot-time` or `backup-status`. Paths that sound like doing something, whole configurations, and files with keys stay refused. When the relay knows from the certificate that it has a reader of its own for this kind of device, it now reads the path and says so. Before, it refused.
- **`read_settings` shows a list also when the firewall sends only a part of it,** and says so first. This is for a FortiGate and an OPNsense.
- **`list_devices` says what each device is,** such as a firewall, a switch or a directory.
- **`besfort connect` shows a command that works** to start the relay when systemd keeps its key.
- **Paths such as `\\server\share` are readable in review reports,** also in a terminal.
- **Guides and repository.** The guide for VS Code names the right file and settings. The guides for FortiGate, OPNsense, UniFi and Veeam say what the key needs, and link to the guides of the makers for the clicks. The README is new and shorter. The repository has a `server.json`, which describes the relay for the MCP Registry. After each release, a workflow now prepares the update for Homebrew and Scoop.

## Going back

**Do you have `signatures` or `any_setting` in `changes.json`?** v0.12.0 doesn't know them. With one of them, it changes nothing and goes on reading. To make changes there, take the line out and restart the relay. Without `signatures`, one person is enough for a change. So take it out only when you want that.

Otherwise, you can go back to v0.12.0 without a change to your files. Put only the record of calls aside, [as the guide says](https://github.com/besfort-ai/besfort/blob/main/docs/update.md#5-go-back). What is repaired above is then gone. And v0.12.0 reads `changes.json` only at its start, so restart it after each change of this file. There is no container image of v0.12.0. You can [build one](https://github.com/besfort-ai/besfort/blob/main/docs/container.md#1-get-the-image).

For v0.9.2 and older, [more has to be taken out of `changes.json`](https://github.com/besfort-ai/besfort/blob/main/docs/update.md#5-go-back).

## Checked

**Where the files come from:** `gh attestation verify`, as in the [start guide](https://github.com/besfort-ai/besfort/blob/main/docs/start.md#1-download), fails for the files of v0.12.0, because they have no proof of origin. The files of v0.13.0 have it. For v0.12.0, compare the SHA-256 with `SHA256SUMS`.

Two packages in the program changed since v0.12.0. `golang.org/x/text` v0.45.0 is new, and the relay uses it to recognize letters that look alike. `golang.org/x/sync` went from v0.20.0 to v0.25.0. We read what changed in the source of `sync`. For `text`, we compared the parts that the program uses with the copy that Go itself has, and read where the code differs. `golang.org/x/tools` has a new version in `go.sum`, but is not in the program.

No action of the build has another version. We read what changed in the workflows: after a release, they now also make the container image and prepare the update for Homebrew and Scoop. A new one is for the MCP Registry. It makes no file of the release. The tests now also try, as root, what another user of the relay's computer can do. An update from v0.12.0 and the way back were tried on Linux with made-up devices. The tests with the race detector ran on Linux, on the code before its last two changes. They found no race. One test of a large OPNsense alias was slower than its time limit there, and the limit is longer now.
