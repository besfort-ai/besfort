# Any other device with an API

Has a device in your network an API that answers with JSON over HTTPS? Then your AI client can read it through
the relay, also when the relay has no reader for its maker. The AI looks for the way: it names a path from what it knows of the
device's documentation, and the relay asks the device for it.

**The relay doesn't know your device.** Compare the first answers with what the device shows.

**Use this only when nothing else fits.** A [device with a reader of its own](devices.md) belongs in its own part of the config: only there does the relay know
what an answer means and which parts of it are secret. And a device that speaks SNMP is often read better [over SNMP](snmp-device-setup.md).

## 1. A key that can only read

**This is what protects your device.** The relay sends only GET. But on some devices, even a GET changes something: opening
a certain address can restart the device. The relay refuses paths that sound like that, but it can't know all of them.

1. Make a user of its own for the relay on the device, with a role that can only read. Such roles are often called "read only",
   "viewer" or "monitor".
2. Make an API key or token for this user. Has the device no keys? The name and password of this user work, too, when the device takes
   them with each request (HTTP Basic).
3. Can the device limit where a user comes from? Allow only the address of the relay's computer.

**Never take the key of an administrator if the device has a user that can only read.** Has the device no user that can only read? Know the risk: the relay sends only GET and refuses paths that sound like doing something, but it cannot guarantee that a GET on your device changes nothing.

## 2. Config

Store the key on the relay's computer with `besfort secret set keychain:sensor-1` (macOS), `dpapi:sensor-1` (Windows) or
`systemd:sensor-1` (Linux, as root). A [service on Linux](connect.md#linux) also needs a `LoadCredentialEncrypted=sensor-1` line.
Then put the device into the list `api_devices`, with the same name in `credential`:

```json
{
  "api_devices": [
    {
      "name": "sensor-1",
      "url": "https://192.168.1.60",
      "credential": "keychain:sensor-1",
      "pin_sha256": "AA:BB:CC:..."
    }
  ]
}
```

| Setting | What it is for |
|---|---|
| `url` | The address of the device, with its port if it isn't 443. No path after it. It must be [in your own network](#which-addresses-count): the relay refuses an address on the internet |
| `credential` | Where the key is stored |
| `header` | The name of the header that the device wants its key in, for example `X-API-Key`. Without it the key goes out as `Authorization: Bearer` |
| `user` | For a device that wants a name and a password. The stored key is then the password. Not together with `header` |
| `pin_sha256` | The fingerprint of the device's certificate. `besfort fingerprint https://192.168.1.60` shows it. Compare it with the one that the device shows |
| `ca_file` | Your own CA, instead of the fingerprint |
| `timeout_seconds` | How long the relay waits for an answer. 20 without it |

### Which addresses count

These are in your own network for the relay. When `url` has a name, the address behind the name counts.

- Private addresses, such as `192.168.1.60`, `10.0.0.5` or `fd00::5`. Also the relay's own computer, and addresses that only work
  on the same cable or WiFi (`169.254.0.0/16` and `fe80::/10`).
- `100.64.0.0/10`, which is `100.64.0.0` to `100.127.255.255`. Overlay networks such as Tailscale give
  their devices addresses from this range.

**Some internet providers use `100.64.0.0/10` for their own network, too.** The relay can't tell the two apart. So make sure that the address
in the config is the one of your device.

## 3. Check and ask

`besfort check` tries the encrypted connection. It doesn't try the key, because there is no path that every device has.
A relay that is running reads the config only when it starts, so start it again, or the AI client that starts it. Then ask, for example:

- "What is sensor-1, and which version does it have? Look into its API."
- "Which paths of sensor-1 worked so far?"

Do you have the documentation of the device's API? Give the AI the names of the paths. That is quicker and safer than guessing.

## What the relay allows

| Limit | Why |
|---|---|
| Only GET, only to this one address, and no redirect | The key goes nowhere else |
| No path that sounds like doing something (such as `reboot`, `open` or `delete`), none for the whole configuration (such as `/config.json` or `?file=running-config`), no single saved backup entry (such as `/backups/12` or `/backups?id=12`), and no certificate, key or backup file (such as `.pem`, `.key` or `.bak`). Reading names such as `last-reboot-time`, `backup-status`, `password-policy` or `backups` work (in v0.12.0 and older, more paths were refused) | Such a path does something, or hands out a whole configuration or key file |
| 20 new paths that give nothing, then a pause until nobody tried one for a minute | Trying isn't endless. Paths that work don't count |
| One request after the other. When the device is too busy, a pause of at least a minute | Small devices have little power |
| When the device refuses the key, the relay doesn't use it again until it starts again | Some devices lock an account after a few wrong tries |
| Only JSON, at most 1 MB | A page for people isn't an answer |

The relay remembers which paths worked until it stops. Every request is written to the [audit file](tools.md), with its path.

**An answer can hold a password that the relay doesn't recognize.** It removes the values of fields whose names sound like a secret, and
texts in the usual forms of keys, as for every device. Here it also removes a long value that only looks like a key, and writes `[removed by relay: looks like a key]`
in its place. But it doesn't know this device. So look at the first answers yourself.

When the relay recognizes a FortiGate, an OPNsense, a UniFi console or a Veeam backup server by the certificate it comes with,
it still reads the path and adds a note pointing to its own reader (v0.12.0 and older refused it). It can't recognize one that has a certificate of yours.
A device that already stands in the config with its own reader is still refused here. Set these up with [their own guides](devices.md).

## Errors

| Error | What to do |
|---|---|
| `the device refused the key` | Is it the right key, and the right `header`? Repair it, then start the relay again |
| `HTTP 403: the key may not read this path` | The key works, but not for this. That can be right |
| `HTTP 404: the device doesn't know this path` | The AI guessed wrong. Look into the documentation of the device |
| `the answer isn't JSON` | The path shows a page for people, or the device has no API there |
| `the address is on the internet` | Only devices in your own network can be read this way. [These addresses count](#which-addresses-count) |

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
