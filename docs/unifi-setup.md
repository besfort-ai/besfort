# UniFi setup: an API key for the relay

**Your relay has to be v0.4.0 or newer, and v0.5.0 for the review.** An older one doesn't start with this in its config. [Update it first](update.md). **No relay yet?** Do steps 1 and 2 of [getting started](start.md#1-download) first, then come back here.

The relay reads the UniFi Network application of a console in your own network, from version 10.1 on. It uses the
[API that Ubiquiti describes](https://developer.ui.com/network/v10.1.84/openapi.json).

**Tried with one real console:** UniFi Network 11.1.65 on a Cloud Key Gen2 Plus with two access points, on 27 December 2026. The review ran there too, and
rightly found nothing. The rest was tested only with a simulated console, made from this description: what the review can find, switches, gateways, clients on a cable, guests, WiFis
without a password or with an account for each person, devices that are off, and several sites. There, compare the first answers with the
pages of UniFi.

**The relay only reads.** It sends nothing but GET, and only to these lists: the sites, the devices, the connected
clients, the networks and the WiFi networks, and the version. The relay never tries a change. With a key made as in step 1, one kind of change was tried
by hand, on Network 11.1.65: UniFi refused it with `HTTP 403`. Ubiquiti doesn't describe what such a key may do, so keep it as safe as a password.

- **The relay never asks for the password of a WiFi.** It stands only in the details of a single WiFi, and the relay can't
  ask for them. **But the key itself can read these passwords.** Was it
  stolen? Then switch the admin of the relay off, because a deleted key can go on working. Make a new admin and a new key as in
  step 1, and change the passwords of the WiFis.
- **Not through Ubiquiti's cloud.** The relay asks the console directly, and refuses an address that ends in `ui.com`.

## 1. The key

An admin who may only view can't make a key, and the page for it offers no rights to choose. This way worked with Network 11.1.65:

1. Make an admin for the relay alone, in the settings of the console itself and not in those of the Network application. The page is called **Admins & Users**
   or similar. Take a local one that belongs only to this console, not a Ubiquiti account that looks after several. Give it the role Super Admin until point 5.
2. Open a private window of your browser and sign in there as this admin. So you stay signed in as yourself in the other one.
3. In the Network application, look for the page **Integrations** in the settings, and create an API key there. Where the
   page is depends on the version. [Ubiquiti's guide](https://help.ui.com/hc/en-us/articles/30076656117655) shows it.
4. Copy the key at once. UniFi may show it only this time. On Windows and macOS, store it now on the computer of the relay. This needs no config yet.
   The command asks for the key, on macOS twice, and nothing appears while you paste. On Windows, use the
   [right terminal](fortigate-setup.md#2-rest-api-admin):

   | System | Command |
   |---|---|
   | Windows | `& "C:\Program Files\Besfort\besfort.exe" secret set dpapi:unifi-home` |
   | macOS | `besfort secret set keychain:unifi-home` |

   On Linux, keep the browser window open until you enter the key in step 3.
5. **With your own admin, set this admin back to View Only,** and look whether it says so in the list of admins. Until then the key can change everything.

The key can be gone from the list and still work. To end it for sure, switch the admin of the relay off.

Make the key on the console itself. The relay isn't made for a key from Ubiquiti's Site Manager on the internet.

## 2. The certificate

Does your browser warn about the certificate of the console? Then the console has probably made it itself. Then tell the relay which certificate is the right one, by its
fingerprint. That is called a pin:

```sh
besfort fingerprint https://192.0.2.1
```

If the computer of the relay trusts the certificate, leave `pin_sha256` out. Then nothing breaks when the console gets a new one. Your browser without a warning
is a good sign, when it runs on the same computer. `besfort check` shows whether it works.
With a pin, the relay stops at each new certificate until you put the new pin in.

Compare the SHA-256 with the one your browser shows for the page of the console, from a computer you trust. If the
console has a certificate from your own authority, use `ca_file` instead of `pin_sha256`.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. On Linux, run it as your normal user, not as root: for root
it prepares the [service](connect.md). Its example is a FortiGate: if you have none, take the whole `fortigate` part out,
and skip the next steps that `init` prints.
Several kinds of devices stand side by side between the outer `{ }`, with a comma after each part but the last one.

```json
{
  "unifi": [
    {
      "name": "home",
      "url": "https://192.0.2.1",
      "credential": "dpapi:unifi-home"
    }
  ]
}
```

The example has no `pin_sha256`. Did you pin the certificate in step 2? Then the line with `credential` gets a comma at its end, and one more line comes below it:

```json
      "credential": "dpapi:unifi-home",
      "pin_sha256": "..."
```

`dpapi:` is for Windows. On macOS, write `"credential": "keychain:unifi-home"`. For Linux, see below.

Then check:

```sh
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

`ok` means that the relay can read the sites and the devices of the first one. It doesn't try the clients, the networks and the WiFis. If the key may
not see these, the answer or the review says so.

On Linux, to try it in a terminal: write `"credential": "env:UNIFI_KEY"` into the config. Run this line,
paste the key and press Enter. Nothing appears while you paste. Then run `besfort check` in the same terminal. The relay stores the
key nowhere, so you enter it again in each new terminal.

```sh
read -rs UNIFI_KEY && export UNIFI_KEY
```

Every program that you start from this terminal can read the key too, and while one of them runs, your other programs can as well.
So close the terminal afterwards. Your AI client gets the key only when you start it from there. For a relay that keeps running on Linux
with systemd, `systemd:unifi-home` works as described for the [FortiGate](fortigate-setup.md#2-rest-api-admin). If your company
keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read this one from there.

The relay's computer has to reach the console at the port in the address, 443 if there is none.

| `besfort check` says | What to do |
|---|---|
| `HTTP 401: the key was refused` | Enter the key once more, all of it. If that doesn't help, look on the console whether it is still there, and make a new one |
| `the stored credential must be the API key and nothing else` | A space, a line break or another character that is not part of a key came along. Enter the key once more |
| `HTTP 403` | The admin of the key may not see this. Look at the role of this admin: View Only is enough for the relay |
| `HTTP 400`, `404`, `302` or the like | Something else answers at this address, or UniFi Network is older than 10.1. Look at the address and the port in `url`, then at the version |
| `set ca_file or pin_sha256` | Put the fingerprint from step 2 into the config |

## 4. Ask

Connect your AI client as in the [guide for AI clients](claude-desktop.md). Start with these:

- "Which access points and switches are offline, and for which is there newer firmware?"
- "What is connected to the switch in the cellar?"
- "Which WiFi networks need no password, and into which network do they lead?"
- "Review my UniFi network. What should worry me?"

The review doesn't see the rules of the gateway. So it can't say whether a network for guests is really kept apart.
[What else it doesn't look at](checks.md#what-the-unifi-review-does-not-look-at)

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer. The list
of connected clients can hold the names of people, for example of their phones, with the IP address and the hardware address of each device.
[This setting](#keep-names-and-public-addresses-in-the-company) keeps the names in the company.

### Keep names and public addresses in the company

With `"hide_users_and_public_addresses": true` for this console in the config, the name of each connected client gets a text such as
`user-abc-1` instead (from v0.6.0 on: an older version doesn't start with it). It gets one also when it is the name of a printer, because nobody can tell a thing
from a person by its name. E-mail addresses and public IP addresses in other texts get one, too.

- **A client without a name** has its own IP address or hardware address as its name in UniFi. That one stays, because it stands beside the name anyway.
- **The AI finds a client** by its address, by the switch or access point, or by the whole text that stands for its name. It finds nobody by a real name.
- **These still go out:** the hardware address and the private IP address of each client, and the names of sites, networks, WiFis, switches and
  access points, also when somebody put the name of a person in one.

The FortiGate guide says
[what such a text is and which ones can be missed](fortigate-setup.md#keep-users-and-public-addresses-in-the-company).

## Good to know

- **Not read:** firewall policies, VPNs, internet lines, vouchers and the details of guests. The devices of guests are in
  the list of connected clients, marked with `guest`. For a computer, the relay knows the switch
  or access point, but not the port.
- A client that is switched off or away is not in the list.
- With several sites, every answer is for all of them. Ask for one site by its name to get only this one. With more than 50 sites, every
  answer except the review needs the name of one. The review is always for all of them, or for the first 50, and then it says so.
- Give the admin of the key all sites that the relay should read.
- UniFi sends long lists in parts. The relay reads all of them, or the answer is an error. If a list changes in the
  meantime, the relay reads it once more. If it changes again, the error says so: ask again.
- A kind of device, or of protection for a WiFi, that the relay doesn't know is `not known`. Other words that are new go out as UniFi sends them.
- Two networks with the same name stand there with their VLAN number, such as `Guests (VLAN 20)`. Two switches or access
  points with the same name have their hardware address there, but only in the list of connected clients.
- `HTTP 401` means that the key is wrong or gone. `HTTP 403` means that the admin of the key may not see this.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
