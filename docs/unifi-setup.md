# UniFi setup: an API key for the relay

**Your relay has to be v0.4.0 or newer.** An older one doesn't start with this in its config. [Update it first](update.md).

The relay reads the UniFi Network application of a console in your own network, from version 10.1 on. It uses the
[API that Ubiquiti describes](https://developer.ui.com/network/v10.1.84/openapi.json).

**Tested with a simulated console only,** made from this description. No real console was read yet, so compare the first
answers with the pages of UniFi.

**The relay only reads.** It sends nothing but GET, and only to these lists: the sites, the devices, the connected
clients, the networks and the WiFi networks, and the version. We don't know whether UniFi refuses every change with the
key of an admin who may only view. So keep the key as safe as a password.

- **The password of a WiFi stays on the console.** It stands only in the details of a single WiFi, and the relay can't
  ask for them.
- **Not through Ubiquiti's cloud.** The relay asks the console directly, and refuses an address that ends in `ui.com`.

## 1. The key

1. Make an admin on the console for the relay alone, with a view-only role, and sign in as this admin.
2. In the Network application, look for the page **Integrations** in the settings, and create an API key there. Where the
   page is depends on the version. [Ubiquiti's guide](https://help.ui.com/hc/en-us/articles/30076656117655) shows it. If this
   admin doesn't get the page, the key has to be from an admin with more rights, and it can then do more than read.
3. Copy the key at once. UniFi may show it only this time.

Make the key on the console itself. The relay isn't made for a key from Ubiquiti's Site Manager on the internet.

## 2. The certificate

Does your browser warn about the certificate of the console? Then the console has probably made it itself. Pin it:

```sh
besfort fingerprint https://192.0.2.1
```

Compare the SHA-256 with the one your browser shows for the page of the console, from a computer you trust. If the
console has a certificate from your own authority, use `ca_file` instead of `pin_sha256`.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. On Linux, run it as your normal user, not as root: for root
it prepares the [service](connect.md). Its example is a FortiGate: if you have none, take the whole `fortigate` part out.
Several kinds of devices stand side by side between the outer `{ }`, with a comma after each part but the last one.

```json
{
  "unifi": [
    {
      "name": "home",
      "url": "https://192.0.2.1",
      "credential": "dpapi:unifi-home",
      "pin_sha256": "..."
    }
  ]
}
```

Store the key on the relay machine, then check:

```sh
besfort secret set dpapi:unifi-home      # Windows
besfort secret set keychain:unifi-home   # macOS
besfort check
```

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
| `HTTP 400`, `404`, `302` or the like | Something else answers at this address, or UniFi Network is older than 10.1. Look at the address and the port in `url`, then at the version |
| `set ca_file or pin_sha256` | Put the fingerprint from step 2 into the config |

## 4. Ask

Connect your AI client as in the [guide for AI clients](claude-desktop.md). Start with these:

- "Which access points and switches are offline, and for which is there newer firmware?"
- "What is connected to the switch in the cellar?"
- "Which WiFi networks need no password, and into which network do they lead?"
- "Review my UniFi network. What should worry me?" (**not in v0.4.0**)

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer. The list
of connected clients can hold the names of people, for example of their phones, with the IP address and the hardware address of each device.
The setting `hide_users_and_public_addresses` is only for a FortiGate, Veeam and Microsoft Entra (not in v0.4.0).

## Good to know

- **Not read:** firewall policies, VPNs, internet lines, vouchers and the details of guests. The devices of guests are in
  the list of connected clients, marked with `guest`. For a computer, the relay knows the switch
  or access point, but not the port.
- A client that is switched off or away is not in the list.
- With several sites, every answer is for all of them, up to 50. Ask for one site by its name to get only this one. The review
  is always for all of them. With more than 50, it looks at the first 50 and says so.
- UniFi sends long lists in parts. The relay reads all of them, or the answer is an error. If a list changes in the
  meantime, the relay reads it once more. If it changes again, the error says so: ask again.
- A kind of device, or of protection for a WiFi, that the relay doesn't know is `not known`. Other words that are new go out as UniFi sends them.
- Two networks with the same name stand there with their VLAN number, such as `Guests (VLAN 20)`. Two switches or access
  points with the same name have their hardware address there, but only in the list of connected clients.
- `HTTP 401` means that the key is wrong or gone. `HTTP 403` means that the admin of the key may not see this.

UniFi is a trademark of Ubiquiti Inc. This project is not affiliated with or endorsed by Ubiquiti.
