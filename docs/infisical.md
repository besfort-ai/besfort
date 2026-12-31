# Keep the keys in Infisical

If your company runs [Infisical](https://infisical.com), the relay can read the keys of its devices from there. It asks
once at each start, keeps the keys in memory and writes none of them to the disk. It only reads.
It needs Infisical 0.150.0 or newer.

The relay needs one secret of its own to get into Infisical. That one stays on the relay's computer.

If a step doesn't work, please [open an issue](https://github.com/besfort-ai/besfort/issues).

## 1. Store the keys

Make a project only for the relay, for example "Besfort relay". The usual roles in Infisical count for a whole project,
so in a shared one the relay could read everything else too.

Store the key of each FortiGate as a secret of its own in one environment, for example `fortigate-fw1` in "Production".
The value is the key and nothing else. The name may hold letters, digits, dots, dashes and underscores.

## 2. Let the relay read them, and nothing else

1. In the organization, under **Access Control** > **Machine Identities**, create an identity, for example
   `besfort-relay`. Give it the organization role **No Access**.
2. In its settings for **Universal Auth**, set both times for the access token to `300` seconds. That is long enough for
   a start. Without that, it is valid for 30 days.
3. Create a **client secret** there. It is shown once. The **client ID** next to it goes into the config.
4. In the project, under **Access Control** > **Machine Identities**, add the identity with the role **Viewer**.

## 3. Store the client secret on the relay's computer

In the same way as the key of a FortiGate, under a name of its own, for example `infisical`:
[Store the token](fortigate-setup.md#2-rest-api-admin). As a service on Linux, the relay needs a line
`LoadCredentialEncrypted=infisical` in its unit. The lines for the FortiGates' keys are not needed any more.

## 4. Change the config

```json
{
  "infisical": {
    "url": "https://infisical.example.lan",
    "project_id": "PASTE THE PROJECT ID",
    "environment": "prod",
    "client_id": "PASTE THE CLIENT ID",
    "credential": "systemd:infisical",
    "ca_file": "company-ca.pem"
  },
  "fortigate": [
    {
      "name": "fw1",
      "url": "https://192.168.1.99",
      "credential": "infisical:fortigate-fw1",
      "pin_sha256": "PASTE THE FINGERPRINT"
    }
  ]
}
```

| Setting | What it is |
|---|---|
| `url` | The address of Infisical, always with `https://` |
| `project_id` | The ID of the project, from its settings |
| `environment` | The short name of the environment. For "Production" that is `prod`, unless somebody changed it |
| `path` | The folder of the secrets, for example `/network`. Without it, the top folder |
| `client_id` | The client ID of the relay's identity |
| `credential` | Where the client secret is kept on this computer |
| `ca_file` or `pin_sha256` | How the relay knows that it talks to your Infisical. The same as [for a FortiGate](fortigate-setup.md#3-certificate) |

Then check it. In a terminal that is `besfort check`. A client secret that is kept with `systemd:`, as in this example,
can only be read by a service, so there [let systemd start the check](connect.md#linux), with `infisical` for `NAME`.

## Good to know

- **A new key for a device** counts from the next start of the relay.
  [In which order for a FortiGate](fortigate-setup.md#a-new-key)
- **When Infisical is away**, a relay that runs goes on. One that starts says what is wrong. When it can
  reach none of its devices without Infisical, it ends. Otherwise it goes on with the others. Start the
  relay again when Infisical is back, then it gets the keys of the rest. It has no copy of them.
- **A wrong client secret locks the sign-in.** After three wrong tries, without other settings, Infisical refuses the
  right one too for five minutes. A service that starts again by itself gets there quickly. So stop it first, correct
  the client secret, and then wait.
- **The relay reads the secret itself.** It doesn't follow references to other secrets or imports from other folders.
- The relay talks to Infisical directly, never through a proxy.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
