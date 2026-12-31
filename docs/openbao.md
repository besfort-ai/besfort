# Keep the keys in OpenBao

If your company runs [OpenBao](https://openbao.org), the relay can read the keys of its devices from there. It asks
once at each start, keeps the keys in memory and writes none of them to the disk. It only reads.

The relay needs one secret of its own to get into OpenBao. That one stays on the relay's computer.

## 1. Store the keys

The relay reads version 2 of the key/value engine. The key belongs into the field `token`. The first command reads
it without showing it:

```sh
read -rs KEY
printf %s "$KEY" | bao kv put -mount=secret network/fortigate-fw1 token=-
unset KEY
```

## 2. Let the relay read them, and nothing else

A policy that allows only this folder:

```sh
bao policy write besfort-relay - <<'EOF'
path "secret/data/network/*" {
  capabilities = ["read"]
}
EOF
```

A role for the relay. What it gets when it signs in is valid for five minutes, long enough for a start:

```sh
bao auth enable approle
bao write auth/approle/role/besfort-relay token_policies=besfort-relay token_ttl=5m token_max_ttl=5m
bao read auth/approle/role/besfort-relay/role-id
bao write -f auth/approle/role/besfort-relay/secret-id
```

The first command fails when AppRole is on already. That is fine. The last two show the `role_id`, which goes into the
config, and the `secret_id`, which is a secret.

## 3. Store the secret id on the relay's computer

In the same way as the key of a FortiGate, under a name of its own, for example `openbao`:
[Store the token](fortigate-setup.md#2-rest-api-admin). As a service on Linux, the relay needs a line
`LoadCredentialEncrypted=openbao` in its unit. The lines for the FortiGates' keys are not needed any more.

## 4. Change the config

```json
{
  "openbao": {
    "url": "https://bao.example.lan:8200",
    "folder": "network",
    "role_id": "PASTE THE ROLE ID",
    "credential": "systemd:openbao",
    "ca_file": "company-ca.pem"
  },
  "fortigate": [
    {
      "name": "fw1",
      "url": "https://192.168.1.99",
      "credential": "openbao:fortigate-fw1",
      "pin_sha256": "PASTE THE FINGERPRINT"
    }
  ]
}
```

| Setting | What it is |
|---|---|
| `url` | The address of OpenBao, always with `https://` |
| `mount` | Where the key/value engine is. Without it, `secret` |
| `folder` | The part of the path before the name of a secret. Can be left out |
| `namespace` | Only if you use namespaces |
| `role_id` | The role of the relay. Without it, `credential` is a token for OpenBao |
| `credential` | Where the secret id, or that token, is kept on this computer |
| `ca_file` or `pin_sha256` | How the relay knows that it talks to your OpenBao. The same as [for a FortiGate](fortigate-setup.md#3-certificate) |

Then check it. In a terminal that is `besfort check`. A secret id that is kept with `systemd:`, as in this example, can
only be read by a service, so there [let systemd start the check](connect.md#linux), with `openbao` for `NAME`.

## Good to know

- **A new key for a device** counts from the next start of the relay.
  [In which order for a FortiGate](fortigate-setup.md#a-new-key)
- **When OpenBao is away or sealed**, a relay that runs goes on. One that starts says what is wrong. When it
  can reach none of its devices without OpenBao, it ends. Otherwise it goes on with the others. Start the relay again
  when OpenBao is back, then it gets the keys of the rest. It has no copy of them.
- **A wrong secret id locks the role.** After a few wrong tries, five without other settings, OpenBao refuses the
  right one too for 15 minutes. A service that starts again by itself gets there within a minute. So stop it first,
  correct the secret id, and then wait or [unlock the role](https://openbao.org/docs/concepts/user-lockout/).
- **A token instead of a role** has to be valid at every start. The relay doesn't renew it.
- The relay talks to OpenBao directly, never through a proxy.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
