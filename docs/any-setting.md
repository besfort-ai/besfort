# Read any setting of a firewall

For rules, addresses, address translation and VPN tunnels, the relay has [tools of their own](tools.md). For everything else in a
FortiGate or an OPNsense there are two general ones. Ask your AI client, for example:

- "Which DNS servers does the firewall in the office use?"
- "Show me the DHCP ranges and the reserved addresses."
- "Which jobs run on the OPNsense by themselves, and when?"
- "Where do both firewalls send their logs?"

| Tool | What it gives |
|---|---|
| `list_settings` | The kinds of settings, with the names that the firewall itself uses, such as `system/ntp` or `kea/dhcpv4/subnet4` |
| `read_settings` | The entries of one kind with the firewall's own fields. With `describe`: which fields there are. A FortiGate also says what they mean |

Both only read. The answers have the words of the firewall, not ours. Fields of a FortiGate that have their default value are left out and counted. Ask for them if you want to
see them.

**Not in v0.12.0 and older:** on a FortiGate, the relay can also [change such a setting, and add, delete or move an entry](change-rules.md#change-any-other-setting), after you
approved it. This is off until you switch it on.

**Not in v0.12.0 and older:** when the firewall sends only part of a list (for example because the key may not see every entry),
`read_settings` still returns the entries that arrived and puts a `note` at the top saying how many came out of how many.
Security checks and the other tools still refuse a cut list.

## What the relay leaves out

- **Passwords and keys that the relay recognizes.** In their place stands "(secret, not shown)". That also happens to a value whose name only sounds like a secret.
- **Long text and text of several lines,** such as scripts, because a password can stand in it.
- **Fields that the relay doesn't know.** `not_described` has their names, so you can look on the firewall.
- **On a FortiGate with `hide_users_and_public_addresses`:** the tables of users, administrators, sign-in and SSL VPN. In other tables,
  users and groups, comments, sign-in names and e-mail addresses that the relay recognizes.

The relay doesn't recognize every password. Write none into comments and names.

## Rights

**FortiGate:** the profile from [the setup](fortigate-setup.md#1-admin-profile) is enough for `firewall`, `router`, `system` and `vpn`. **More is your choice:**
the other tools don't need it, and whoever has the key of the relay can then read more. Set to Read only the areas that you want to ask about:

| Area | For |
|---|---|
| Security Profile | antivirus, web filter, IPS, application control |
| User & Device | users, groups, LDAP and RADIUS servers |
| WiFi & Switch | access points, WiFi networks, FortiSwitch |
| Log & Report | where logs go |

**OPNsense:** a missing right is named in the answer, for example "System: Settings: Cron". To ask about that, add it to [the group of the relay](opnsense-setup.md#1-the-user-and-the-key). The other tools don't need it.
Such a right can also allow changes with this key. Keep "System: Deny config write" in the group, and keep the key as safe as a password.

### Rights that also open keys and passwords

**Leave these out, unless you want to ask about exactly that part.** With one of them, whoever has the API key of the relay can read private keys or passwords from the OPNsense.
The relay doesn't show the ones it recognizes.

| Right | To ask about |
|---|---|
| "Interfaces: Virtual IPs: Settings" | virtual addresses |
| "Interfaces: Wireless edit" | WiFi interfaces |
| "Services: DHCP: Kea(v4)" and "Services: DHCP: Kea(v6)" | DHCP ranges and reserved addresses |
| "Services: Monit" | monitoring by the OPNsense itself |
| "System: Access: Management" | users and groups |
| "System: High Availability" | the second firewall of a pair |
| "System: Trust: Authorities" and "System: Trust: Certificates" | certificates |
| "VPN: IPsec: Edit Pre-Shared Keys" and "VPN: IPsec: Key Pairs" | keys of IPsec tunnels |
| "VPN: OpenVPN: Instances" | OpenVPN |
| "VPN: WireGuard: Configuration" | WireGuard |

## What it can't read

- Settings of OPNsense plugins, and pages of OPNsense that have no API.
- Logs, files and a whole configuration at once.
- A FortiGate from [a backup file](backup-review.md).

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
