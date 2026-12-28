# Devices and versions

What the relay reads, and for which versions it is made. Compare important answers with what the device itself shows.

<!-- Made from the code by: make docs -->

## Full support

The relay has questions of its own for each of these, and a review for all but Microsoft Entra ID.

| Device | Made for | Tested with |
|---|---|---|
| [FortiGate](fortigate-setup.md) | FortiOS 7.4 | FortiOS 7.4.14 |
| [Network switch](switch-setup.md) | any brand, with SNMPv3 or with SNMPv2c and the standard tables | MikroTik RouterOS 7.25.3 |
| [Active Directory](active-directory-setup.md) | a domain controller with LDAPS | Windows Server 2025 |
| [OPNsense](opnsense-setup.md) | OPNsense 26.7 | OPNsense 26.7.11 |
| [Veeam](veeam-setup.md) | Veeam Backup & Replication 13.2 | Veeam Backup & Replication 13.2.0.193 |
| [UniFi console](unifi-setup.md) | UniFi Network 10.1, in your own network | UniFi Network 11.1.65 |

And:

- [Microsoft Entra ID](entra-setup.md): Microsoft's global cloud, version 1.0 of Microsoft Graph
- [Microsoft Azure](azure-setup.md): Microsoft's global cloud, Azure Resource Manager

## General support

The relay reads what these tell by themselves, whoever made them. Compare important values with the device.

- [Any other device with SNMP](snmp-device-setup.md): printers, storage systems, UPS, servers and the like, of any brand, with SNMPv3 or with SNMPv2c and the standard tables
- [Any other device with an API](api-device-setup.md): devices in your own network that answer over HTTPS with JSON and take a key that can only read

## Another version

- **FortiGate:** the relay reads it, and says with the answer for which version it is made. A value can be missing or wrong. The same goes for the review of a [backup file](backup-review.md).
- **Network switch:** the relay doesn't look at brand or version. The answer names what a switch gives no data for.
- **Any other device with SNMP:** the relay doesn't look at brand or version. Each answer says "General support. A value can be missing or wrong, so compare important ones with the device."
- **Active Directory:** the relay reads each version in the same way, so compare important answers with the domain controller.
- **OPNsense:** the relay refuses a version before 26.7. From the next line on, such as 27.1, it says with the answer for which version it is made. When it doesn't know a version at all, it reads on, and the answer says that. For every 26.7 it gives no note, so compare important answers there, too.
- **Veeam:** the relay signs in with an application that you create in Veeam. If your Veeam doesn't offer that, the relay can't connect. Every request names the edition of the API that came with 13.2. The relay can't see the version, because Veeam tells it only to its administrators.
- **UniFi console:** the relay refuses a version before 10.1. With a newer one it says nothing. When it doesn't know a version at all, it reads on, and the answer says that. A kind of device or of protection that it doesn't know is `not known`. Other new words go out as UniFi sends them.
- **Any other device with an API:** the relay doesn't look at brand or version. Each answer says "General support. A value can be missing or wrong, so compare important ones with the device. An answer can hold a password that the relay doesn't recognize."
- **Microsoft Entra ID:** when the relay can't read what its app may do, it goes on, and every answer says so.
- **Microsoft Azure:** an answer that the relay can't read is an error, or the part that it can't read is named.

## Which question goes to which device

The names of the tools, with what they read, are on the page of [all tools](tools.md).

| Question | FortiGate | Network switch | Any other device with SNMP | Active Directory | OPNsense | Veeam | UniFi console | Any other device with an API | Microsoft Entra ID | Microsoft Azure |
|---|---|---|---|---|---|---|---|---|---|---|
| Device status | yes | yes | yes | | yes | yes | yes | | yes | yes |
| List interfaces | yes | yes | yes | | yes | | | | | |
| List firewall rules | yes | | | | yes | | | | | yes |
| Which rule decides? | yes | | | | yes | | | | | yes |
| Hit counters of firewall rules | yes | | | | | | | | | |
| List address objects | yes | | | | yes | | | | | |
| List service objects | yes | | | | | | | | | |
| List address translation | yes | | | | yes | | | | | |
| Where is an object used? | yes | | | | yes | | | | | |
| List VPN tunnels | yes | | | | yes | | | | | |
| Explain a VPN tunnel | yes | | | | yes | | | | | |
| Find a hardware address | yes | | | | | | | | | |
| Review a firewall | yes | | | | yes | | | | | yes |
| Kinds of settings | yes | | | | yes | | | | | |
| Read settings | yes | | | | yes | | | | | |
| List ports without a link | | yes | | | | | | | | |
| List ports with errors | | yes | | | | | | | | |
| List VLANs | | yes | | | | | yes | | | |
| List neighbors | | yes | yes | | | | | | | |
| List hardware addresses | | yes | | | | | | | | |
| Find the port of a device | | yes | | | | | | | | |
| Review a switch | | yes | | | | | | | | |
| List ports with power over Ethernet | | yes | | | | | | | | |
| Storage, printer and UPS | | | yes | | | | | | | |
| Active Directory domain and password rules | | | | yes | | | | | | |
| Review an Active Directory domain | | | | yes | | | | | | |
| List Active Directory users | | | | yes | | | | | | |
| List Active Directory groups | | | | yes | | | | | | |
| Members of an Active Directory group | | | | yes | | | | | | |
| Accounts with rights over the domain | | | | yes | | | | | | |
| List Active Directory computers | | | | yes | | | | | | |
| List backup jobs | | | | | | yes | | | | |
| List backup runs | | | | | | yes | | | | |
| List backed up machines | | | | | | yes | | | | |
| Find machines without a backup | | | | | | yes | | | | |
| List backup storage | | | | | | yes | | | | |
| Review backups | | | | | | yes | | | | |
| List network devices | | | | | | | yes | | | |
| List connected clients | | | | | | | yes | | | |
| List WiFi networks | | | | | | | yes | | | |
| Review WiFi and its devices | | | | | | | yes | | | |
| Paths that worked | | | | | | | | yes | | |
| Read one path | | | | | | | | yes | | |
| List Microsoft Entra users | | | | | | | | | yes | |
| List Microsoft Entra groups | | | | | | | | | yes | |
| Members of a Microsoft Entra group | | | | | | | | | yes | |
| List Microsoft Entra admins | | | | | | | | | yes | |
| Review Microsoft Entra admins | | | | | | | | | yes | |
| List public addresses | | | | | | | | | | yes |
