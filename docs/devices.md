# Devices and versions

What the relay reads, and on what it was really tried. "Simulated" means a program of ours that answers
like the device. It can have the same mistake as the relay, so it proves less than a real device.

<!-- Made from the code by: make docs -->

| Device | Made for | Tried on | Not tried |
|---|---|---|---|
| [FortiGate](fortigate-setup.md) | FortiOS 7.4 | FortiOS 7.4.14 on a virtual FortiGate with a trial license, so with at most three policies: [all runs](real-device-tests.md). Large rule sets only simulated | a FortiGate as a device of its own, more than one VDOM, a VPN tunnel that is up, why one is down (only simulated), address translation (the tried one had no such rules), names from its DHCP server (only simulated) |
| [Network switch](switch-setup.md) | any brand, with SNMPv3 or with SNMPv2c and the standard tables | a virtual MikroTik with RouterOS 7.25.3: status, interfaces, hardware addresses and the review. Status, interfaces and neighbors also with the SNMP and LLDP services of a Linux computer. All else only simulated | a switch as a device of its own, any other brand |
| [Active Directory](active-directory-setup.md) | a domain controller with LDAPS | one domain on Windows Server 2025. Large domains only simulated | an older Windows Server, more than one domain controller, Samba |
| [OPNsense](opnsense-setup.md) | OPNsense 26.7 | OPNsense 26.7.11 in a virtual machine, with made-up rules. Checks OPN-001 to OPN-005 of the review in 27 cases: it named what it had to, or said that it can't judge it | a firewall in real use, a VPN that works, OPN-006 and OPN-007 of the review (only simulated), two firewalls that stand in for each other |
| [Veeam](veeam-setup.md) | Veeam Backup & Replication 13.2 | a test server of our own with Veeam Backup & Replication 13.2.0.193, only reading | a server in real use, virtual machines on VMware or Hyper-V, a malware mark, an old copy, a backup that fails again and again, and Veeam Essentials |
| [UniFi console](unifi-setup.md) | UniFi Network 10.1, in your own network | UniFi Network 11.1.65 on a Cloud Key Gen2 Plus with two access points: the lists, and the review, which had nothing to find there. Its findings only on a simulated console, made from Ubiquiti's description of 10.1.84 | switches, gateways, clients on a cable and guests, open WiFis, WiFis with an account for each person, devices that are off, several sites |
| [Microsoft Entra ID](entra-setup.md) | Microsoft's global cloud, version 1.0 of Microsoft Graph | a simulated directory only, made from Microsoft's public guide | any real directory |
| [Microsoft Azure](azure-setup.md) | Microsoft's global cloud, Azure Resource Manager | simulated subscriptions only, made from Microsoft's public guide | any real subscription |

## Another version than the tried ones

- **FortiGate:** the relay reads it, and says with the answer that it was not tested with this version. Values can be missing or wrong. The same goes for the review of a [backup file](backup-review.md).
- **Network switch:** the relay doesn't look at brand or version. The answer names what a switch gives no data for.
- **Active Directory:** the relay reads it and doesn't say that the version is untested.
- **OPNsense:** the relay refuses a version before 26.7. From the next line on, such as 27.1, it says with the answer that the version is untested. With another 26.7 than the tried one it says nothing.
- **Veeam:** it needs a paid license of Veeam, because the free Community Edition doesn't let you make the application that the relay signs in with. Every request names the edition of the API that came with 13.2. What an older server answers to it, nobody has tried. The relay can't see the version, because Veeam tells it only to its administrators.
- **UniFi console:** the relay refuses a version before 10.1. With a newer one it says nothing, and a kind of device or of protection that it doesn't know is `not known`. Other new words go out as UniFi sends them.
- **Microsoft Entra ID:** there is only one version, and Microsoft can change it on any day. When the relay can no longer read what its app may do, it goes on, and every answer says so.
- **Microsoft Azure:** there is only one version, and the relay asks for the form of the answers that it was made for. An answer in another form is an error, or the part that the relay can't read is named.

## Which question goes to which device

The names of the tools, with what they read, are on the page of [all tools](tools.md).

| Question | FortiGate | Network switch | Active Directory | OPNsense | Veeam | UniFi console | Microsoft Entra ID | Microsoft Azure |
|---|---|---|---|---|---|---|---|---|
| Device status | yes | yes | | yes | yes | yes | yes | yes |
| List interfaces | yes | yes | | yes | | | | |
| List firewall rules | yes | | | yes | | | | yes |
| Which rule decides? | yes | | | yes | | | | |
| Hit counters of firewall rules | yes | | | | | | | |
| List address objects | yes | | | yes | | | | |
| List service objects | yes | | | | | | | |
| List address translation | yes | | | yes | | | | |
| Where is an object used? | yes | | | yes | | | | |
| List VPN tunnels | yes | | | yes | | | | |
| Explain a VPN tunnel | yes | | | yes | | | | |
| Find a hardware address | yes | | | | | | | |
| Review a firewall | yes | | | yes | | | | yes |
| List ports without a link | | yes | | | | | | |
| List ports with errors | | yes | | | | | | |
| List VLANs | | yes | | | | yes | | |
| List neighbors | | yes | | | | | | |
| List hardware addresses | | yes | | | | | | |
| Find the port of a device | | yes | | | | | | |
| Review a switch | | yes | | | | | | |
| List ports with power over Ethernet | | yes | | | | | | |
| Active Directory domain and password rules | | | yes | | | | | |
| Review an Active Directory domain | | | yes | | | | | |
| List Active Directory users | | | yes | | | | | |
| List Active Directory groups | | | yes | | | | | |
| Members of an Active Directory group | | | yes | | | | | |
| Accounts with rights over the domain | | | yes | | | | | |
| List Active Directory computers | | | yes | | | | | |
| List backup jobs | | | | | yes | | | |
| List backup runs | | | | | yes | | | |
| List backed up machines | | | | | yes | | | |
| Find machines without a backup | | | | | yes | | | |
| List backup storage | | | | | yes | | | |
| Review backups | | | | | yes | | | |
| List network devices | | | | | | yes | | |
| List connected clients | | | | | | yes | | |
| List WiFi networks | | | | | | yes | | |
| Review WiFi and its devices | | | | | | yes | | |
| List Microsoft Entra users | | | | | | | yes | |
| List Microsoft Entra groups | | | | | | | yes | |
| Members of a Microsoft Entra group | | | | | | | yes | |
| List Microsoft Entra admins | | | | | | | yes | |
| List public addresses | | | | | | | | yes |
