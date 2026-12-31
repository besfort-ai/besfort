# Any other device with SNMP

Printers, storage systems, UPS, servers, access points: most devices in a network can answer over SNMP. The
relay reads the standard tables that they share, whoever made the device.

**General support:** a value can be missing or wrong, so compare the first answers with the device. Every answer says so, and
`besfort check` does, too. A [switch](switch-setup.md) or another
[device with a reader of its own](devices.md) belongs in its own part of the config: the relay reads more there.

You don't know which devices you have? [Search for them](search.md).

## What it reads

| Question | Reads |
|---|---|
| What is it, and for how long has it been running? | name, description, location, uptime, and model, software and serial number when the device tells them |
| Are its network interfaces up? | state, speed, traffic and errors |
| Where is it plugged in? | the neighbors that speak LLDP |
| Is it healthy? | how full disks, volumes and memory are. For a printer its state, its problems, and what is left of toner, ink and paper supplies. For a UPS its battery, its load, and whether it runs on its battery now |

It gives out nothing else. The list of programs that some devices offer stays out of every answer on purpose: it can hold the passwords that a
program was started with. The relay only reads, and its SNMP code can't build a request that sets a value.

## 1. SNMPv3 user on the device

Make a user of its own for the relay in the settings of the device, often under "Network", "SNMP" or "Monitoring". It is the
same as for a switch: the [table of settings](switch-setup.md#1-snmpv3-user-on-the-switch) says what to choose, and how to make
good passwords. In short: read only, sign-in and encryption, SHA-256 and AES-128, two long passwords, and only the address of the
relay's computer.

Has the device only SNMPv2c? Then everybody on the way can read what is sent, also the community. Use it only on a network for management, with a
community of its own that can only read, never with `public`. A device that has only SNMPv1 doesn't work.

## 2. Config

Store the passwords as for a [switch](switch-setup.md#2-config), and put the device into the list `snmp_devices`.
`keychain:` is for macOS. On Windows and Linux, write what the [table there](switch-setup.md#2-config) says. A relay that runs as
a [service on Linux](connect.md#linux) also needs a `LoadCredentialEncrypted` line for each password.


```json
{
  "snmp_devices": [
    {
      "name": "printer-2",
      "address": "192.168.1.40",
      "user": "besfort",
      "auth_credential": "keychain:printer-2-auth",
      "priv_credential": "keychain:printer-2-priv"
    }
  ]
}
```

The settings are the same as for a switch, also [for SHA-1](switch-setup.md#a-switch-that-has-only-sha-1) and
[for SNMPv2c](switch-setup.md#older-switches-snmpv2c).

## 3. Check and ask

`besfort check` asks each device once. The [table for switches](switch-setup.md#3-check) explains its errors.
A relay that is running reads the config only when it starts. So start it again, or the AI client that starts it. Then ask:

- "How full are the disks of nas-1?"
- "Which printer needs toner soon?"
- "How long would the UPS last if the power went out now?"

An answer can have the list `not_offered`. A printer has no battery, so `ups` is in it, and that is fine. When something is
missing that the device surely has, the user may not be allowed to read it, or the device gives it only through additions of its
maker (a vendor MIB). The relay doesn't read those.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
