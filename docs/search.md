# Which devices are in my network?

**Not in v0.8.2 and older.**

`besfort search` helps you to find what the relay can read. You start it yourself, on the relay's computer. It is no tool for the AI, and
a Besfort server can't start it.

## Ask your switches first

```
besfort search
```

On Linux with the service, run both searches on this page like the check in [step 2 of the guide](connect.md#linux), with `search` in place of `check`, so
that it can read the passwords of your switches.

Each switch in the config, and each [other device with SNMP](snmp-device-setup.md), says who is connected to it. This asks only
devices that you already gave to the relay.

## Then a range

```
besfort search 192.168.1.0/24
```

**Before you start:** a search can set off security alarms, so tell whoever watches them. Leave out networks with machines or
medical devices: some of them stop when somebody asks them something. The relay says this too, and starts only after you type `yes`.

- The range has to be private: inside `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`, and at most 4,096 addresses.
- It asks about 20 addresses a second. For each one it looks at the ports 443, 8443 and 22, and at SNMP (161).
- It reads only what a device says by itself: its certificate, the first line of SSH, and the id of SNMPv3, which holds a number
  for the maker. It opens no web page, signs in nowhere, and tries no password and no community, not even `public`.
- The list goes to your screen and nowhere else.

## What the list says

| Word | Meaning | Next |
|---|---|---|
| Full support | The relay has questions and checks of its own for this kind. The page of [devices and versions](devices.md) has the versions | Its guide |
| General support | It answers over SNMP, so the relay can read it. A value can be missing or wrong, so compare important ones with the device | The guide for a [switch](switch-setup.md) or for [another device](snmp-device-setup.md) |
| Not recognized | Something answers, but doesn't say what it is | Look which device it is, and whether it can speak SNMP or has [an API](api-device-setup.md) |

A device can say anything about itself, and anybody can give a device another certificate. So the list is a hint: look at the
device before you give the relay a key for it. A device that is off, or that answers only some computers, is missing. A Veeam
server and a domain controller aren't recognized.
