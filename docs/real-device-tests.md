# Real-device tests

The test suite runs against a mock FortiOS API. These runs check the relay
against a real device as well.

Made for FortiOS 7.4 and tested on 7.4.14. Other versions are untested. For the other kinds of devices, see
[devices and versions](devices.md).

| Date | Model | FortiOS | Relay (commit) | Client | Result |
|---|---|---|---|---|---|
| 27 Dec 2026 | FortiGate-VM | 7.4.14 | v0.5.0 | none, only a script | `find_deciding_rule`: 15 questions, the same rule as the FortiGate each time |
| 25 Dec 2026 | FortiGate-VM | 7.4.14 | 4571d7c | none, only `compare-fortigate` | 1,334 fields from 10 of the 11 tools, none different. `find_object_uses` answered, but was not compared. The device had no address translation |
| 23 Dec 2026, second run | FortiGate-VM | 7.4.14 | f7c4efb | Claude Code 2.1.354 on Linux, through a Besfort server | Pass |
| 23 Dec 2026, first run | FortiGate-VM | 7.4.14 | 72a2143 | Claude Code 2.1.354 on Linux, through a Besfort server | 988 fields, none different. Error texts to fix |
| 21 Dec 2026 | FortiGate-VM | 7.4.14 | not noted | Claude Desktop on macOS | Pass |

The device has a trial license: at most three policies, three interfaces and three routes.

## 27 Dec 2026

Does `find_deciding_rule` name the rule that the FortiGate itself would take? A script asked both the same 15 questions.
The FortiGate has a policy lookup of its own for that. The script named both interfaces to the relay, and to the FortiGate only
the one on which the traffic comes in.

- **Three sets of three policies:** ones that allow and ones that deny, for a few services or one network, one that was off, and
  ones with `any` as the interface. Which policy decides was written down before the run.
- **For all 15 questions,** the list, the relay and the FortiGate said the same. For two of them no policy fits, so the
  FortiGate denies by itself.
- After each set, the script put everything back and compared it with the state before.

Not part of it: address translation, virtual IPs, zones, SD-WAN, IPv6, groups, schedules, users, traffic between other interfaces, and
more than three policies.

## 23 Dec 2026, second run

An earlier state of `compare-fortigate`, see below, read the FortiGate itself and compared it with the relay's answers, field by field.

- **All 9 tools:** 994 fields, none different.
- **The review, with five different sets of policies:** here the relay ran alone, without a server. What
  the review had to find was written down before, and it found exactly that, each time.
  - Every check except FGT-008 was seen to report. That one needs a policy that had traffic once, and then none for 90 days.
  - Policies that a check must not report were not reported. For FGT-007 there was none, because no
    traffic runs through this device.
- **When something is wrong:** a refused token, a token without the right for Network, a
  certificate that is not the pinned one, a connection that breaks off or never answers, and a FortiGate that is switched off.
  Each time the client got no values that were wrong or cut, and a text that says what to check.
- **The relay changed nothing:** the client was asked to switch a policy off and found no tool for it. The
  device was the same before and after. The five sets were put on the device by a separate script with
  a token of its own. At the end everything was as before.

Fixed on that day, between the two runs:

- When a connection broke off, or the FortiGate had blocked the relay's address after a few refused
  tokens, the text gave no advice. Now both texts say what to do. The second run saw the one for the
  broken connection, but not the one for the blocked address.
- The relay used a refused token again for every question and for its own check of the devices, until the
  FortiGate blocked its address. Now it tries a refused token at most once more by itself, after 5 minutes.
- Without the right for Network, a FortiGate 7.4.14 doesn't refuse: it sends wrong values and marks them. The
  relay did not look at that mark. Now it refuses the values, names the missing right, and the
  review lists the checks it could not do.

Not tried on a real device: the text for a blocked address, a tunnel that is up, large rule sets, more than one VDOM, a policy with a
profile group, a policy limited to a directory group, a tag or an internet service, policies with traffic, and other versions than 7.4.14.

## 21 Dec 2026

What was tested on 21 Dec: a read-only API admin and three test policies. All 9 tools
worked. The review found the 5 expected findings: an any-any accept rule (high),
logging off (medium), a shadowed policy (medium) and two policies with no hits
(low). The FortiGate refused write attempts with HTTP 403. A call to an unknown
write tool name was rejected at the MCP protocol level and never reached the
FortiGate. `audit verify` reported the file as intact.

## Compare your own FortiGate

`compare-fortigate` reads your FortiGate itself, asks the relay the same, and says for every
field where the two differ. It uses the relay's config file and only reads.

```sh
go build ./cmd/besfort
go build ./cmd/compare-fortigate
./compare-fortigate -relay ./besfort -config config.json
```

It compares up to three times, because a FortiGate goes on working while it is read. Its exit code says how it ended:

- **0:** in the last look nothing differed or moved, and the FortiGate refused nothing. Whether the review found the
  right things is only checked with `-findings`.
- **1:** something differed in every look.
- **2:** it could not compare, or not everything: the FortiGate refused some values, or each time something else
  differed or moved, so nobody can tell. The text says which. With `-answers` it compares only once, and numbers
  that go on in the meantime, such as sessions, are enough for a 2.

What it prints comes from your FortiGate, so look at it before you put it into an issue.
