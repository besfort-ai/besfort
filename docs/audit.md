# Records of AI calls and changes

Besfort keeps one record for every call an AI makes, and one for some
[changes that people make](#changes-by-people). Only [many refused calls](#many-refused-calls)
share one. A record cannot be changed or
removed without it showing, except by someone with
[full rights on the database](#what-it-does-not-protect-against).

## What a record holds

- who made the call, their role at that moment, and with which connection of an AI client
- which relay and its version, which device and tool, and whether the tool only reads. The relay says
  which device it asked. When it doesn't, and for a refused call or one without an answer, it is the device
  that the AI client named, if the relay has it. Any other name becomes "(unknown device)", also while no
  relay is connected
- the parameters that the tool describes, without secrets
- allowed or denied, and why
- whether it worked, failed or was stopped, and how long it took. When the relay answered with
  an error, the record does not have its text. It names the relay's own audit file as the place to look.
  When the relay refuses many calls in a minute, that file only has their number, and a call that the relay
  could not write down is missing
- size and SHA-256 of the result, never the result itself

A parameter that the tool does not describe is not stored, not even its name. The record says how
many there were. A parameter that the tool marks as secret is not stored either. Neither is one
of another type than the tool describes, or one with a description that Besfort does not
understand completely.

Other secrets are taken out of the parameters, the device, the reason and the name of the AI client.
They are found by their name (`password`, `db_pass`, `apiKey`, `psk`) and by their form (`Bearer ...`, a
private key, a password in a web address). In a text, everything after a word like `password`
or `token` is removed, so harmless words can go too. Not recognized: a secret before such a
word, part of a name (`password-x1`), or in a text or field that does not say it is one.
Parameters over 4 KB are not stored; the record says so.

A review that somebody starts on the page "Devices" is a call too, with the same limits and
the same record. Where the AI client stands, its record says "Besfort in the browser". While all AI
access is paused, it does not run either. The result is only shown and not stored.

The same holds for "Which rule decides?" on the page of a FortiGate. Its record has what was asked: both IP addresses, the port,
the protocol and the interfaces, if somebody named them. An IP address can lead to a person. Everybody in your organization can
read the record until it is deleted after 7 days. The relay's own audit file has the question too.

If a record cannot be written, the call gets an error instead of its result. A call that was
refused, for example because there were too many in a minute, has a record too, or is
[counted in one](#many-refused-calls). Only a request that is over 128 KB, or that Besfort cannot
read, has none. It reaches no relay.

The page of a call that was refused, stopped or failed says who can do what about it. After an error from the
relay, it also says whether the relay can read the device at the moment. Both come from Besfort when you open the
page, and are not part of the record.

### Many refused calls

A client that asks again and again must not fill the audit trail. So at most 20 refused calls of a
person get their own record in one minute. The last of these says that more are only counted. At the
end of the minute one more record, with "(refused calls)" in place of the tool, gives their number.
If it cannot be written, Besfort tries again every minute. When the server stops, it writes the number
at once. If it crashes instead, or cannot reach the database while it stops, the number is lost, and
only the note in the last record stays.

## Changes by people

These changes have a record too: a role, removing a person or letting them in again, signing a person out, removing an
AI client, changing its limits or choosing other devices for it, naming a device, connecting or disconnecting the relay,
accepting a finding of a review or taking that back, and pausing or resuming all AI access. It holds who did it, to
whom or what, and for a role, limits, devices or the name of a device those before and after. Of the note for a device it
only says that there is one. An organization can have 1,000 such names. With more, those that were not changed for the
longest time and whose device is gone make room, without a record.
For a finding the record holds what it is about, such as the numbers of rules, and the reason. Words after "password" or
"token" are taken out of both, because they could be one. Of devices it says how many there are, which were added and
removed, and then the list, if there is room. A record holds 300 characters for this. Of names that don't fit, it says
how many more there are. Connecting an AI client has no record, so the first choice of devices isn't there either. A new
connection of the same person and AI client starts with the limits that were saved last. When only these change and not
those of the connection itself, the record says "when it is connected again". When somebody
[makes an admin on the server](setup.md#no-admin-left), "Command on the server" stands there in place of a person.

The record and the change are saved together. If the record cannot be written, the change does
not happen.

## See the calls and changes

The page "Audit trail" lists the calls and changes of the last 7 days, newest first. Everyone who is signed
in can read those of their own organization. Filter by calls or changes, person, AI client, device, tool,
decision and day, or search for a part of a tool or device name, also of the name that people know. An AI client is found by the
name it had at the time of the call. Two with the same name are shown together. The filters are in the address of the page, so a link shows the same view.
Days and times are those of your browser, and a time shows the exact one in UTC when you point at it. Without JavaScript
they are in UTC, and the page says so. A link with a day names its time zone, so others see the same day.

Below a device stands [the name that people know](setup.md#a-name-people-know), if it has one. It is the name of
today, not of the time of the call, and not a part of the record. The search finds it, and the filter for
devices shows it.

A record about an accepted finding holds the ID of the check, such as FGT-004, and not its name. The list shows the name of the check
with it, if Besfort knows it. This name is not a part of the record.

A click on one opens it with everything its record holds, and says whether the chain
of your organization checks out. That check can be up to a minute old, but it always covers the record that you
opened. A long chain is checked in parts: the page says
how far it is, and goes on while you leave it open. When you open a record in the next ten minutes, only what came since is
checked, and the page says when the check began.

## How a change shows

The records of one organization are numbered and form a chain: each holds the hash of the
one before. The hash is the SHA-256 of the record as canonical JSON (RFC 8785) without its
`hash` field. The relay's audit file uses the same method.

The database refuses to change a record, also for Besfort's own database role. It deletes
records only when they are older than 7 days, oldest first. The number and hash of the last
deleted record stay, so the rest can still be checked. The server does this every hour, but not while
[its clock is wrong](problems.md#the-clock-is-wrong).

Each organization sees and checks only its own records (Row-Level Security).

## Check the chains

```sh
docker compose exec app /besfort-server audit verify
```

Run this in the folder `deploy`. It prints one line for each organization and names the first broken record. The exit code is
1 if a chain is broken or could not be checked. It is 1 too when nobody has signed in yet, because a database that lost
everything looks the same, and when the command finds no tables.

```
6f0c… "Acme": ok, 1204 records
91ab… "Globex": BROKEN at record 57: its content was changed
```

## What it does not protect against

Someone with full rights on the database can switch the protection off. They can then

- remove the newest records and set the end of the chain back,
- remove the oldest records early and note them as cleaned up,
- remove a whole chain,
- change records and calculate every hash after them again.

The check does not notice this. The role that owns the tables has these rights too: keep its password
safe, and give nobody else access to the database. The app works with
[a role of its own](setup-other.md#two-database-roles) that does not have them. It can still add records, so
whoever takes over the app can add false ones. In a setup with only one role, the app has all these
rights.
