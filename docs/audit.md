# Records of AI calls

Besfort can keep one record for every call an AI makes. A record cannot be changed or
removed without it showing, except by someone with
[full rights on the database](#what-it-does-not-protect-against). In this version a
connected AI client finds no tools, so there are no records.

## What a record holds

- who made the call, and with which AI client
- which relay, device and tool
- the arguments, without secrets
- allowed or denied, and why
- whether it worked, and how long it took
- size and SHA-256 of the result, never the result itself

Secrets are taken out of the arguments, the reason and the name of the AI client. They are
found by their name (`password`, `db_pass`, `apiKey`, `psk`) and by their form (`Bearer ...`, a
private key, a password in a web address). In a text, everything after a word like `password`
or `token` is removed, so harmless words can go too. Not recognized: a secret before such a
word, part of a name (`password-x1`), or in a text or field that does not say it is one.
Arguments over 4 KB are not stored; the record says so.

If a record cannot be written, the call gets an error instead of its result.

## See the calls

The page "Audit trail" lists the calls of the last 7 days, newest first. Everyone who is signed
in can read the calls of their own organization. Filter by person, device, tool, decision and
day, or search for a part of a tool or device name. The filters are in the address of the page,
so a link shows the same view. Days and times are in UTC.

A click on a tool opens the call with everything its record holds, and says whether the chain
of your organization checks out. That check can be up to a minute old.

## How a change shows

The records of one organization are numbered and form a chain: each holds the hash of the
one before. The hash is the SHA-256 of the record as canonical JSON (RFC 8785) without its
`hash` field. The relay's audit file uses the same method.

The database refuses to change a record, also for Besfort's own database role. It deletes
records only when they are older than 7 days, oldest first. The number and hash of the last
deleted record stay, so the rest can still be checked. The server does this every hour.

Each organization sees and checks only its own records (Row-Level Security).

## Check the chains

```sh
docker compose exec app /besfort-server audit verify
```

Run this in the folder `deploy`. It prints one line for each organization and names the first broken record. The exit code is
1 if a chain is broken or could not be checked.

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

The check does not notice this. The role that Besfort uses owns the tables, so it has these
rights too: keep its password safe, and give nobody else access to the database.
