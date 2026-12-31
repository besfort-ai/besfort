# Compare your own FortiGate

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

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
