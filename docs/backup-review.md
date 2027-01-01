# Review a FortiGate from its backup file

You don't need a key, a connection to the FortiGate or an AI for this. Save a
backup, run one command on your own computer, and read what to fix first.

## 1. Save the backup

Export a configuration backup from your FortiGate with these requirements:

- **File format:** FortiOS (`.conf`), not YAML.
- **Encryption:** off. The relay can't read an encrypted file.
- **Password mask:** switch it on if your FortiGate offers it. The passwords are not needed for the review.
- **Scope (with VDOMs):** choose one VDOM.

See [Fortinet's configuration backups guide](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/702257/configuration-backups) for how to create the backup file.

## 2. Run the review

```bash
besfort review --backup backup.conf
```

Add `--json` for a script. The exit code is 0 when there is a report, and 3
when the file could not be read completely. Then there is no report at all, and
the text says why.

The report begins with [what is open to the internet](tools.md#what-is-open-to-the-internet). Look at these machines first, above all at old ones.

## 3. Look at the admins

The report has a list of the accounts that can sign in to the FortiGate: admins, those who come through single
sign-on, and the keys for programs. For each it says:

- the profile, and whether that is `super_admin`, which has all rights
- whether the FortiGate checks a password, a certificate or asks another system, and whether a password that is
  set on the FortiGate or an SSH key is a further way in. With an SSH key it asks for nothing else
- whether it asks for a second factor
- from how many networks the account may sign in, for IPv4 and IPv6. "No limit" means that none is set. FortiOS
  has separate settings for the two, so most accounts have no limit for IPv6. So look at
  both

The list has only the accounts that exist already. A FortiGate can get further ones:

- **With single sign-on,** when somebody signs in for the first time. The report says when single sign-on is on.
- **From FortiGate Cloud,** when somebody opens the FortiGate from that portal. Fortinet's
  [guide](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/106474) says that it then creates
  an admin. A backup doesn't say whether somebody can do that, so the list always has this reminder.

Only you know who still needs an account, so this list has no findings and no severity. It has names of
people in it, also with `--json`. Think of that before you pass the report on.

An AI client never gets this list. It is only in the review of a backup file: a FortiGate
[doesn't show all its admins](fortigate-setup.md#what-the-relay-doesnt-see-the-admins) to the relay's key.

Of each account the relay takes these things from the file and no others: no password, no key, no e-mail
address and no phone number. Of a password or an SSH key it only notes that there is one. Not all damage can be
seen: when a piece of the file is missing, an account or one of its ways to sign in can be missing in the list too, and
so can the sentence that single sign-on is on. The name of an account can hold a part of another value. The backup of a
single VDOM has no list, because the admins belong to the whole FortiGate. The report then says so.

## 4. Compare two backups

What is different between the backup from Monday and the one from Friday? Save both as in step 1, and run:

```bash
besfort compare monday.conf friday.conf
```

It names the rules, addresses, interfaces, VPNs and admins that were added, removed or changed, with the old and the new
value. For rules it also says which ones moved, because their order decides. In every other part it only says that the
order is another one.

- **It doesn't know who changed something, or when.** What was changed and changed back isn't there.
- **It can't tell whether a password or a key is another one.** A FortiGate writes them
  [differently in each backup](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Constant-changing-of-password-and-encrypted/ta-p/258874),
  also when nobody changed them. The end of the report says how many settings that are. When only
  one of the files has a password at a place, the report names it as changed.
- **A setting that the relay doesn't know**, or a value in a form that it doesn't know, is named without its value,
  because that could be a secret. When only one of the files has a setting whose name the relay doesn't know, the report
  gives its line and not its name. Of parts such as the users, it only counts the entries, and names the lines in the
  newer file.
- **Of the first lines, those with `#`, it compares only** the model, the version, the build, the operation mode and the
  VDOM.
- **It doesn't judge.** Whether a change is right, only you know.

Files with many thousands of differences can take some minutes. Ctrl+C ends it.

The report has names and addresses of your network, those of admins, and the comments that people wrote in rules and
objects. If somebody wrote a password into a comment, it can stand in the report, so read it before you pass it on. The
exit code is 0 when there is a report, also with differences, and 3 when a file could not be opened or read completely.

## 5. Delete the files

A backup holds passwords, keys and a picture of your whole network. Delete it when you are done, also from the downloads folder.

## What the relay does with the file

It reads the file and nothing more. It doesn't copy it, send it or write about
it in the audit file. It takes only the parts that the review needs: policies,
addresses, interfaces, zones, SD-WAN, services and schedules, the accounts described above, and the host name. From a
setting of a policy it doesn't know, it takes the name and not the value.

Such a setting can limit the policy, so the review says that it can't judge how open the policy is. That holds for
`disable` and `0` too, and for a setting that the file takes back with `unset`: a backup file leaves out what has its
default, so somebody changed it. A connected FortiGate also sends what
nobody changed, so there `disable` and `0` count as not set.

When a line has more values than its setting can have, or two settings in one, the file is damaged. That counts for
the parts that the relay reads. The same goes for a name without quotes or over several lines, and for an account that
has a setting twice or a switch that is neither on nor off. Then there is no report, and the text names the line.

The relay reads up to 32 MB, 20,000 policies, interfaces or other entries of one kind,
5,000 names in one line and 500,000 names in all lists together. No name or value may be longer than 4,096 bytes. With more
than that there is no report, and the text says which limit it was. Only for addresses
the review goes on without them, and says so if a policy needs them: it reads up to 50,000 objects
or groups of a kind, and 500,000 names in the groups. A review of
20,000 policies can take minutes. Ctrl-C stops it within seconds.

## In a web page

**Not in v0.12.0.** `cmd/besfort-wasm` runs the same checks as WebAssembly, for a page that does the review in the
browser. Build it, and take the file that loads it from the same Go installation:

```bash
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o besfort-check.wasm ./cmd/besfort-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" .
```

Once it runs, `besfortCheckBackup(confText, filename)` returns JSON with `ok`, `firmware`, `policies_reviewed`,
`policies_enabled`, `counts`, `findings`, `not_checked` and `version_note`. Two of them can be missing:
`policies_enabled` when the number isn't known, and `version_note` when there is nothing to say about the version. When
there is no report, the JSON has only `ok` and `error`.

It has less than the report of `besfort review --backup`. These parts are left out:

- the list of what is open to the internet, which step 2 tells you to look at first
- the list of admins
- the host name, the summary, the notes and the explanation of each check

So a page should tell its readers to run the command for the whole report. The function connects to nothing, so it also
works without a network. What the page does with the file and the result is up to the page.

## Scope notes

A backup is a point-in-time snapshot and does not include usage counters (`FGT-007`, `FGT-008` are reported as not checked). Default FortiOS 7.4 values apply where omitted from the export. `FGT-012` is not checked on single-VDOM exports.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
