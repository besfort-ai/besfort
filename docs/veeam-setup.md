# Veeam setup: an application that can only look

**Your relay has to be v0.4.0 or newer, and v0.5.0 for the review.** An older one doesn't start with this in its config. [Update it first](update.md).

The relay signs in with [an application that you create in Veeam](#1-the-application-in-veeam). If your Veeam doesn't offer
that, the relay can't connect. So look there first.

The relay reads the jobs of a backup server of Veeam Backup & Replication and what they did in the last days, how old the
newest copy of each machine is, how full the storage is, and which of your computers have no backup there. So your AI can
answer "did last night's backups run?". It is made for version 13.2. **It can't tell whether a backup can be restored.**
Only a restore that you try shows that.

**Compare the first answers with the console of Veeam.** The relay follows Veeam's
[public guide of the REST API](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/SectionOverview). If something is different on yours,
[please tell us](https://github.com/besfort-ai/relay/issues).

**From Veeam, the relay only reads. To sign in at Veeam it sends one request, everything else are GET requests.** The sign-in gives it
a token, which ends by itself after 15 minutes. Then the relay signs in again. It keeps the token in memory only.

## 1. The application in Veeam

Veeam lets a program sign in as an "application" with an ID and a secret. You need the role Backup Administrator to make
one. We only know the way over the page of the REST API, which comes with Veeam:

1. Open `https://backup.example.lan:9419/swagger/index.html` in a browser, with the name of your backup server. Do it on the
   backup server itself if you can: you enter your own password there, and a browser doesn't know Veeam's own
   certificate. Port 9419 is right when nobody changed it. Choose the version `1.3-rev3` at the top.
2. Sign in there with your own account. Veeam's guide says how under "Evaluation with Swagger UI" and "Authorization with
   Swagger UI".
3. Run **Get All Roles** and copy the ID of the role **Backup Viewer**.
4. Run **Register Application**, with a name such as `besfort-relay` and only this role. The answer has two values:
   `clientId`, which goes into the config of the relay, and `id`, which you need in the next step.
5. Run **Set Application Secret** with this `id`, and the day on which the secret ends, for example in a year. The answer shows
   the secret once, so store it right away as in [step 3](#3-the-relay).
6. Log out on that page.

Give the relay no other role. Backup Viewer can look at jobs and backups, and the lists of the relay need
it. With a role for only some jobs or places, the others can be missing in the answers.

## 2. The certificate

Veeam makes its own certificate when it is installed. Pin it:

```sh
besfort fingerprint https://backup.example.lan:9419
```

Compare the SHA-256 with the one your browser shows for the page from step 1, best on the backup server itself. A
thumbprint with 40 characters is another, shorter value. If the server has a certificate from your own authority, use
`ca_file` instead of `pin_sha256`.

**Is the relay on the backup server itself?** Then `https://localhost:9419` works too, for the fingerprint and as `url`. With
`pin_sha256`, the name in the certificate doesn't matter.

When Veeam gets a new certificate, the relay stops and says so. Find out first whether somebody really changed it.

## 3. The relay

`besfort init` makes the config file, if there is none yet, and says where it is. On Linux, run it as your normal user, not as root: for root
it prepares the [service](connect.md). On Windows, use PowerShell with "Run as administrator" for the service, here and for `secret set` below, and a normal one
otherwise. Its example is a FortiGate: if you have none, take the whole `fortigate` part out.
Several kinds of devices stand side by side between the outer `{ }`, with a comma after each part but the last one.

```json
{
  "veeam": [
    {
      "name": "backup",
      "url": "https://backup.example.lan:9419",
      "user": "the clientId from step 1",
      "credential": "dpapi:veeam-backup",
      "pin_sha256": "..."
    }
  ]
}
```

| Setting | Value |
|---|---|
| `name` | a name of your choice, in lowercase. No other device in the config may have it |
| `url` | the address of the REST API, with its port and nothing behind it |
| `user` | the `clientId` of the application |
| `credential` | where the secret of the application is kept, never the secret itself: `dpapi:veeam-backup` on Windows, `keychain:veeam-backup` on macOS. For Linux, see below |
| `pin_sha256` or `ca_file` | which certificate is the right one. Neither of them when the computer of the relay trusts it: then the line with `credential` has no comma at its end |
| `timeout_seconds` | how long the relay waits for one answer. Without it: 20 |
| `hide_users_and_public_addresses` | `true` [keeps them in the company](#keep-users-and-public-addresses-in-the-company). Without it: `false` |

Store the secret on the relay machine, then check:

```sh
besfort secret set dpapi:veeam-backup      # Windows
besfort secret set keychain:veeam-backup   # macOS
besfort check
```

**Is a relay running already?** It reads the config only when it starts. So start it again after a change, or the AI client that starts it.

On Linux, to try it in a terminal: write `"credential": "env:VEEAM_SECRET"` into the config. Run this line,
paste the secret and press Enter. Nothing appears while you paste. Then run `besfort check` in the same terminal. The relay stores the
secret nowhere, so you enter it again in each new terminal.

```sh
read -rs VEEAM_SECRET && export VEEAM_SECRET
```

Every program that you start from this terminal can read the secret too, and while one of them runs, your other programs can as well.
So close the terminal afterwards. Your AI client gets the secret only when you start it from there. For a relay that keeps running on Linux
with systemd, `systemd:veeam-backup` works as described for the [FortiGate](fortigate-setup.md#2-rest-api-admin). If your company
keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read this one from there.

The relay's computer has to reach the backup server at TCP port 9419. A rule for this one computer is enough.

## 4. What the check says

`backup: ok, Veeam backup server, its clock says ...` means that the address, the certificate, the ID and the secret are
right. It doesn't show which role the application has, because everybody may ask Veeam for its clock.
When the role is missing, the first question about backups says so.

| Message | What to do |
|---|---|
| `HTTP 401` or `403: the sign-in was refused` | Compare the ID in `user`. Is the port in `url` the one of the REST API, 9419 unless somebody changed it? Is the secret stored right, and hasn't it ended? Otherwise set a new secret. If Veeam was just starting, they can be right, and the relay tries again by itself. With v0.7.0 or older, start the relay again then. After a new secret, start it again with every version, if it is running |
| `HTTP 400` | The ID or the secret can be wrong, or the server can be older than 13.2. Does your Veeam still offer the [application](#1-the-application-in-veeam)? Without it, the relay can't connect |
| `HTTP 403: the application of the relay needs the role Backup Viewer` | Not from the check, but from a question about backups. Give the application this role, then start the relay again if it is running. Without a new start it can take 14 minutes until the role counts |
| `HTTP 403: something refuses the request` | Veeam lets everybody read its clock, so something else refuses it. Look at what is between the relay and the server, such as a proxy |
| `HTTP 404`, `HTTP 302` or the like | Something else answers at this address. Look at the port |
| `HTTP 500` or a higher number, such as 503 | After a restart, wait some minutes until Veeam is ready. Otherwise the server has a problem of its own: look at Veeam's services there |
| `nothing takes the connection` | After a restart, wait some minutes until Veeam is ready. Otherwise look whether Veeam's services run, at the port, and at the firewall in between. In v0.7.0 and older, the message is `the relay can't reach` |
| `no longer takes the token of the sign-in` | The relay signed in again, and it didn't help. Look whether the application is still there |
| `the relay can't reach` | After a restart, wait some minutes until Veeam is ready. Otherwise look at the address, the port and the firewall in between |

**A relay that runs keeps the secret it started with.** So start it again after you stored another one. By itself, it tries a
refused sign-in again after 5 minutes, and then less and less often, down to once an hour (not in v0.7.0). That is enough
when you repaired something in Veeam in between, or when Veeam was still starting.

## 5. Ask

Connect your AI client as in the [guide for AI clients](claude-desktop.md). If the relay is connected to a Besfort
server, the client [connects to the server](https://github.com/besfort-ai/besfort/blob/main/docs/ai-clients.md) instead.
Then ask: "Review our backups. What should worry me?" or "Did last night's backups run, and what went wrong?" or "Which machine has no good copy from this week?" or "How full is the storage for our backups?" With a
[domain](active-directory-setup.md) in the same relay, also: "Which servers of our domain have no backup in Veeam?"

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer.

### What the answers say

- **Jobs:** name, kind, status, how the last run ended, when it was, when the next one is, and where the backups go.
  `still running` is no failure and no success: nobody knows yet how this run ends. A job with the status `Disabled` doesn't run by
  itself. Jobs for copies and other work are in the list and in the numbers too, and `kind` says which.
- **Runs:** what the jobs did for each machine or share in the last 2 days, or in up to 14 if you ask for it. A run is
  `Success`, `Warning` or `Failed` only when it is over and Veeam says so. Otherwise it is `not finished`, `canceled`
  or `not known`. A `Success` is `not known`, too, when Veeam says something else in a second place. A run
  that began earlier and still goes on is not in the list. A run is a backup of what its `name` says, a machine or a
  share. One of a share says nothing about the machine.
- **Runs of another kind:** Veeam can also list copies, backups of logs, clean-ups and more, and its guide doesn't explain the
  kinds. The relay takes a run for a backup only when its `kind` is one by its name, such as `BackupJob` or `AgentBackup`,
  and when Veeam doesn't say that it is about a part, such as a database. A run with the kind `AgentManagement` counts when Veeam says
  `Directory` about it: then it is the backup of a whole computer. All others have `other_kind` and
  are counted on their own. So a machine whose copy ran doesn't look like one whose backup ran.
- **Message:** what Veeam writes about a run that isn't `Success`, at most 500 bytes of it.
- **Machines:** each machine or share in a backup, with its newest copy and how old that is. Only the state `good copy`
  means a good one. **Good means that it is a backup by its type, that Veeam calls it neither corrupted nor incomplete,**
  and that Veeam has marked it `Clean`.
- **Not good** is a `copy with a malware mark` (`Suspicious`, `Infected` or `Informative`), a `copy that Veeam calls
  corrupted or incomplete`, and a `snapshot or the like, not a backup`. Maybe there is an older good one, but the relay
  doesn't look for it. A mark or a type that the relay doesn't know is `not known`.
- **A machine without a good copy** is there as `no copy` or `no good copy`. When Veeam refuses the question for one, or its
  answer doesn't fit, it is `not complete`, with the reason.
- **File shares** (NAS) are at best a `copy, not checked for corruption`, because Veeam's filter for corrupted copies
  doesn't count for them. The relay takes everything for a share that Veeam calls `UnstructuredData`, or that has no platform.
- **Other things are in the list too.** `kind` and `platform` say what Veeam calls them. In Veeam's examples, a whole
  computer can stand there as `Directory`.
- **A machine is there once for each backup it is in.** Look for the same name before you say that it has no copy.
- **Storage:** each place for backups that Veeam calls a repository, with its capacity, its free and used space in GB,
  and how many percent of the capacity are free. The percentage is rounded down. Used and free space don't have to make up
  the capacity, because they don't in Veeam's own guide either.
- **Space that is `not known`** is neither full nor fine. It is there when Veeam sends no number, or one that can't be right:
  a capacity of 0, a number below 0, or more free space than capacity. For storage in a cloud that may be normal.
- **`newest_copy`** of a storage is when its newest copy was made that Veeam calls neither corrupted nor incomplete (not in
  v0.8.2 and older). It doesn't say that this is a good copy. The relay reads about the newest 1,000 copies of the server. What isn't
  among them is `older than` the last one it read. A part of a larger storage has none.
- **Storage that is `offline`** can be a disk that somebody took out. Its state and numbers can be old, and the answer has no date for them.
  So `online` and `offline` can both be out of date. When disks are swapped, one that isn't there right now can be missing in the list.
  In the review, it is no finding when the storage is set up for drives that somebody swaps (not in v0.7.0).
- **The relay can't see whether a disk that somebody can take out is there right now.** Its storage can be `online`, and a
  copy on it can be a `good copy`. Compare `newest_copy` with the day when it should have got its last backup.
- **Runs with a time without a zone:** the relay takes it for the server's own time, with the time zone its clock has now
  (not in v0.7.0), and a note says so. For runs from before a change to or from summer time, that can be one hour off.
- **Storage that is part of a larger one** (a scale-out repository) has the name of that one in `part_of`, and in `part` what
  it is used for: `Performance`, `Capacity` or `Archive`. **The relay doesn't know whether a part is in maintenance or
  sealed.** Then Veeam saves no new backups there, and free space is no use.
- **`out_of_date`** means that parts of Veeam on that storage need an update. It says nothing about the space.
- **Computers without a backup:** the relay compares the names you or your AI give it with the names in Veeam's backups, up
  to 100 at once. The names can come from your domain, or from you. `not found` comes first, then
  `in a backup, but without a copy`, then `maybe`, with the names in Veeam that look like it. That is for example the same
  name in another domain, or a file share, a database or a template with this name. **`not found` is no proof:** the
  computer can have another name in Veeam, or a backup of another program. And a computer that nobody asked for is in no
  answer.
- **`in a backup`** means that a machine in Veeam has the same name, or the only one with this host name when one of the two
  has no domain: `mail` and `mail.office.example`. The name in Veeam then stands beside it, because it can be another
  computer. Only two or more parts behind the first dot count as a domain, so `dc01.old` is only `maybe` the computer `dc01`.
- **Descriptions** of jobs and storage are left out, because Veeam writes the name of an account into them.

**What they don't say:**

- Whether a backup can be restored.
- Whether everything is backed up. A machine that nobody added to a job is missing in all lists.
- Whether a copy holds the whole machine. A job can save only some disks or folders, and the relay can't see that.
- When your storage will be full. That depends on how fast your backups grow. The review names what has less than 10 percent free.
- Whether a larger place is in the list beside its parts. So don't add the places up.
- What is on storage that Veeam has in other lists: external repositories in a cloud, and those for backups that an
  application makes by itself. The relay doesn't read these lists.
- "No run found" doesn't mean that there is no backup. A job can run once a week.

**The machines come in parts** of 50, or up to 200 if you ask for it, because the relay may have to send one question for each. Machines without
any copy come first, then those whose last run failed. When a run ends in between, the order changes. With many machines, ask
for one by its name. A name that the relay hides can't be found, and every answer to such a question says so.

**Storage comes in parts** of 100, or up to 500 if you ask for it. What is offline comes first, then what is not known, then what has
the least free space, in percent. A search looks at names only, and says that it can't find a hidden one.

**A time can be `not known`.** Then a field such as `started_as_sent` shows what the server wrote. That happens when the
clocks of the server and the relay differ by more than 15 minutes, when a time that should be over is later than the
server's clock, or when the time of a copy or a job has no time zone. In v0.7.0 and older, it also happens for each run
with a time without a zone. The answer then says why.

### Keep users and public addresses in the company

With `"hide_users_and_public_addresses": true` for this server in the config, e-mail addresses and public IP addresses in the
names of jobs, machines and storage and in messages get a text such as `mail-abc-1` or `public-abc-1` instead. The rest of
a name still goes out: "Laptop of Anna" keeps its name. **Names of accounts in a message, such as `OFFICE\anna`, still go
out, too.** The FortiGate guide says
[what such a text is and which ones can be missed](fortigate-setup.md#keep-users-and-public-addresses-in-the-company).

## A new secret

A new secret ends the old one at once, and there is no time in which both work. So:

1. Run **Set Application Secret** again, as in step 1.
2. Store the new secret under the same name, and run `besfort check`.
3. Start the relay again. Until then it can't sign in.

## Good to know

- To sign in, the relay sends `POST /api/oauth2/token` with the one line `grant_type=client_credentials`. Everything else is
  `GET`, for `/api/v1/serverTime`, `/api/v1/jobs/states`, `/api/v1/taskSessions`, `/api/v1/backupObjects`,
  `/api/v1/backups`, `/api/v1/restorePoints`, `/api/v1/backupInfrastructure/repositories/states` and, when storage is
  offline, `/api/v1/backupInfrastructure/repositories` (not in v0.7.0). It refuses every other request
  before it leaves the computer, and it follows no redirect.
- It reads a list in parts of 200, and each part begins with the last entry of the one before. When the list moves in that
  moment, or Veeam names another number of entries than the relay got, the answer is an error.
  The same goes for more than 50,000 entries or 32 MB.
- It doesn't sign out, because that would be another request that isn't GET. The token ends by itself.
- Veeam tells its version only to its administrators, so the relay can't show it. It is made for 13.2, so
  compare the answers of another version.
- With more than a few machines, the review first reads the list with the newest copies (not in v0.7.0). It asks once more for each machine that isn't clear from it. `besfort review --device NAME` in a
  terminal takes up to 30 minutes for that, a question of an AI client less. What it had no time for, it names.

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
