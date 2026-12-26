# Set up Besfort on your own server

From an empty Linux server to the first answer about your devices. Steps 1 to 6 are all you need for that.

Only want to look first? [Try it without a device](try.md), on your own computer and without Microsoft.

Rather watch it first? [See the setup as a video](https://youtu.be/ROoVDUgt7Ck) (6 minutes). A few pages of the app have
changed since it was recorded, so follow the steps here when you set it up.

There are two programs. The server, which this guide sets up, is what people sign in to, for example on a small cloud
server. The relay is a small program on a computer in your network. It reads your devices and connects out to the
server. [How Besfort is secured](security.md) says what each of them can and can't do.

In this guide, `<your address>` is the name of your server, like `besfort.example.com`.

**Should only your own network reach the server?** That works too, without an open port and without a public DNS record.
[Besfort only in your own network](own-network.md) says what is different. Read it next to this page.

## What you need

- **A Linux server** that the internet can reach on ports 80 and 443, with 2 GB of memory and 10 GB of free disk space.
  That is [enough for many people](setup-other.md#how-much-a-small-server-carries). Cloud providers often have a
  firewall of their own, where you open both ports. The certificate comes from Let's Encrypt, which needs them.
- **A name for it**, like `besfort.example.com`, with a DNS record that points to the server.
- **[Docker Engine](https://docs.docker.com/engine/install/) with Compose, and Git** on that server. On Ubuntu and Debian
  take the way "Install using the `apt` repository". You don't need Docker Desktop. Then let your account use Docker, sign
  out of the server and in again. All commands here work without `sudo` then:

  ```sh
  sudo usermod -aG docker $USER
  ```

  Whoever is in this group can do everything on the server, like an administrator.
- **An admin of your Microsoft Entra directory**, with the role Cloud Application Administrator or a higher one.
- **A device that Besfort can read**, for example a FortiGate firewall or an Active Directory.
  [All devices that work](https://besfort.ai/devices).
- **A computer in your network** that is always on and can reach the device. The relay runs there, on
  Windows, Linux or macOS.
- **An AI client**, for example Claude Code. [Which ones can connect](ai-clients.md).

Do ports 80 and 443 belong to another web server already, do you have a PostgreSQL of your own, is the processor an ARM
one, or shall the server build nothing itself? Then look at [Other ways to set it up](setup-other.md) first.

## 1. Register the app in Microsoft Entra

1. **Register it.** Entra admin center > App registrations > New registration.
   - Name: one that your people know, like "Besfort". They see it when they sign in.
   - Accounts: any Entra ID directory (multitenant). "This directory only" does not work, because Besfort signs people in
     at Microsoft's address for all directories. It still lets in only the directory whose ID you give it in step 2.
   - Redirect URI: type Web, `https://<your address>/auth/callback/microsoft`

   Then click "Register". On the page "Authentication", leave the boxes for access tokens and ID tokens off.
2. **Copy two IDs** from the overview page into your password manager: the directory (tenant) ID and the application
   (client) ID. They look alike, so write down which is which.
3. **Permissions.** API permissions > Add a permission > Microsoft Graph > Delegated permissions: `openid`, `profile` and
   `email`. Then click "Grant admin consent". `User.Read` can be there already. Besfort does not use it.
4. **Two claims.** Manage > Manifest: ask for `amr` and `acct`. `amr` tells Besfort that a second factor was used. Without
   it nobody can sign in. `acct` tells it who is a guest in your directory. Without it nobody can become the first
   admin.

   Search the text for `optionalClaims`:

   - The line is `"optionalClaims": null,`? Put the block below in its place.
   - It is not there? Put the block on a new line directly behind the first `{`.
   - It has entries already? Add only the two lines with `amr` and `acct` to its list `idToken`.

   ```json
   "optionalClaims": {
     "idToken": [
       { "name": "amr", "essential": false },
       { "name": "acct", "essential": false }
     ]
   },
   ```

   The comma at the end belongs there, unless a `}` follows. Click "Save". Then open the page again and look whether
   `amr` and `acct` are there.
5. **A client secret.** Certificates & secrets > New client secret. Copy its **Value**, not its ID, into your password
   manager now. Microsoft shows it only once. It runs out after the time that you choose, two years at most. Note its last
   day, from the column "Expires": from then on nobody can sign in, until you [renew it](#renew-the-secret). Step 2 asks for
   that day, and then Besfort warns you 30 days before.
6. **Choose who may ask.** Without a choice, everybody in your directory can sign in, ask about your devices and see the
   review of your firewall. To let in only some, do [these steps](#who-may-sign-in) now.

Besfort asks Microsoft for multi-factor authentication (MFA) at every sign-in and refuses a sign-in without it. Do your
people confirm their sign-in with a passkey or the Microsoft Authenticator app already? Then there is nothing to do. The
others set it up at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo) before they start.

## 2. Prepare the server

On the server:

```sh
git clone https://github.com/besfort-ai/besfort
cd besfort/deploy
./setup.sh
```

First it puts the folder on the newest release and says which one that is. Then it asks who can reach the server, for its
name, and for the three things from step 1: the two IDs and the value of the secret. At last it asks whether it should
make a backup every night. Say yes, unless you save this server in another way.
[Every night](#every-night) says what you get. Then it asks for the last day of the secret, so that Besfort can warn
you in time. At the end it checks the server.

You should see `Everything is ready`. Otherwise it says what is wrong. Correct that and run it again. When all
your answers fit, it keeps them in the file `.env`.

**"This server knows only its private address"** is normal on a cloud server. Compare the address in that line with the
public address that your provider shows for the server. Is it the same? Then run `./setup.sh --address-is-right`. It
remembers that on this server until the name or an address changes. If not, correct the DNS record.

**"Because of its own settings"** mostly means that the file `/etc/hosts` on this server has the name of Besfort. Take
that line out, then the setup can check the DNS record. If the line has to stay, compare the record yourself, and add
`--address-is-right` each time, also to `./update.sh`. Is there no such line? Then the DNS record itself leads to an
address like `127.0.0.1`, so correct it.

Keep a copy of the settings in your password manager. `cat .env` shows them. Whoever has them has the client secret and
the passwords of the database.

All commands below run in this folder, `besfort/deploy`. The `compose.yaml` one folder up is for
trying Besfort on your own computer.

## 3. Start

```sh
docker compose up -d --build
```

The first time this builds the app from the source and takes a few minutes. Wait until the command
ends. Then open `https://<your address>/readyz`.

You should see `ready`, or "starting" for a moment. If it does not come within a minute, port 80 or 443 is often
closed, or the DNS record is wrong. [The address does not open](problems.md#the-address-does-not-open) goes through
the reasons.

Three containers run now: the app, PostgreSQL and a small web server ([Caddy](https://caddyserver.com)) that gets the
certificate by itself. With the backup every night, there are four. Two more prepare the database at every start, and
end. When the server restarts, Besfort comes back by itself.

## 4. Sign in

Open `https://<your address>` and choose "Sign in with Microsoft".

**Sign in yourself first.** The first person who is not a guest in your directory becomes Admin, everyone else Viewer.
You should see "You are Admin".

If somebody was faster, they can make you an admin on the page "Users". If you are a guest in this directory,
[make yourself an admin on the server](#no-admin-left). Does the sign-in fail?
[Sign-in with Microsoft](problems.md#sign-in-with-microsoft) has the reasons.

## 5. Connect a relay

The [relay](https://github.com/besfort-ai/relay) runs on the computer in your network, not on this server. Open a
terminal there: as root on Linux, as Administrator on Windows, as yourself on macOS. Do everything here in it.

- **Install it:** [the steps](https://github.com/besfort-ai/relay#install). On Linux, copy the program to
  `/usr/local/bin`.
- **Name your device:** run `besfort init`. It writes an example of the settings and says where. Then make a key or an
  account for the relay, and store it: the steps for a
  [FortiGate](https://github.com/besfort-ai/relay/blob/main/docs/fortigate-setup.md), an
  [OPNsense](https://github.com/besfort-ai/relay/blob/main/docs/opnsense-setup.md), a
  [switch](https://github.com/besfort-ai/relay/blob/main/docs/switch-setup.md), a
  [domain](https://github.com/besfort-ai/relay/blob/main/docs/active-directory-setup.md), a
  [Veeam backup server](https://github.com/besfort-ai/relay/blob/main/docs/veeam-setup.md) or a
  [UniFi console](https://github.com/besfort-ai/relay/blob/main/docs/unifi-setup.md). The last two need relay v0.4.0 or newer,
  and were tested with simulated ones only.
- **Connect it:** in Besfort, open the page "Relay" and click "Connect a relay". You get one line with a code. Run that line
  where the relay is. The code works once and for 10 minutes.
- **Let it start by itself:**
  [keep the relay running](https://github.com/besfort-ai/relay/blob/main/docs/connect.md#2-keep-it-running).

You should see "Connected" on the page "Relay", and your device on the page "Devices". If the relay can't read it,
that page says why. A click on "Review this firewall", "Review this switch" or "Review this domain" shows what is risky there, also
without an AI client. For an OPNsense and a switch, this works with a relay from v0.3.0 on.

The relay connects out to your server over HTTPS and needs no open port in your network. If a firewall opens encrypted
connections to look inside, make an exception for `<your address>`.

## 6. Ask the first question

[Connect your AI client](ai-clients.md). With Claude Code, it is two commands on your own computer:

```sh
claude mcp add --transport http besfort https://<your address>/mcp
claude mcp login besfort
```

Your browser opens. Sign in, and allow it. Then ask Claude: "Which rules on my firewall let something in from the
internet?"

You should get an answer about your firewall, and the page "Audit trail" lists what Claude read for it. The page "What can I
ask?" has more examples. If the client finds no tools,
[these are the reasons](problems.md#the-ai-client-gets-no-tools).

Your people do the same with their own accounts. They need neither the server nor the relay for it.

**That's all for the start.** The rest of this page is for later: [is all well](#is-all-well),
[who may do what](#who-may-do-what), [update](#update), [back up](#back-up), [restore](#restore),
[renew the secret](#renew-the-secret), [remove](#remove).

## Is all well?

In the folder `besfort/deploy`:

```sh
./healthy.sh
```

It says in plain sentences how your server is: the version that runs and whether there is a newer one, its parts, the
certificate, the disk, the database, the newest backup, the relay, the sign-in service and the clock. Lines that need you
begin with `look at`. It changes nothing and shows no password. It ends with 0 only when all is well, so your monitoring can
run it. What to do about a line, [When something does not work](problems.md) says.

On the first day it says "There is no backup yet", and that is normal. The first one of the night comes at most two hours
after somebody signed in for the first time. Did you say no to backups every night? Then [make one by hand](#back-up).

It looks for backups in this folder and in `backups`. Whether the client secret is still good, only a sign-in shows. It
warns you 30 days before the last day that stands in [`.env`](#renew-the-secret).
For the clock it takes the time from the answer of Microsoft or Google. While the clock is off by more than 10 minutes,
Besfort deletes no old records.

**With a monitoring tool**, such as Uptime Kuma: let it open `https://<your address>/readyz`, without a sign-in.

| Answer | What it means |
|---|---|
| 200 | Besfort runs and reaches its database |
| 503 | It can't reach its database, or it is starting. The start waits until the database and your sign-in service, Microsoft or Google, answer |
| 502 | Besfort itself does not run, or it was started a moment ago. [Behind your own web server](#behind-your-own-web-server) it can also mean that `X-Real-IP` is missing: open the address in a browser, it says so |
| no answer | The server, its web server, the network or the certificate has a problem |

Nobody learns a version, a name or an address of yours there. Once a minute is often enough. An update makes it fail
for a moment, so let the tool warn you after two or three misses. [The address does not
open](problems.md#the-address-does-not-open) says what to do then.

This address does not notice a relay that is away, an old backup or a client secret that ran out. For them, let
`./healthy.sh` run once a day.

## Who may sign in

You don't invite anybody in Besfort. Whoever may sign in opens the address of your server and becomes a viewer. Only
[the first person](#4-sign-in) becomes Admin.

**With Microsoft,** that is everybody in your directory. To let in only some people:

1. Open the [Entra admin center](https://entra.microsoft.com) > Enterprise apps > All applications, and choose your app.
2. Under "Users and groups", click "Add user/group" and then "None Selected". Choose the people,
   **yourself too**. Click "Select" and then "Assign".
3. Under "Properties", set "Assignment required?" to "Yes" and click "Save".

Later, step 2 is enough for each new person. To take somebody off the list, choose them under "Users and groups" and click
"Remove". Good to know:

- **A guest of your directory** can sign in too, but Microsoft first takes them to their own organization, and Besfort
  refuses that one. On Microsoft's page they choose "Sign-in options" > "Sign in to an organization" and type the domain
  of yours. When a list of accounts comes first, they choose "Use another account" there.
- To add a group, you need Microsoft Entra ID P1 or P2. The members of a group inside that group don't count.
- A Global Administrator of your directory can always sign in, also without being added.
- Somebody who isn't added sees an error of Microsoft with the number `AADSTS50105`.
- **Somebody was in Besfort already, and may not be any more?** Remove them on the page "Users" too, right away. Otherwise
  they stay signed in for up to 8 hours, and the AI clients that they connect work for up to 30 days. If they may come
  back later, add them at Microsoft and click "Let in again" on the page "Users".
- These steps are for the directory where you registered the app. Another one in `BESFORT_ALLOWED_TENANT_IDS` needs the
  [consent of its own admin](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent) first.
  After that, they can do the steps there.

Nobody has tried this in a real directory yet. It comes from the pages of Microsoft about
[guests](https://learn.microsoft.com/en-us/entra/external-id/redemption-experience), about [the setting](https://learn.microsoft.com/en-us/entra/identity-platform/howto-restrict-your-app-to-a-set-of-users)
and about [adding people](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal).

**With Google,** it is everybody in the organizations on your list, the setting `BESFORT_GOOGLE_DOMAINS`. Besfort can't
let in only some of them. [Sign in with Google](google.md#who-gets-in) has the details.

## Who may do what

| | Admin | Viewer |
|---|---|---|
| Read devices with an AI client | yes | yes |
| Review a firewall | yes | yes |
| Ask [which rule decides](#which-rule-decides) | yes | yes |
| [Accept a finding](#accept-a-finding) of a review, take it back | yes | no |
| [Give a device a name people know](#a-name-people-know) | yes | no |
| See the devices and the audit trail | yes | yes |
| Connect or disconnect the relay | yes | no |
| Pause and resume all AI access | yes | no |
| Lower the limits of an AI client | yes | no |
| Change roles, sign people out, remove them, let them in again | yes | no |

Roles and people are on the page "Users". A removed person is signed out at once and cannot sign in
again until an admin lets them. The last admin cannot be removed or made a viewer.

**When somebody leaves,** block them in Microsoft and remove them on the page "Users" too. Blocking them in Microsoft
alone doesn't stop the AI clients that they connected, for up to 30 days.

### Which rule decides?

Can this computer reach that server, and which rule says so? The page of a FortiGate answers it without an AI client. Click
"Which rule decides?" there, and write the two IP addresses, the port, and TCP or UDP. This needs relay v0.4.0 or newer. With an
older one, the page has no such form.

You get the rule that decides and what it does. The page also shows the rules above it that can fit too, and the ones that nearly
fit, with what is missing. For an address on the internet, name the interface that leads there, because the relay doesn't
read the routes.

- **It reads the rules, not the traffic.** A route or a security profile can still stop what a rule allows.
- **"Not known" is neither a yes nor a no.** The page says why, for example because a rule above is only for some users, or
  because the address belongs to a port forward.
- Ping is not in it, only TCP and UDP.

Besfort doesn't store the answer. The [audit trail](audit.md#what-a-record-holds) keeps what you asked.

### What changed since the review before

Leave the page of a review open, change something on the device, and click "Review again" there. The new page says which
findings are new, which are gone, and which are different from before.

Besfort stores no review for this. The page in your browser takes along the title, the severity and the check of each
finding, and what it is about, such as "policy 3 (guest)". When you close it, there is nothing to compare with any more.

**When the page can't tell, it says so:**

- A check could not be done in one of the two reviews, or not completely.
- There are more than 100 findings. A page shows no more.

**The number of a rule in an OPNsense** is only its place in the list, and changes with every rule before it. So the page
recognizes a rule by its description. It doesn't compare rules without one, or with the same one as another rule in the
review, and says how many. The relay leaves out a description that looks like a password or like an order to an AI, so
such a rule counts as one without. Two rules can also share a description while each review has a finding about only one
of them. Then the page takes them for the same rule. Give each rule a description of its own, then the page can tell
them apart.

A rule with a new name counts as gone and new. After an update of the relay, findings of new checks count as new too.

### Accept a finding

A review shows what looks risky. Some of it is meant that way, like a rule for a guest network, or an account of a
program whose password never expires. On the page of the review, an admin clicks "Accept this finding", says why, and can
give a last day. The next review shows it under "Accepted", with the reason and the name of the admin. Nothing on the
device changes.

Only the pages of Besfort know what is accepted. When an AI client reviews the device, its answer lists an accepted
finding like any other. So tell the AI yourself what is fine.

An accepted finding comes back when

- the last day is over
- something that the check looked at changes. The table below says what that is for each kind of device
- something new belongs to it, such as one more rule, or one more member of Domain Admins. When one goes away, that
  doesn't bring it back
- it is more serious than it was
- somebody takes it back, on the page "Accepted findings". The page of the device links to it, and while the relay is
  away the page "Devices" too
- a new relay is set up, the relay is connected with a new code, or the device gets another name there. The same for a
  FortiGate when the relay's settings name a domain of it for the first time. Then all of them come back, because the
  relay no longer recognizes them.

| Device | What brings a finding back | What doesn't |
|---|---|---|
| FortiGate | Another setting of the rule that the check looked at, also in an address or a service that the rule uses | A new name for the rule |
| OPNsense | Another setting of the rule or the port forward, also in an alias it uses. Another network on its interface, or a new name for the interface. For a rule that is switched off, only another action | A new description, unless it is a rule in the old form. The counters. Another address from your provider |
| Switch | The port has another name, such as `1/1/4` in place of `1/1/3`. More broken packets, once it is more serious or from 10 or 50 percent on | The counters, as long as that isn't so. **Another device or cable on the same port,** another description or another speed |
| Domain | An account gets into an admin group or leaves one. Any change of a description that may hold a password. For a computer with an old Windows, another version, or the day on which its free updates end. Another minimum length for passwords. Another number of computers that everybody may add | A new name for the account. The age of its password or of its last sign-in. A computer that gets into an admin group |

So who accepts a slow port because of an old printer has accepted it for whatever is plugged in there next. In a domain,
the admin groups are the eleven that the relay knows, such as Domain Admins and Backup Operators. `DnsAdmins` and groups
of your own are none of them.

When the relay no longer has a device with that name, the page "Devices" lists the old name at the end. An admin accepts
again under the new name what is still fine, and then takes back the old ones behind the link on that page, one by one or
with "Take all back" in one step.

Besfort stores the check and how serious it was, the reason, the last day and the admin's name. It also stores what the
finding is about, such as "policy 7", the name of an interface, or in a domain the names of accounts. That can be many:
for "Domain Admins has more than five members" it is each of the members. It does not store the finding or the rule. For
each of these names it stores a fingerprint that the relay makes, and only this relay can make it. Besfort recognizes the
finding by its fingerprints, not by the names. The names stay until somebody takes it back, also after the last day, and
also when the account is gone. The audit trail names what was accepted too, for 7 days, and so does every backup from that
time.

For a FortiGate, this works with a relay from v0.2.0 on. For an OPNsense, a switch and a domain, it needs a relay
from v0.4.0 on. With an older one, the page has no "Accept this finding".

When a review no longer finds something that was accepted, it says at its end how many that are. Look at the device
before an admin takes one back: what was found can be gone, or only switched off, such as a port that is down. The review
doesn't say it

- when it has more findings than one page shows
- when it couldn't do the check completely
- when it has an open finding of the same check that can be the accepted one under another name. On an OPNsense and in a
  domain that is every open finding of the check. On a FortiGate and a switch it is not one about another policy number
  or another port. A port with a new name counts as another one.

There is room for 1,000 accepted findings of a device and 5,000 in your organization, and for fewer when they are about
very many rules.

#### Why a finding can't be accepted

With a relay that can do it, a finding still has no button when the relay can't tell Besfort about a later change. The
page says so when another finding on it has a button. Such a finding stays open in every review. The reasons are:

- The relay can't see everything that belongs to it, so a change could stay unseen. Examples are a rule with a schedule
  on an OPNsense, a rule on a FortiGate with a schedule that comes again every week, a rule whose addresses come from a
  list on the internet, a switch port without a name, and a domain whose admin groups the relay can't see. When that
  is no longer so, the button comes.
- The name looks like a secret, such as the account `svc-password` or a rule called "RADIUS secret", so the relay removes
  it. With another name, the button comes.
- The name has more than 200 characters, or the finding is about more than 1,000 things.

All buttons are missing when an answer would get too large, because a device has very many findings about very many
rules. The page says so when some of them were accepted.

### No admin left

After the first admin, nobody becomes Admin by signing in. If the only admin has left your organization, or only
guests use Besfort, make somebody an admin on the server. They have to have signed in once. In the folder
`besfort/deploy`, with their email address:

```sh
docker compose exec app /besfort-server make-admin you@example.com
```

It says who is an admin now, and who else is one. Has one of them left? Then remove them on the page "Users". The
new admin doesn't have to sign in again. The change stands in the audit trail, as made by "Command on the server".

If nobody has this address, or two people do, it changes nothing and shows who there is. With two, run it again with
the ID from the first column in place of the address. Only somebody with access to the server can do this. No page of
Besfort can.

## Update

The foot of the pages in the menu says which version runs here, and leads to the newest one. Besfort never looks for a newer
version by itself.

In the folder `besfort/deploy`:

```sh
./update.sh
```

It goes to the newest release, shows which version you have and what is new, and asks once. After your "yes" it makes
[a backup](#back-up), builds the new version, starts it and [checks the server](#is-all-well).
Before that it changes nothing that runs. It also checks the settings first, like `./setup.sh`. If something
is in the way, it stops and says what to do. At the end it says how to go back, so keep that line.

**Is your server newer than the newest release?** That happens after `git pull`, because changes come to GitHub before
they are in a release. Then `./update.sh` leaves it as it is and says so. The next release brings it back on the line.
When the files in the folder are older than the version that runs, and that one has changed the database, it stops and
says so, because an older version can't work with a newer database.

**"It is not ready yet":** the new version runs, but it does not answer. `./healthy.sh` says why. Correct that and run
`./update.sh` again.

This takes a few minutes. Besfort stays there while the new version is built, and is away for some seconds at
the end. Everything is still there, and nobody has to sign in again.

**The relay is a program of its own** and stays as it is. The page "Relay" says when there is a newer release than the one
you have, as far as this version of Besfort knows it. [Update the relay](https://github.com/besfort-ai/relay/blob/main/docs/update.md)
then. Besfort asks nobody for that.

The backup stays in this folder. Copy it to another computer. `setup.sh` adds a setting that the new version
needs. If it says so, keep a new copy of `.env`.

With a small server, the update can [load the app instead of building it](setup-other.md#load-besfort-instead-of-building-it).

**Is there no `update.sh` in the folder?** Then your version is older than the script. Update once by hand.
[Make a backup](#back-up) first and write down the version you have, `git log -1 --format='%h from %cs'`
shows it. Then:

```sh
git pull &&
  ./setup.sh &&
  docker compose up -d --build &&
  docker compose restart web # it reads its settings only at the start
```

You should see `ready` at `/readyz`. The role that was called "Owner" is now "Admin".

Besfort uses PostgreSQL 18, which gets repairs until November 2030. Don't change that number in `compose.yaml` yourself:
a newer PostgreSQL doesn't start with the data of an older one.

Each update leaves files of the build behind. When the disk gets full, `docker builder prune` deletes them.

**To go back**, do what `./update.sh` says behind "To go back". Was your version a ready-made image from before v0.1.0?
Then [look here first](setup-other.md#load-besfort-instead-of-building-it). After an update by hand, run `git checkout` with the
version from before, and restore the backup from before the update as the guide of that version says. What
happened after the backup is lost then. Before the next update, run `git switch main`. A newer version can
change the database, and an older one then does not start: `docker compose up` ends with an error, no page
opens, and `docker compose logs migrate` says why. **Never start a version from before 24 December 2026 with
a newer database.** It does not notice, and it can let people in again who were removed.

### What the numbers mean

Each [release](https://github.com/besfort-ai/besfort/releases) has a number and a text that says what is new. The first
one is `v0.1.0`. Before it there were no numbers. An `./update.sh` from before it goes to the newest commit once, and
from then on from release to release.

A version looks like `v0.3.0`: big, middle and small number. We follow [semantic versioning](https://semver.org).

| What goes up | What it means for you |
|---|---|
| small number, `v0.3.0` to `v0.3.1` | Only repairs. Update, there is nothing else to do. |
| middle number, `v0.3.1` to `v0.4.0` | Something new. Before `v1.0.0` it can also need a step from you. |
| big number, from `v1.0.0` on | The update needs a step from you. From then on, only the big number means that. |

The notes of every release begin with **What you have to do**. It says "Nothing, just update", or names each step.

A step is needed, for example, when a setting, a command or a tool gets another name or goes away, when the key on a
device needs another right, or when an older system or device version no longer works.

## Back up

```sh
backup=besfort-$(date +%F-%H%M).dump
(umask 077; docker compose exec -T db pg_dump -U postgres -Fc besfort > "$backup") &&
  docker compose exec -T db pg_restore -f /dev/null < "$backup" &&
  sha256sum "$backup" > "$backup.sha256" && echo "The backup $backup is ready"
```

You should get a file like `besfort-2027-01-15-1830.dump`, and next to it its checksum, which ends in `.sha256`. If it
does not say that the backup is ready, don't use it. Look at the error and make a new one.

The file holds the names and email addresses of your people, which AI clients they connected, the
records of AI calls, and the findings that somebody accepted, with the names of accounts in them. So store it like other personal data, and not only on this server. To fetch it, run
`scp "<server>:besfort/deploy/<file>*" .` on your computer. That brings the checksum too. Keep your copy of `.env`
as safe as them, and note how many records the [check below](#restore) counts.

`./update.sh` does this before every update. Do it as often as you need: a restore loses everything after the last
backup.

### Every night

Did you say yes in step 2? Then Besfort makes a backup every night after 1 o'clock UTC, into the folder
`besfort/deploy/backups`. It reads each one back, and keeps the newest seven. When a night was missed, it comes soon
after the server runs again. To turn it on later:

```sh
./setup.sh --backup-every-night
docker compose up -d
```

The first one comes at once, or at 1 o'clock when it is just after midnight UTC. On a new server it comes
at most two hours after somebody signed in for the first time. This shows it:

```sh
docker compose logs backup
```

`./healthy.sh` says when the newest one is two days old or can't be read. For a [restore](#restore), write the folder
in front of the name: `backup=backups/besfort-nightly-2027-01-15.dump`.

**These backups are on the same disk as Besfort.** When the server is lost, they are lost too. And after a week, a
mistake that nobody noticed is in all seven. So fetch one now and then with
`scp "<server>:besfort/deploy/backups/<file>*" .`, or let the tool that saves your other servers take the folder. They
don't hold `.env` and the certificate. Keep a copy of `.env` apart from them. The certificate comes again by itself, but
[not on a server for only your own network](own-network.md#let-each-computer-trust-the-server): there, keep a copy of the
folder `certificate` too.

To turn it off, delete the line with `COMPOSE_PROFILES` in `.env` and run `docker compose rm -sf backup`. The backups
that are there stay.

## Restore

**On a new server:**

1. **Is the old server gone?** Then take your own copies: the newest backup with its checksum, `.env`, and for a server
   in your own network the folder `certificate`. Go on with step 2.

   If it still runs, run `docker compose stop web app` there, in the folder `besfort/deploy`. Nobody can
   use Besfort from now on, so the backup holds everything, also the newest sign-ins of the AI clients. Then
   [make a new backup](#back-up). While the app is stopped, this counts the records:
   `docker compose run --rm --no-deps app audit verify`. At the end run `docker compose down`. That keeps the data there.
   Fetch the backup and the settings. On your computer, in a folder that only you can read, and with the name of your
   backup:

   ```sh
   scp "<old server>:besfort/deploy/besfort-2027-01-15-1830.dump*" "<old server>:besfort/deploy/.env" .
   ```

   **For a server in your own network** fetch the folder `certificate` too, or no computer and no relay trusts the new
   server: `scp -r "<old server>:besfort/deploy/certificate" .`. Does the line `COMPOSE_FILE` in `.env` name a Compose
   file of your own, or is there a `compose.override.yaml`? Then fetch that as well, with the
   files that it names, such as the certificate of a database.
2. Point the DNS record to the new server. Is the address of Besfort an IP address? Then turn the old server off, and give
   the new one this address.
3. On the new server, get everything from "What you need" and clone Besfort as in step 2, but don't run `./setup.sh` yet.
   Did the old one have [a proxy](setup-other.md#out-only-through-a-proxy) or
   [your own web server in front](setup-other.md#behind-your-own-web-server)? Set that up first. On your computer, bring
   the files there, with `certificate` and the others in the same line if you have them. With the name or IP address of
   the old server, `ssh` and `scp` refuse the new one at first, because its key is another one: `ssh-keygen -R <server>`
   forgets the old key.

   ```sh
   scp -r besfort-2027-01-15-1830.dump* .env "<new server>:besfort/deploy/"
   ```

   Did the old server run [the ready-made image](setup-other.md#load-besfort-instead-of-building-it)? Then first delete
   `:compose.image.yaml` in the line `COMPOSE_FILE` of this `.env`. The backup can be from a newer version than the image,
   and then Besfort would not start.

   Then run `./setup.sh` on the new server, in the folder `besfort/deploy`. It keeps the settings in `.env`,
   and may ask you once more to compare the address. This server gets the newest commit of Besfort, which can be a little
   newer than the newest release. The next release brings it back on the line.
4. **Don't start Besfort yet**, although `setup.sh` says so: the block below starts it. Until then the database is
   empty. The relay would give up there and can stay off, and the first person who signs in would become Admin.

With the same address, you change nothing in Microsoft Entra, and the relay connects again by itself. If it does not,
start its service again. Does something on the old server run `./healthy.sh` or copy the backups away every day? Set that
up on the new one too.

**When all works,** delete the copies on your computer, and Besfort on the old server. **First make sure that you are on
the old one,** for example with `hostname`: the name of Besfort leads to the new server now, and there the same commands
delete everything. Did the old one have the same IP address? Then give it another one, or no network, before you turn it
on again. Do only [this step of "Remove"](remove.md#3-the-server), and nothing else on that page, because the new server
still needs the AI clients, the relay, the app in Microsoft Entra and the DNS record. Does it use the same PostgreSQL of
your own? Then leave out what that step says about it.

**On any server**, the block below **deletes** what Besfort has there now. Is there anything in it that you need? Then
make a new backup first. Besfort is away until the block ends. In the folder `besfort/deploy`:

```sh
backup=besfort-2027-01-15-1830.dump # the name of the file you want back
echo "$(cut -c 1-64 "$backup.sha256")  $backup" | sha256sum -c &&
  docker compose run --rm -T --no-deps --entrypoint pg_restore roles -f /dev/null < "$backup" &&
  docker compose down &&
  docker volume rm -f besfort-server_database &&
  docker compose run --rm -T roles &&
  docker compose exec -T db pg_restore -U postgres -d besfort --exit-on-error < "$backup" &&
  { docker compose exec -T db psql -U postgres -qAtX besfort -c "SELECT count(*) FROM tenants" | grep -vx 0 ||
    { echo "The database shows no organization or did not answer, so Besfort stays off."; false; }; } &&
  docker compose up -d --build
```

The first two commands check the backup. If one of them fails, nothing is deleted. Then copy both files again from where
you made them, or use another backup. Before Besfort starts, the block shows how many organizations came back. It stops
when there are none, also with a backup from before the first sign-in: such a backup is empty, so set Besfort up new.

If a later step than the first two fails, Besfort stays off. Don't start it then: the database can be empty, and the
first person who signs in would become Admin. Correct the reason, or take another backup, and run the whole block again.

**An older backup without a checksum:** never leave the check out, because a damaged file can end in an empty Besfort.
First look whether this finds `TABLE DATA public users`:

```sh
docker compose run --rm -T --no-deps --entrypoint pg_restore roles -l < "$backup" | grep users
```

If it does, make the checksum with `sha256sum "$backup" > "$backup.sha256"`. This finds a backup that lost its
content, but not every kind of damage. So if you have a newer backup with a checksum, take that one.

You should see `ready` at `/readyz` again. Then check the [records of AI calls](audit.md):

```sh
docker compose exec app /besfort-server audit verify
```

It should say `ok` and as many records as at the time of the backup. Besfort deletes records older than 7
days right after the start, so with an old backup there are fewer. The guide about records says
[what the check cannot notice](audit.md#what-it-does-not-protect-against).

Everything is as it was at the time of the backup. People and AI clients that somebody removed later are
back, roles are the old ones, and whoever was signed in then still is, for up to 8 hours after they signed in.
Look through the pages "Users" and "AI clients" and remove what should not have access.

After a move with step 1 above, AI clients can go on without a new sign-in. Otherwise one that was used after the backup
usually has to sign in again, in Claude Code with `claude mcp login besfort`. The backup does not know its newest
token. Its old line stays on the page "AI clients" until you remove it, or for 30 days at most.

## Renew the secret

The client secret from step 1 runs out. Then nobody can sign in: the page says "Sign-in failed. Try
again.", and `docker compose logs app` shows `invalid_client`. `/readyz` still says `ready`. Whoever is signed
in stays so for the rest of their 8 hours. Relays go on, and an AI client does until its connection ends, 30 days at most. Then it needs a sign-in.

**To hear it in time,** `.env` needs the last day of the secret, in a line like this:

```sh
BESFORT_ENTRA_SECRET_ENDS='2028-12-24'
```

`./setup.sh` asks for it on a new server. On an older one, write the line yourself and run `docker compose up -d`. From 30
days before that day on, each admin reads it on the page "Home", and `./healthy.sh` says it. Besfort can't ask Microsoft for
the day, so it knows only what stands there.

**To renew it,** also long before that day. The old secret stays good until its last day, or until you delete it. Besfort is away for a few seconds:

1. In the app registration, Certificates & secrets: create a new secret and copy its **Value**. Leave the old one there.
2. In the folder `besfort/deploy`, open `.env` in an editor. Put the value between the quotes behind
   `BESFORT_ENTRA_CLIENT_SECRET=`, and the last day of the new secret behind `BESFORT_ENTRA_SECRET_ENDS=`. Keep a new copy of
   the file.
3. Check it and start the app with it:

   ```sh
   ./setup.sh
   docker compose up -d
   ```

4. Sign in once in a private window. Does it work? Then delete the old secret in the app registration. If not, put the
   old value back and run the two lines again. The log has [the reason](problems.md#sign-in-with-microsoft).

## Remove

[This page](remove.md) says how to take Besfort away again: the server with its data, the relay, the AI clients and the
app registration.

## Good to know

### The log

Some lines are normal: `lookup app` and `not ready yet` are from the first seconds, before every part was
there. Soon you also see strangers who ask for addresses like `/.env`. Every server on the internet gets
those, and Besfort has nothing there.

The log says which address on the internet asked for which page and when, so it is personal data. Docker keeps
at most 30 MB for each part and removes the oldest lines first. When an update or a restore replaces a
part, its log is gone.

### What the page "Devices" shows

The page "Devices" shows what the relay says about its devices, about once a minute: name, kind,
address, software version, since when each one answers or not, and why the relay can't read it. It
also says when a software version is not a tested one. When the relay starts again, these times start
again too. Besfort does not store the list and never gets the credentials or settings of a device.

Not every kind has a review in Besfort. A Veeam backup server and a UniFi console have none, and the page says so in place of
the button. Both need relay v0.4.0 or newer. For a Veeam backup server, the page has a software version only when the relay says one.

With more than 10 devices, the page has a search by name, note, kind, address or version. The devices that
the relay can't read come first, and the others are grouped by kind.

The name of a device leads to its own page. There you also see which AI clients may read it, and the
newest calls about it. An admin sees the AI clients of everybody, and others only their own.

### A name people know

On the page of a device, an admin clicks "Give it a name people know" and writes a name, such as "Firewall main office",
and a short note if there is something to know. "Devices" shows both below the name that the device has on the relay.
Most other pages with the device show the name beside it. The audit trail shows the name of today, which is not a part of
the record.

- **The name on the relay stays the one that counts.** An AI client gets neither the new name nor the note, so ask it
  about the name on the relay.
- **Everybody in your organization can read both.** Write no password there.
- The audit trail keeps who changed a name, with the name before and after. Of a note it only says that there is one.
- **Does a device get another name on the relay?** Then give it its name again. The old one stays with the old name on
  the relay, and a new device with that name gets it. While the relay is connected, "Devices" lists such
  names below the devices, and an admin can remove them there.

### One relay

An organization has one relay. A new one takes the place of the one before. "Disconnect" ends the
connection at once, and that relay needs a new code to come back.

## Behind your own web server

Does nginx, Traefik or Caddy already serve other pages on this server? Besfort can go behind it. Run `./setup.sh
--behind` in step 2, and [give your web server these settings](setup-other.md#behind-your-own-web-server).

## When something does not work

[When something does not work](problems.md) goes through what you can see and what to do, in the order of this guide.

## Other ways

[Other ways to set it up](setup-other.md): behind your own web server, with your own PostgreSQL, with Podman, without
Docker, and all settings of the app. It also says [what was tried](setup-other.md#what-was-tried), and on which
computers. People can [sign in with Google](google.md) too. That was only tried with a simulated Google.