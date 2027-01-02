# Threat model

This page is about the relay as it is in the repository today.

Scope: the relay with its tools that read, for FortiGate firewalls, network switches, Active Directory,
Microsoft Azure, Microsoft Entra ID, OPNsense, UniFi and Veeam, as a local MCP server, and `besfort review` with a connected FortiGate or a
[backup file](#a-backup-file). [Its files](#the-relays-own-files) and the
[connection to a server](#connection-to-a-besfort-server) have sections of their own.
So has the part that [changes a firewall rule](#changing-a-firewall-rule) after a person approved it. It is off by default.

## What we protect

| Asset | Why it matters |
|---|---|
| FortiGate API token | Read access to the whole firewall config |
| Passwords of the SNMP user of a switch | Read access to what the switch tells |
| Password of the Active Directory account | Sign-in to the domain as an ordinary user |
| Key for the app in Microsoft Azure, and the token it gives | Everything that the role Reader shows in the subscriptions, far more than the relay asks for. If the key was copied, [do the same as for Entra](entra-setup.md#7-a-new-key) |
| Key for the app in Microsoft Entra, and the token it gives | Everything that you let this app do in the directory. It can also add another key to the app. If it was copied, [do this](entra-setup.md#7-a-new-key). The relay needs no permission to sign in |
| OPNsense API key | Read access to rules, port forwards, Source NAT rules, gateways, VPNs, aliases and the settings of the interfaces. It can also read secrets in the settings of the internet line and the sign-in of a web page that fills an alias, and its rights allow a few actions besides reading. The relay leaves these secrets out of its answers and starts none of these actions. Keep the key as safe as a password |
| Secret of the application in Veeam, and the token it gives | With the role Backup Viewer: read access to jobs and backups. Keep it as safe as a password |
| UniFi API key | Read access to devices, connected clients, networks, and also to the passwords of the WiFi networks, which the relay never asks for. Keep it as safe as a password |
| Device config and state | Network layout, rules, VPN peers |
| The audit file | Proof of what the AI read, for the customer and auditors |
| The firewall itself | The relay may change it only after an approval, and only when that is turned on |

## Trust boundaries

```mermaid
flowchart LR
  M[Model and AI client<br/>untrusted input] -->|tool calls| R[Relay]
  R -->|GET only, and approved changes when turned on| F[FortiGate<br/>output treated as untrusted]
  R -->|SNMP, reads only| W[Switch<br/>output treated as untrusted]
  R -->|sign-in and search only| D[Domain controller<br/>output treated as untrusted]
  R -->|GET only, and approved changes when turned on| P[OPNsense<br/>output treated as untrusted]
  R -->|one POST to sign in, otherwise GET only| V[Veeam<br/>output treated as untrusted]
  R -->|one POST to sign in, otherwise GET only| E[Microsoft Entra ID<br/>output treated as untrusted]
  R -->|one POST to sign in, otherwise GET only| Z[Microsoft Azure<br/>output treated as untrusted]
  R -->|GET only| U[UniFi console<br/>output treated as untrusted]
  R --- S[(OS credential store)]
  R -->|only at the start, reads| O[(OpenBao or Infisical, if used)]
  R --> A[(Audit file)]
```

The model is not trusted: it can be steered by prompt injection. Device output is
not trusted either: a comment field can carry text written for the model.

## Threats and controls

| Threat | Control in code |
|---|---|
| Model or injected text makes the relay change the firewall | Write tools refused at startup; the HTTP transport of the tools that read allows only GET; read-only API profile on the device |
| The same for Active Directory | A gate on the connection lets only sign-in, search and sign-out through; an ordinary account without admin rights |
| The same for OPNsense, where the key itself could do more | The HTTP transport of the tools that read allows only GET without a body, and only addresses from a list in the code, with a fixed query. The right "System: Deny config write" makes OPNsense refuse changes to its settings |
| The same for Veeam, where nobody can sign in with GET | The relay only reads. To sign in at Veeam it sends one request, everything else are GET requests. The HTTP transport allows a POST only to the address of the sign-in and only with its one line of content, and otherwise only GET without a body for eight addresses, each with a fixed form of what may stand behind the `?`. The role Backup Viewer can only look |
| The token from Veeam leaks, or goes to somebody else | It is in memory only, in no file, log or error. The guard knows it, and the one before, and removes a text that holds one. It goes only to the server in the config: the certificate is pinned, from your own CA or trusted by the computer, with no proxy and no redirects |
| The same for UniFi, and somebody reads the password of a WiFi | The HTTP transport allows only GET without a body, and only the version and five lists with a fixed query. The details of a WiFi, with its password, are refused. Addresses of Ubiquiti's cloud are refused |
| The same for Microsoft Entra, where the app could be allowed to write | The relay only reads: one request to sign in, everything else is GET. The HTTP transport allows a POST only to the address of the sign-in and only with its five fields, and a GET without a body only for the users, the groups, the members of one group, three lists about admin roles, and one admin role by its ID, each with a fixed query or none. Only the ID of a group or a role and the place of the next page change in them, and all have a fixed form. No text from a question goes into an address. Both hosts stand in the code. The relay doesn't use a directory when it sees that the app may write, or may read more than four named permissions, or has an admin role. **It can't always see that.** Then it goes on, and the answer says what it doesn't know |
| The key or the token for Microsoft Entra leaks, or goes to somebody else | The key only signs and never leaves the computer. A signed text is good for 5 minutes. The token is in memory only. The guard knows all three and removes a text that holds one. They go only to Microsoft's two hosts, with no proxy and no redirects. The certificate of these hosts is checked with the authorities that the computer trusts, so whoever can add one there can get in between |
| An answer of Microsoft Graph leads the relay to another address with its token | The relay never uses the address of a next page as it came. Host, path and every field have to be those of the same list. Then it takes only the text for the place out of it, checks its characters and its length, and builds the address itself |
| A list from Microsoft Entra looks whole or sure, and isn't | A page or an entry that comes twice, one without an ID, or more than the relay reads is an error, never a shorter list. What Microsoft doesn't say is "not known", and is counted. Members whose names the app may not read are in the list and counted by kind. The answer says when a group hides its members, that apps can be missing, and that nobody found is no proof. For admin roles, a role for a part of the directory never looks like one for all of it. When Microsoft refuses the list of people who may switch on a role, or the members of a group with a role, that is "not known", and never nobody |
| The same for Microsoft Azure, where the app could be allowed to write | The sign-in, the key, the token and the next page are handled as for Microsoft Entra. A GET goes only to the subscriptions, and in each of them to the roles of the relay's own app and six lists of the network. The host stands in the code. The relay uses a subscription only when every role that Azure names for the app there is Reader. **It can't see all rights:** a role from Azure Lighthouse, a Key Vault or the directory is not in this list. Every status says so |
| Rules in Azure look closed or whole, and aren't | A list with a page missing, or an entry without its ID or its rules, is an error or named as not looked at. What the relay doesn't understand in a rule, and a service tag whose addresses it doesn't know, is "not judged" and never closed. Rules of Azure Virtual Network Manager come before all of these, and the relay doesn't read them. The answers say so |
| Passwords, hashes or recovery keys are read from Active Directory | Only attributes from a fixed list are asked for, the gate refuses others; descriptions that may hold a password are removed, but the relay can miss some |
| A name typed by a person or the model changes the search in Active Directory | Text goes into a search only in escaped form |
| Token leaks to the model or logs | Token in the OS store, or in an environment variable for a try in a terminal; config rejects unknown fields; errors never include the token; no token in URLs |
| Secrets in device output reach the model | Guard removes the values of fields named like a secret (password, PSK, API key, token, SNMP community), however the name is written, from results, also when the name stands in a field `name` or `key` beside a field `value`. From any text in results and errors it removes `ENC` values, private keys in the formats PEM, OpenSSH, PGP, SSH2, PuTTY and OpenVPN (also when the end is missing or the lines are entries of a list), bearer tokens, signed tokens (JWT), keys of AWS, GitHub, GitLab, Slack and `sk-` keys, addresses with a password in them, what stands behind a name, such as `password=...`, also from the names of fields, and the secrets in lines of a configuration, such as `username admin secret 5 ...`. **A private or preshared key of WireGuard looks like a public one.** So it is removed only when its name stands in the text, such as `PrivateKey = ...`, or on the field. Alone in a field such as `comment`, it goes out. So does a private key in a format that isn't listed here, such as one of age or minisign. It removes invisible characters first, checks exactly what goes out, and nothing changes it afterwards |
| `read_settings` shows a password | A value goes out only from a field that the device or the list in the code describes, that isn't marked as a secret, and whose name doesn't sound like one or is known to be harmless. Everything else is named or marked without its value. After that comes the guard, as for every tool |
| A device, an error or a person puts one of the relay's own keys into a text | The relay knows the keys it uses. It removes a text that holds one, however ordinary it looks, from answers, the errors of a call and the audit file, also in base64, in hex, in UTF-16, or with `%41` or `\x41` for a letter. It also finds a key in wide letters, with combining marks, and in the look-alike letters that the guard knows, which are not all there are. This works for keys with at least 8 characters that are not one character repeated |
| The AI provider gets to know users and public addresses of a FortiGate, the people in Microsoft Entra, the names of connected clients of a UniFi console, or addresses in names and messages of Veeam | Only with `hide_users_and_public_addresses`: each one gets a stand-in, and comments of a FortiGate and descriptions of groups in Microsoft Entra are left out, in answers, errors and the list of devices. **Names that somebody typed still go out**, also names of accounts in a message of Veeam, such as `OFFICE\anna`, and a person's name in the name of a group or an admin role in Microsoft Entra or of a WiFi or an access point of UniFi, and an unusual way to write an address can be missed. See [the guide](fortigate-setup.md#keep-users-and-public-addresses-in-the-company) and the ones [for Veeam](veeam-setup.md#keep-users-and-public-addresses-in-the-company), [for Microsoft Entra](entra-setup.md#keep-users-and-public-addresses-in-the-company) and [for UniFi](unifi-setup.md#keep-names-and-public-addresses-in-the-company) |
| Prompt injection through device text (comments, names) | Guard removes instruction-like text and tells the model it did. When only a name in a sentence of the relay is the reason, it removes the name and says so in the same way |
| Man in the middle between relay and FortiGate or domain controller | Certificate pinned by SHA-256 or own CA, with neither of them checked with the authorities the computer trusts; no skip-verify option; no proxy; no redirects; Active Directory only over LDAPS |
| The keys of the devices are in OpenBao or Infisical, and somebody in between or a wrong setting gets at them | Only `https://`, with the same rules for the certificate as for a FortiGate; no proxy; no redirects; a name can't lead out of its folder; the relay keeps the keys in memory only; no error quotes an answer; the secret that opens it can't be set for a device too. What the relay may read there is up to the policy or role there |
| Model or injected text makes the relay change a switch | The relay's own SNMP code builds only Get, GetNext and GetBulk; a read-only user on the switch |
| Any other device with SNMP offers a list of its programs, with the passwords that they were started with | The relay takes only a fixed list of standard tables into an answer, and this one is not in it. It asks such a device for one row at a time, so no answer reaches far behind the end of a table |
| The model tries paths of a device that the relay has no reader for, and one of them changes something | Only GET, only to the one address in the config, checked again right before it goes out. No path that sounds like doing something, none for a whole configuration, no single saved backup entry, and no certificate, key or backup file. 20 new paths, then a pause. **No list of words can know every such path: what protects the device is a key that can only read, and the [guide](api-device-setup.md) says so** |
| An answer of such a device has a password in a field that the relay doesn't know | The guard works as for every device, and each answer says that a password can be in it. When the certificate shows a device with a reader of its own, the answer adds a note pointing to that reader; a device that already stands in the config with its own reader is refused. One with a certificate of yours isn't recognized |
| The relay is used to look through a network | [`besfort search`](search.md) is a command on the relay's computer: it is no tool, and a server can't ask for it. Private IPv4 only, at most 4,096 addresses, no password tried, nothing stored |
| Somebody between relay and switch reads or changes the answers | SNMPv3 with sign-in (SHA-2, or SHA-1 when the config says so for a switch) and encryption (AES). Wrongly signed, old and foreign answers are not used. SNMPv2c only with a setting for each switch, and `check` and the status say that it is readable. A config with a field twice is refused, because one switch could get the settings of another |
| A switch sends endless, huge or broken answers | At most 250,000 rows and 32 MB for one call, where a row with a long name counts as several. Only two calls at a time work on more than 10,000 rows, and a search over all switches on two such tables. A time limit, no table read in circles. What is not complete is an error, never a shorter list |
| Model floods the device with calls | Rate limit (300 calls a minute in all, 60 for one person or device. With many devices up to 1,200 in all and 600 for one. People who ask the same device share its limit. `calls_per_minute` sets one number for all together, which one person can use up. AI clients that share a relay on its computer count as one person), at most 500 sites of a UniFi console in one answer, paging with a cap of 500 items, a cap for one answer of 32 MB, 50,000 entries, 300,000 objects and 1,500,000 values, work on two large answers at the same time, no name of more than 1,000 bytes in a finding, result cap 256 KB, error messages cut at 2,000 bytes, a minute to look for secrets in one answer |
| Audit lines edited, extended or deleted afterwards | Hash chain over RFC 8785 JSON; a line may hold nothing besides its event; relay refuses to append to a broken chain; `audit verify`. If you need proof, [copy the file to another machine](#what-is-your-part) |
| An answer comes from another FortiGate than the one that was meant | With more than one in the config, a tool asks for the name and never guesses. Each has its own address, token and pin or CA. The answer and the audit line name it |
| A refused token, asked again and again, makes the FortiGate block the relay's address | The relay tries a refused token at most once more by itself, after 5 minutes |
| Veeam refuses the sign-in, or doesn't take the token it gave | The relay tries a refused sign-in again after 5 minutes, and waits twice as long after each further refusal, up to an hour. A refusal counts also when the call that asked has ended before it came. When a token is no longer taken, it signs in once more for this question, and then stops |
| A backup looks good that isn't | A run counts as good only when it is over, not canceled, and Veeam says "Success" everywhere. A state or result that the relay doesn't know is "not known". Runs of copies, backups of logs, parts of a machine and every kind that isn't a backup by its name are counted on their own. A job that runs now has no good result. A list has to hold as many entries as Veeam says, and each part has to begin where the one before ended, or there is no answer. Times of copies and jobs without a time zone are not known. Those of runs are taken for the server's own time, and a note says so. With clocks that differ by more than 15 minutes, no time is known. A copy counts as good only when it is a backup by its type, and Veeam calls it neither corrupted nor incomplete and marks it as clean. A snapshot isn't one. A machine without a good copy is named, and so is one that the relay could not ask for. A search that finds nothing says that this proves nothing. **No answer proves that a restore works,** and the relay believes what Veeam says |
| A computer without a backup looks as if it had one | The relay compares names and says so. "In a backup" is only the same name, or the only one with this host when one side has no domain, and then the name in Veeam stands beside it. The same name in another domain, one machine in Veeam for two computers, one that only holds the name, or something that isn't surely a machine, such as a file share, a database or a template, is "maybe" and stands beside it, and a machine without any copy is named as that. "Not found" comes first, and the answer says that it is no proof. A name in Veeam that the relay hides is compared with none, and counted |
| A machine looks as if it had copies in two places, and has them in one | A second place counts only when Veeam names its storage and the newest copy there is a good one and not older than 8 days. Two parts of a larger storage are one place. Two entries that can be the same machine, and a storage with a part for older copies, stand under "not checked". Whether two places are really apart, the relay can't see, and says so |
| Storage for backups looks as if it had room, or as if it were full, and nobody knows | Capacity, free and used space are "not known" when Veeam sends no number or one that can't be right, and never 0 instead. What is offline or not known comes first, before the answer is cut into parts, and is counted. A part of a larger place is named as one, with a note that the relay doesn't know whether it is in maintenance or sealed. The relay doesn't decide from when on a place is nearly full. It believes the numbers of Veeam, and those of a place that is offline can be old |
| Call runs without an audit line | Result withheld if the audit write fails |
| Malicious dependency | Few dependencies, all permissive licences, licence check and govulncheck in CI |
| Text from a device or its certificate steers the terminal of the person who runs `besfort` | `check`, `fingerprint` and `review` pass device text through the guard. No command that prints for people prints control characters; `mcp` speaks JSON to the AI client |

## Changing a firewall rule

Off until an administrator [turns it on](change-rules.md).

| Threat | Control in code |
|---|---|
| It is on without anybody wanting it | Without `changes.json` there is no tool for it, no second key is read, and nothing can be approved |
| Somebody turns changes on from the chat or from the server | `changes on` and `changes off` are commands and no tools. They work only as root, and turning on only in a terminal |
| A key that is wrong or can do too much is taken for changes | `changes on` compares it with the key for reading, and asks the device with GET only what it may read. It stops when a right is missing, and names what it finds too many in a few areas that a change doesn't need. Whether the key may write, it can't say |
| Changes go on after somebody turned them off | The relay reads `changes.json` again right before a change begins. A device that isn't in it, or a file that it can't use, means no change. `changes off` also ends those that wait |
| So many changes wait that nobody can look through them | At most 100 for each person, and each one ends after its time |
| Model or injected text makes the relay change a rule | The tool only prepares. The change starts with the signature of a passkey that root added, or at a terminal of the relay's computer |
| A change starts without an approval | The relay checks the signature of a passkey that was added at its computer, or asks for a fresh code in a terminal there after clearing pending input. With `"only_at_the_relay": true` in `changes.json`, a passkey is not enough |
| A passkey counts on a page of another address, such as the parent domain | Each passkey counts only at the address that stands at it in `changes.json`, or at the one of the app when none stands there. The relay compares the whole address and the hash of the host name. After the last day in the file, a passkey without an address of its own is none |
| One person alone makes a change that needs two | With `"signatures": 2` in `changes.json`, the relay starts a change only after the one who asked and another person signed the same text. It checks both signatures itself when the second one comes, so a server can't say that somebody signed. A passkey that was taken away since doesn't count, and the page of a change that waits doesn't name its owner as a signer. When enough people signed and the change did not start, its text changes: it says which attempt it is. It then starts only with a new signature of this text by one of the two, and never with the old ones alone. An administrator at the relay's own computer can still approve alone, and the text of the change says so. With `"only_at_the_relay": true` next to it, only an administrator approves, and no second person is needed. With another number of signatures, nobody can approve what waits, until the number is back. |
| One passkey counts as two people | The relay compares the public keys themselves, and not their IDs or how they are written. `approver add` refuses a key that another person has. With the same key under two people in `changes.json`, changes are off, and the error names both entries |
| Somebody changes a setting of a FortiGate that nobody wanted the relay to touch | Besides rules, addresses and services, the relay changes nothing without `"any_setting": true` for this device in `changes.json`. It reads the file again right before the change. `besfort changes on` never adds this line, and takes it out for the device that gets a new key |
| A change of a setting gives somebody rights, shows a secret, runs a command or restarts the FortiGate | Accounts, sign-in, high availability, certificates, license, firmware, commands and access to the FortiGate itself are refused by the name of the table, by the name of the field, and by what the field points to. The names have to be exactly those that the FortiGate itself uses, so a short form, another spelling or a nested form is refused. The FortiGate shows nothing before it is in use. So the relay reads a new entry right after it was added, and deletes it again when something from these lists is in it. The last check before the line looks at the table and at every field again. A newer FortiOS can have a table or a field that these lists don't know, so give the second key only the rights that it needs. For a change, the relay reads the whole entry. It takes secrets out before anything goes into the preview, the backup or the record |
| A deleted entry is missed, or can't come back | The relay asks the FortiGate what uses the entry, before the preview, before the start and right before the request. In use, or when the FortiGate doesn't say, it sends nothing. It also deletes no entry that it could not make again under the same name or number, or without a field that a new one needs. The preview and the backup have the values. When one of them is hidden, the first line says that the entry can't come back complete. A mark in place of a hidden value never goes to the FortiGate |
| A change of a setting cuts the relay off | The relay can't prevent that, and doesn't take the change back by itself. The first lines of the preview say so before the approval. The relay sends the change only once, and looks how it ended when it reaches the FortiGate again. It never changes the serial console, so that way in stays as it was |
| A comment holds a sign that can't be shown | The relay refuses to change this comment, or to write such a one |
| The device has a version, or a rule a field, that the relay doesn't know | The preview says so before the approval, and names the field without its value. When something is changed or moved, the field stays as it is. |
| A field that says what a rule does, where it stands or whether it lets the relay through is missing, or has a form that the relay doesn't know | The relay changes nothing |
| The key that reads can change something, because it is the same one under two names | The relay compares the keys themselves. When a FortiGate has one key for both, changes are off, and the log names the device. Everything is read with the first key, and the second one only sends the change |
| The key for reading may not read everything, so a change is made from half a list | FortiOS marks such an answer. The relay prepares and sends nothing then |
| An approval is used twice, or late | A preview can be approved once, within 24 hours after it was made, or within 10 days when two people have to sign. Right before the change, the relay reads the rule again and compares it. The passkey and the device have to be in `changes.json` then. The relay reads this file again each time |
| Somebody changes an address, a service, an alias or an interface that the rule uses, between the preview and the approval | The relay compares what is in them, down to the last member of a group. Is one different, it sends nothing |
| An alias goes away while a rule, another alias or address translation on an OPNsense still uses it | The relay reads the rules, the aliases and the Source NAT rules before it deletes an alias, and again right before it sends that. When one uses the alias, or when it can't read all of them, it sends nothing. For the other kinds of address translation, OPNsense itself refuses |
| The address of a list that an OPNsense fetches holds a key, or the list holds something that nobody expects | The relay changes only addresses without a sign-in, a `?` and a part that looks like a key, and keeps no other one. The preview says that nobody sees what is in the list, and that it can change without an approval. When a rule with this list could be about the relay's own way, the relay refuses |
| A closed interface gets its first rule by mistake | On an OPNsense, the preview says when no rule in the new form names the interface yet. When the interface is gone by the time of the approval, the relay changes nothing |
| A change closes the way of the relay | On an OPNsense, the relay refuses a rule when its port can be the relay's own or one that tunnels often use |
| Another user of the relay's computer approves | The relay makes the folder of the changes for its own user only, and its config has to belong to root |

## The relay's own files

Other people can have an account on the same computer. They must not read a token, and they must not
choose which device or certificate the relay trusts.

| Threat | Control in code |
|---|---|
| Another user reads a token | It is never in the config. macOS: the Keychain of the person. Windows: encrypted with DPAPI, in a folder that only this person can open, or for the service only Administrators and the system itself. Linux service: encrypted by `systemd-creds` in a folder that only root can open, and systemd hands it to the service alone. **In a container nothing encrypts it:** only the rights of the folder protect it, and the relay refuses its own key when everybody can read it. With the [extension](claude-desktop-extension.md), Claude Desktop keeps the token and hands it to the relay in an environment variable. The relay takes it out of there at once, so no program it starts gets it. But other programs of the same person can read what a process was started with |
| An AI client on Linux, or a command it runs, takes the token | With [`besfort-mcp.socket`](linux-ai-client.md) the relay runs as another user. The client's side, `besfort mcp --socket`, reads neither config nor token. Only root can change the config, so nobody can point the token at another address. The socket takes only the person that root named. None of this holds for a person who can become root without a password, for example through the group `docker` |
| The same on a Mac | With [`ai.besfort.mcp.plist`](mac-ai-client.md) the relay runs as another user there too. Its token is in a file that only root and that user can open. **Nothing but FileVault encrypts it,** and a backup of the Mac has it too. The program, the config and the token are in a folder that only root can change |
| The same on Windows | With [`besfort mcp --listen`](windows-ai-client.md) the relay runs as SYSTEM. Its token is encrypted, and only SYSTEM and Administrators can open it. The rights of a folder say who gets to the socket. The relay doesn't start when that folder belongs to somebody else, or is open to a group that Windows made, such as Users or Domain Users. **It can't see who is in a group that somebody made.** The 32 places for AI clients have no time limit, so a person who may ask can keep others out. The relay looks only at that folder, not at the ones above it. The guide puts it into `C:\Program Files`, where only an Administrator can make one. **An account that is an Administrator can still get there** when the person says Yes to a window of Windows |
| Somebody gets the key for Microsoft Entra or Azure while it is made | `besfort entra-key` makes it on this computer and hands it straight to the store above: never on the screen, in an argument of a program or in a file that nothing encrypts. In a container there is no such place, so there it refuses. It replaces no key and no file. When the certificate can't be written, no key is stored, and when the key can't be stored, the certificate goes away again |
| Another user finds the token of an older version, which stored it more openly on Windows | The relay doesn't use that copy. It says to make a new token. Storing it deletes the old copy, or says that it is still there and how to delete it |
| Another user on Windows gives the service a config, a CA or an audit file of their own | The service closes its own folder for everybody else. It uses a config or a CA from another folder only when it belongs to Administrators or the system. It uses an audit file in its own folder only when it belongs to them and nobody else can change it |
| A fault in the relay is used to get at the computer | On Linux the service has an account of its own without special rights. It can write only into its own state folder, and doesn't see the home folders |

On macOS and Linux the relay creates its folder for its own user only. It doesn't check who else can
change a folder or a file that was there before.

## A backup file

`besfort review --backup` reads a file from a FortiGate, and `besfort compare` reads two. Somebody else may have written them.

| Threat | Control in code |
|---|---|
| Secrets in the file get into the report or a message | The relay keeps only the settings that the review needs. From one it doesn't know, it takes the name and not the value. An error names the line and quotes nothing. Of an admin, the relay reads only named settings, never an e-mail address or a phone number. Of a password or an SSH key it keeps only that there is one. A line with more values than its setting can have ends the reading, because it can hold a piece of the next line. The report passes the same guard as an answer of a device |
| A made-up file keeps the relay busy or fills the memory | 32 MB, 20,000 entries of a kind (50,000 for addresses), 5,000 names in a line, 500,000 names in all lists, 4,096 bytes for a name or value. Beyond that, the relay refuses the file. With too many address objects or members of their groups, it leaves out only these, and says so if a policy needs them. Ctrl-C stops a review |
| A damaged or unknown file looks like a safe firewall | A file that can't be read completely gives no report at all, except when only the address objects or their groups are too many. If a policy needs them, that stands under "not checked", and so does what a backup can't show. FortiOS puts every name in quotes, so a name without them counts as damage |
| `besfort compare` shows a password, or says that nothing changed when it can't know | It shows only values of settings on a list. Every other setting is only named, and entries of other parts are only counted. A name of a part or a setting that only one file has is shown only when the whole name is on a list. Otherwise the report gives its line. Where a setting holds an address, a number or a word of FortiOS, nothing else is shown, also in quotes, and a number is shown only for settings that hold one. A line with more words than its setting can have ends the reading. Two stored passwords or keys are never compared, and the report says how many there are. The report passes the guard. **What stays:** a password that somebody wrote into a name or a comment can be shown when the guard doesn't recognize it. In a damaged file, a number of a few digits behind a setting such as a port can be the end of something else. The same goes for a damaged file in which the rest of a password in quotes stands behind a setting that holds names or a comment |

Nothing proves that a backup is complete or comes from your FortiGate. The review says what is in the file.

## Connection to a Besfort server

`besfort connect` and `besfort run` connect the relay to a Besfort server
([guide](connect.md)). The relay opens the connection, so no port has to be opened on its network.

| Threat | Control in code |
|---|---|
| Someone pretends to be the server | HTTPS with a checked certificate, TLS 1.2 or newer, no option to skip it, no redirects. Plain HTTP works only with a server on the same computer. The relay keeps its own copy of the certificate authority you name, so nobody can change it in your file later |
| Someone pretends to be the relay | Ed25519 key made on the relay; the private half never leaves it. The relay signs a fresh random challenge for every connection |
| The relay's key leaks | It is kept where the device credentials are and never written to the config, the log or the terminal. No device gets it: a credential of a device can't have its name. `besfort disconnect` deletes it |
| A one-time code is lost or shown to somebody else | The code goes out only after the certificate was checked, and only when this computer can keep the key |
| A recorded answer is used again, or at another server | The challenge, the server's address and the relay's id are part of what is signed. The server takes its address from its settings, not from the request |
| A one-time code is used twice | The place that keeps the codes must use one up in a single step. That is up to the server, this package only passes the answer on |
| A tool that is marked as a write is offered or called | The relay does not start with one, and the server refuses a relay that offers one. Both ends refuse a call to a tool that was not offered or is marked as a write. A change that is approved over this connection needs the signature of a passkey |
| Broken, huge or endless messages | 4 KB before the relay is known, 465 KB to the relay, 2 MB to the server, 500 tools, 500 devices, 1 MB and 100 texts in a result. A message or a first request that does not end is cut off. A relay has one connection at a time: a new one ends the one before, and the relay's log says so |
| Too many or endless calls | 16 calls at a time and 2 minutes for a call. Each end keeps these limits by itself. On the relay, a call counts until it has stopped and its result is sent |
| An AI client asks for a device that the server doesn't let it read | The server names the allowed devices with the call. The relay checks them before any connector gets the call, fills in the device when only one is possible, never names another one, and withholds a result when a tool asks another device all the same. A tool that has no argument for the device is refused, except `list_devices` and `list_end_dates`: these two leave out every other device by themselves, and ask none of them. The server sends such a call only to a relay that says it can do this, and drops an answer about another device. |
| Someone guesses settings from what the relay says about a finding | For a review, a server can ask what each finding is about, such as `policy 3` or `user anna`, and gets a fingerprint of the settings that the check looked at. A secret is mixed in that only this relay has, so nobody can try out values against it. An AI client on this computer never gets these fields, and through a server only when that server passes them on |
| An old call runs, or an old result arrives, after a cut | The relay cancels its calls when the connection ends and sends no late result. For each FortiGate, at most one question whose call was stopped goes on, only reading and only up to its time limit. No stopped call gets its answer. It shows the relay whether the key is right, and a question for the status that comes meanwhile can wait for it. A sign-in at Veeam goes on in the same way. The server keeps no calls for later |

A call from a server passes the same steps on the relay as a local one: rate limit, output guard and
audit line. A call that is canceled, or ends with the
connection, has an audit line too. So does one the relay
refuses, for example for a tool that it does not offer, or with
arguments that are no clean JSON or too long for the line. At most 20
denied calls a minute get a line of their own, so that nobody can fill the disk with them. The last
of these lines says that the rest are only counted, and one more line gives the number.

The audit file keeps the arguments of a call without the secrets that somebody put into them, by the
same rules as for results. When a tool crashes, the log says what kind of crash it
was and where, not its text, which could quote a device.

The audit line and the result say which device was asked, also when the caller left it out because
there is only one, and when the call fails. A call that concerns no
single device names none, and so does one the relay refuses.

The person and the connection in a call are what the server says, and so are they in the audit
line. The relay checks and cuts these
texts like the name of a local AI client.

While it is connected, the relay checks its devices about once a minute and tells the server their name,
type, address and software version, since when each one answers or not, why it doesn't, and a note if there is one, for example about its version. The reason is the text that an
AI client gets for the same error. It sends no credentials
and nothing else about a device. The checks are no calls, so they have no audit line. The texts pass the output guard.

Does a company proxy open HTTPS connections? Then [let the address of your server past it](connect.md#behind-a-company-proxy).

## What is your part

- **The relay's computer:** let only administrators you trust sign in there, and keep the config and `ca_file` on a drive
  of the computer itself. Does your AI client run commands? Then give the relay a user of its own, on
  [Linux](linux-ai-client.md), [a Mac](mac-ai-client.md) or [Windows](windows-ai-client.md), so that the client can't read
  the keys.
- **The audit file:** the relay never deletes anything in it. It holds the names that somebody asked for, and with a
  server also who asked. To begin a new one, stop the relay and move the file away. When the disk is full, the relay gives
  no more answers from devices.
- **Do you need the audit file as proof?** Then copy it to another machine, or keep the text there that
  `besfort audit verify` shows, and [compare it later](problems.md#the-record-of-calls).
- **Comments and names on your devices:** write no passwords into them. The filter doesn't recognize every password.
- **Answers:** text from a device can still try to influence the AI. So compare important answers with the device.
- **Switches:** use SNMPv3 where the switch has it, because SNMPv2c is not encrypted. Give each switch
  [long random passwords of its own](switch-setup.md).

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
