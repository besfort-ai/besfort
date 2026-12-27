# Threat model

This page is about the relay as it is in the repository today.

**Not in v0.5.0:** the tool `list_end_dates`, which asks all devices when their certificates end and a FortiGate also about its licenses and other certificates, hiding the names of connected clients of a UniFi console, Microsoft Azure, the list of what is open to the internet in the review of a FortiGate and of an OPNsense, and
which machines have all their copies in Veeam in one place, with the list of backups that the relay reads for it.

<!-- Is something here newer than the newest release? It belongs into the list above, in the order of the alphabet. Nothing newer? Take the list out. -->

Scope: the relay with its read-only tools for FortiGate firewalls, network switches, Active Directory,
Microsoft Azure, Microsoft Entra ID, OPNsense, UniFi and Veeam, as a local MCP server, and `besfort review` with a connected FortiGate or a
[backup file](#a-backup-file). [Its files](#the-relays-own-files) and the
[connection to a server](#connection-to-a-besfort-server) have sections of their own.

## What we protect

| Asset | Why it matters |
|---|---|
| FortiGate API token | Read access to the whole firewall config |
| Passwords of the SNMP user of a switch | Read access to what the switch tells |
| Password of the Active Directory account | Sign-in to the domain as an ordinary user |
| Key for the app in Microsoft Azure, and the token it gives | Everything that the role Reader shows in the subscriptions, far more than the relay asks for. A stolen key is handled [as for Entra](entra-setup.md#7-a-new-key) |
| Key for the app in Microsoft Entra, and the token it gives | Everything that you let this app do in the directory. With the key, somebody can also add another key to the app, so [after a theft the app has to go](entra-setup.md#7-a-new-key). The relay needs no permission to sign in |
| OPNsense API key | Read access to rules, port forwards, gateways, VPNs, aliases with the sign-in of a web page that fills one, and every setting of the interfaces, which can be a secret for the internet line. It can also make the firewall load its saved rules, routes and interfaces again and end VPN connections, because OPNsense has no key that can only read |
| Secret of the application in Veeam, and the token it gives | With the role Backup Viewer: read access to jobs and backups. By Veeam's guide, an application can also set itself a new secret, and then the relay's own no longer works |
| UniFi API key | Read access to devices, connected clients, networks, and also to the passwords of the WiFi networks, which the relay never asks for. We don't know whether UniFi refuses changes with a view-only key |
| Device config and state | Network layout, rules, VPN peers: useful to an attacker |
| The audit file | Proof of what the AI read, for the customer and auditors |
| The firewall itself | Must never change because of the relay |

## Trust boundaries

```mermaid
flowchart LR
  M[Model and AI client<br/>untrusted input] -->|tool calls| R[Relay]
  R -->|GET only| F[FortiGate<br/>output treated as untrusted]
  R -->|SNMP, reads only| W[Switch<br/>output treated as untrusted]
  R -->|sign-in and search only| D[Domain controller<br/>output treated as untrusted]
  R -->|GET only| P[OPNsense<br/>output treated as untrusted]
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

| Threat | Control in code | Test |
|---|---|---|
| Model or injected text makes the relay change the firewall | Write tools refused at startup; HTTP transport allows only GET; read-only API profile on the device | `TestWritesFailClosed`, `TestOnlyGET` |
| The same for Active Directory | A gate on the connection lets only sign-in, search and sign-out through; an ordinary account without admin rights | `TestGate`, `TestConnector` |
| The same for OPNsense, where the key itself could do more | The HTTP transport allows only GET without a body, and only nine addresses with a fixed query. The right "System: Deny config write" makes OPNsense refuse changes to its settings | `TestGate`, `TestConnector` |
| The same for Veeam, where nobody can sign in with GET | The relay only reads. To sign in at Veeam it sends one request, everything else are GET requests. The HTTP transport allows a POST only to the address of the sign-in and only with its one line of content, and otherwise only GET without a body for seven addresses, each with a fixed form of what may stand behind the `?`. The role Backup Viewer can only look | `TestOnlyTheSignInAndGET`, `TestConnector` |
| The token from Veeam leaks, or goes to somebody else | It is in memory only, in no file, log or error. The guard knows it, and the one before, and removes a text that holds one. It goes only to the server in the config: the certificate is pinned, from your own CA or trusted by the computer, with no proxy and no redirects | `TestNothingOfTheSignInIsShown`, `TestOwnToken`, `TestRedirects`, `TestCertificate`, `TestOnlyTheSignInAndGET`, `TestVeeamOnly` |
| The same for UniFi, and somebody reads the password of a WiFi | The HTTP transport allows only GET without a body, and only the version and five lists with a fixed query. The details of a WiFi, with its password, are refused. Addresses of Ubiquiti's cloud are refused | `TestGate`, `TestConnector`, `TestConfig` |
| The same for Microsoft Entra, where the app could be allowed to write | The relay only reads: one request to sign in, everything else is GET. The HTTP transport allows a POST only to the address of the sign-in and only with its five fields, and a GET without a body only for the users, the groups, the members of one group, and three lists about admin roles, each with a fixed query. Only the ID of a group and the place of the next page change in them, and both have a fixed form. No text from a question goes into an address. Both hosts stand in the code. The relay doesn't use a directory when it sees that the app may write, or may read more than four named permissions, or has an admin role. **It can't always see that:** the form of the token can change, and a role can be missing in it. Then it goes on, and the answer says what it doesn't know | `TestOnlyTheSignInAndGET`, `TestAddressesOfTheLists`, `TestAddressesOfTheAdmins`, `TestWhatTheListsAskFor`, `TestRights`, `TestPermissionsInTheStatus`, `TestOddTokens` |
| The key or the token for Microsoft Entra leaks, or goes to somebody else | The key only signs and never leaves the computer. A signed text is good for 5 minutes. The token is in memory only. The guard knows all three and removes a text that holds one. They go only to Microsoft's two hosts, with no proxy and no redirects. The certificate of these hosts is checked with the authorities that the computer trusts, so whoever can add one there can get in between | `TestNothingOfTheSignInIsShown`, `TestWhatGoesOut`, `TestRedirects`, `TestCertificateOfMicrosoft`, `TestEntraFromTheKeyToTheAnswer` |
| An answer of Microsoft Graph leads the relay to another address with its token | The relay never uses the address of a next page as it came. Host, path and every field have to be those of the same list. Then it takes only the text for the place out of it, checks its characters and its length, and builds the address itself | `TestNextPage`, `TestNextPageOfTheAdmins` |
| A list from Microsoft Entra looks whole or sure, and isn't | A page or an entry that comes twice, one without an ID, or more than the relay reads is an error, never a shorter list. What Microsoft doesn't say is "not known", and is counted. Members whose names the app may not read are in the list and counted by kind. The answer says when a group hides its members, that apps can be missing, and that nobody found is no proof. For admin roles, a role for a part of the directory never looks like one for all of it. When Microsoft refuses the list of people who may switch on a role, or the members of a group with a role, that is "not known", and never nobody | `TestIncompleteLists`, `TestUsers`, `TestGroups`, `TestMembers`, `TestOddMembers`, `TestTokenEndsInTheMiddle`, `TestOddAdmins`, `TestValuesOfAdmins`, `TestEligibleAdmins`, `TestAdminsWithoutPermissions`, `TestAdminGroupsThatHide`, `TestAdminGroupsClosedInside`, `TestAdminGroupReadOnce`, `TestNewAdminGroupInside`, `TestAdminGroupInUpperCase`, `TestRandomAdmins`, `TestAdminGroupForAPart`, `TestAdminSearchWithoutNames`, `TestAdminRolesWithoutNames`, `TestMembersOfAdminGroupsInASearch` |
| The same for Microsoft Azure, where the app could be allowed to write | The sign-in, the key, the token and the next page are handled as for Microsoft Entra. A GET goes only to the subscriptions, and in each of them to the roles of the relay's own app and four lists of the network. The host stands in the code. The relay uses a subscription only when every role that Azure names for the app there is Reader. **It can't see all rights:** a role from Azure Lighthouse, a Key Vault or the directory is not in this list. Every status says so | `TestOnlyTheseLists`, `TestConnector`, `TestRoles`, `TestAzureFromTheKeyToTheAnswer`, `TestAzureCheckSaysWhatIsWrong` |
| Rules in Azure look closed or whole, and aren't | A list with a page missing, or an entry without its ID or its rules, is an error or named as not looked at. What the relay doesn't understand in a rule, and a service tag whose addresses it doesn't know, is "not judged" and never closed. Rules of Azure Virtual Network Manager come before all of these, and the relay doesn't read them. The answers say so | `TestReviewRules`, `TestReviewSubscriptions`, `TestPublicAddresses`, `TestCommonForm`, `TestHides` |
| Passwords, hashes or recovery keys are read from Active Directory | Only attributes from a fixed list are asked for, the gate refuses others; descriptions that may hold a password are removed, but the relay can miss some | `TestGate`, `TestConnector`, `TestDescriptions` |
| A name typed by a person or the model changes the search in Active Directory | Text goes into a search only in escaped form | `TestSearchTricks` |
| Token leaks to the model or logs | Token in the OS store, or in an environment variable for a try in a terminal; config rejects unknown fields; errors never include the token; no token in URLs | `TestBadToken`, config tests |
| Secrets in device output reach the model | Guard removes the values of fields named like a secret (password, PSK, API key, token, SNMP community), however the name is written, from results, also when the name stands in a field `name` or `key` beside a field `value`. From any text in results and errors it removes `ENC` values, PEM private keys, bearer tokens, signed tokens (JWT), keys of AWS, GitHub, GitLab, Slack and `sk-` keys, addresses with a password in them, what stands behind a name, such as `password=...`, also from the names of fields, and the secrets in lines of a configuration, such as `username admin secret 5 ...`. It removes invisible characters first, checks exactly what goes out, and nothing changes it afterwards | `TestStripsSecrets`, `TestSharedSecrets`, `TestNameBesideValue`, `TestText`, `TestLines`, `TestOutputStaysTheSame`, `TestChecksFieldNames`, `TestOddDeviceText`, `TestBrokenHTTP`, `TestUnexpectedJSON`, `TestRefusedCertificate`, `TestFailedReviewIsChecked` |
| A device, an error or a person puts one of the relay's own keys into a text | The relay knows the keys it uses. It removes a text that holds one, however ordinary it looks, from answers, the errors of a call and the audit file, also in base64, in hex, or with `%41` or `\x41` for a letter. This works for keys with at least 16 letters and digits | `TestOwnKeyNeverPasses`, `TestKeyThatComesBack` |
| The AI provider gets to know users and public addresses of a FortiGate, the people in Microsoft Entra, the names of connected clients of a UniFi console, or addresses in names and messages of Veeam | Only with `hide_users_and_public_addresses`: each one gets a stand-in, and comments of a FortiGate and descriptions of groups in Microsoft Entra are left out, in answers, errors and the list of devices. **Names that somebody typed still go out**, also names of accounts in a message of Veeam, such as `OFFICE\anna`, and a person's name in the name of a group or an admin role in Microsoft Entra or of a WiFi or an access point of UniFi, and an unusual way to write an address can be missed. See [the guide](fortigate-setup.md#keep-users-and-public-addresses-in-the-company) and the ones [for Veeam](veeam-setup.md#keep-users-and-public-addresses-in-the-company), [for Microsoft Entra](entra-setup.md#keep-users-and-public-addresses-in-the-company) and [for UniFi](unifi-setup.md#keep-names-and-public-addresses-in-the-company) | `TestNobodyLeavesTheRelay`, `TestHideInAText`, `TestHideInAnError`, `TestHideInAQuestion`, `TestAskWithAStandIn`, `TestHideInAResult`, `TestOneDeviceHides`, `TestHide`, `TestNamesOfMachines`, `TestNamesOfStorage`, `TestHiddenPeople`, `TestHiddenAdmins`, `TestEntraHides`, `TestNamesStayAtHome` |
| Prompt injection through device text (comments, names) | Guard removes instruction-like text and tells the model it did. When only a name in a sentence of the relay is the reason, it removes the name and says so in the same way | `TestRemovesInstructions`, `TestChecksFieldNames`, `TestErrorsPassTheGuard`, `TestUncheckableResult`, `TestListAndCall`, `TestReviewSaysWhatItLeftOut` |
| Man in the middle between relay and FortiGate or domain controller | Certificate pinned by SHA-256 or own CA, with neither of them checked with the authorities the computer trusts; no skip-verify option; no proxy; no redirects; Active Directory only over LDAPS | `TestPinMismatch`, `TestNoPinNoCA`, `TestConnection` |
| The keys of the devices are in OpenBao or Infisical, and somebody in between or a wrong setting gets at them | Only `https://`, with the same rules for the certificate as for a FortiGate; no proxy; no redirects; a name can't lead out of its folder; the relay keeps the keys in memory only; no error quotes an answer; the secret that opens it can't be set for a device too. What the relay may read there is up to the policy or role there | `TestWhatGoesWrongWithOpenBao`, `TestNoProxy`, `TestNameStaysInItsFolder`, `TestOpenBao`, `TestWhatGoesWrongWithInfisical`, `TestInfisical` |
| Model or injected text makes the relay change a switch | The relay's own SNMP code builds only Get, GetNext and GetBulk; a read-only user on the switch | `TestOnlyRequestsThatRead` |
| Somebody between relay and switch reads or changes the answers | SNMPv3 with sign-in (SHA-2, or SHA-1 when the config says so for a switch) and encryption (AES). Wrongly signed, old and foreign answers are not used. SNMPv2c only with a setting for each switch, and `check` and the status say that it is readable. A config with a field twice is refused, because one switch could get the settings of another | `TestForgedAnswers`, `TestSwitches`, `TestCheckOfSwitches`, `TestAFieldThatIsThereTwice` |
| A switch sends endless, huge or broken answers | At most 250,000 rows and 32 MB for one call, where a row with a long name counts as several. Only two calls at a time work on more than 10,000 rows, and a search over all switches on two such tables. A time limit, no table read in circles. What is not complete is an error, never a shorter list | `TestBrokenDevices`, `TestTheSameRowsForEveryTime`, `FuzzReadPDU`, `FuzzReadV3` |
| Model floods the device with calls | Rate limit (60 a minute, up to 600 with many devices), paging with a cap of 500 items, a cap for one answer of 32 MB, 50,000 entries, 300,000 objects and 1,500,000 values, work on two large answers at the same time, no name of more than 1,000 bytes in a finding, result cap 256 KB, error messages cut at 2,000 bytes, a minute to look for secrets in one answer | `TestRateLimit`, `TestToolsLargeConfigPaging`, `TestIncompleteAnswer`, `TestTooMany`, `TestAnswersFullOfEntries`, `TestError`, `TestTheCheckHasALimit`, `TestVeryLongNames`, `TestRoomForLargeAnswers` |
| Audit lines edited, extended or deleted afterwards | Hash chain over RFC 8785 JSON; a line may hold nothing besides its event; relay refuses to append to a broken chain; `audit verify`. See the known gaps for what it cannot show | `TestTamper` |
| An answer comes from another FortiGate than the one that was meant | With more than one in the config, a tool asks for the name and never guesses. Each has its own address, token and pin or CA. The answer and the audit line name it | `TestNoToolGuessesTheDevice`, `TestTheRecordNamesTheDevice` |
| A refused token, asked again and again, makes the FortiGate block the relay's address | The relay tries a refused token at most once more by itself, after 5 minutes | `TestRefusedKeyIsNotAskedAgain`, `TestTwoQuestionsWithARefusedKey`, `TestAStoppedQuestionGoesOn`, `TestStoppedQuestionsThatEnd` |
| Veeam refuses the sign-in, or doesn't take the token it gave | The relay tries a refused sign-in only once more by itself, after 5 minutes, and then not until it is started again. A refusal counts also when the call that asked has ended before it came. When a token is no longer taken, it signs in once more for this question, and then stops | `TestRefusedSignIn`, `TestSlowRefusal`, `TestRepairedInVeeam`, `TestTokenThatIsNeverTaken` |
| A backup looks good that isn't | A run counts as good only when it is over, not canceled, and Veeam says "Success" everywhere. A state or result that the relay doesn't know is "not known". Runs of copies, backups of logs, parts of a machine and every kind that isn't a backup by its name are counted on their own. A job that runs now has no good result. A list has to hold as many entries as Veeam says, and each part has to begin where the one before ended, or there is no answer. Times without a time zone are not known, and with clocks that differ by more than 15 minutes none is. A copy counts as good only when it is a backup by its type, and Veeam calls it neither corrupted nor incomplete and marks it as clean. A snapshot isn't one. A machine without a good copy is named, and so is one that the relay could not ask for. A search that finds nothing says that this proves nothing. **No answer proves that a restore works,** and the relay believes what Veeam says | `TestResultOfAJob`, `TestResultOfARun`, `TestListsThatAreNotWhole`, `TestTimesThatNobodyKnows`, `TestNoRunAndOtherRuns`, `TestRunsOfAnotherKind`, `TestAListThatMoves`, `TestStateOfAMachine`, `TestMachinesThatCannotBeAsked`, `TestSlowServer` |
| A computer without a backup looks as if it had one | The relay compares names and says so. "In a backup" is only the same name, or the only one with this host when one side has no domain, and then the name in Veeam stands beside it. The same name in another domain, one machine in Veeam for two computers, one that only holds the name, or something that isn't surely a machine, such as a file share, a database or a template, is "maybe" and stands beside it, and a machine without any copy is named as that. "Not found" comes first, and the answer says that it is no proof. A name in Veeam that the relay hides is compared with none, and counted | `TestMachinesWithoutBackup`, `TestSameNameOrNot`, `TestLookForHiddenNames`, `TestNamesThatDoNotFit` |
| A machine looks as if it had copies in two places, and has them in one | A second place counts only when Veeam names its storage and the newest copy there is a good one and not older than 8 days. Two parts of a larger storage are one place. Two entries that can be the same machine, and a storage with a part for older copies, stand under "not checked". Whether two places are really apart, the relay can't see, and says so | `TestOnlyOnePlace`, `TestOnePlaceInEachOrder` |
| Storage for backups looks as if it had room, or as if it were full, and nobody knows | Capacity, free and used space are "not known" when Veeam sends no number or one that can't be right, and never 0 instead. What is offline or not known comes first, before the answer is cut into parts, and is counted. A part of a larger place is named as one, with a note that the relay doesn't know whether it is in maintenance or sealed. The relay doesn't decide from when on a place is nearly full. It believes the numbers of Veeam, and those of a place that is offline can be old | `TestStorage`, `TestPartsOfStorage`, `TestSpaceThatNobodyKnows`, `TestOrderOfStorage`, `TestManyPlaces`, `TestListsThatAreNotWhole` |
| Call runs without an audit line | Result withheld if the audit write fails | `TestNoAuditNoResult` |
| Malicious dependency | Few dependencies, all permissive licences, licence check and govulncheck in CI | CI |
| Text from a device or its certificate steers the terminal of the person who runs `besfort` | `check`, `fingerprint` and `review` pass device text through the guard. No command that prints for people prints control characters; `mcp` speaks JSON to the AI client | `TestCheckOutputIsChecked`, `TestFingerprintOutputIsChecked`, `TestReviewOutputHasNoControls` |

## The relay's own files

Other people can have an account on the same computer. They must not read a token, and they must not
choose which device or certificate the relay trusts.

| Threat | Control in code | Test |
|---|---|---|
| Another user reads a token | It is never in the config. macOS: the Keychain of the person. Windows: encrypted with DPAPI, in a folder that only this person can open, or for the service only Administrators and the system itself. Linux service: encrypted by `systemd-creds` in a folder that only root can open, and systemd hands it to the service alone. **In a container nothing encrypts it:** only the rights of the folder protect it, and the relay refuses its own key when everybody can read it | `TestWindowsPlaces` for Windows, `TestFiles` for a container. Linux: [`besfort.service`](../service/besfort.service). No test shows it for macOS. With the [extension](claude-desktop-extension.md), Claude Desktop keeps the token and hands it to the relay in an environment variable. The relay takes it out of there at once, so no program it starts gets it. But other programs of the same person can read what a process was started with |
| An AI client on Linux, or a command it runs, takes the token | With [`besfort-mcp.socket`](linux-ai-client.md) the relay runs as another user. The client's side, `besfort mcp --socket`, reads neither config nor token. Only root can change the config, so nobody can point the token at another address. The socket takes only the person that root named. None of this holds for a person who can become root without a password, for example through the group `docker` | `TestMCPThroughASocket` for the client's side. The users: [`besfort-mcp@.service`](../service/besfort-mcp@.service) |
| The same on a Mac | With [`ai.besfort.mcp.plist`](mac-ai-client.md) the relay runs as another user there too. Its token is in a file that only root and that user can open. **Nothing but FileVault encrypts it,** and a backup of the Mac has it too. The program, the config and the token are in a folder that only root can change | `TestMacGuide`, on a Mac of GitHub |
| The same on Windows | With [`besfort mcp --listen`](windows-ai-client.md) the relay runs as SYSTEM. Its token is encrypted, and only SYSTEM and Administrators can open it. The rights of a folder say who gets to the socket. The relay doesn't start when that folder belongs to somebody else, or is open to a group that Windows made, such as Users or Domain Users. **It can't see who is in a group that somebody made.** The eight places have no time limit, so a person who may ask can keep others out. The relay looks only at that folder, not at the ones above it. The guide puts it into `C:\Program Files`, where only an Administrator can make one. **An account that is an Administrator can still get there** when the person says Yes to a window of Windows | `TestWindowsAIClient` and `TestWhyOpen`, on Windows at GitHub |
| Somebody gets the key for Microsoft Entra or Azure while it is made | `besfort entra-key` makes it on this computer and hands it straight to the store above: never on the screen, in an argument of a program or in a file that nothing encrypts. In a container there is no such place, so there it refuses. It replaces no key and no file. When the certificate can't be written, no key is stored, and when the key can't be stored, the certificate goes away again. On macOS, no test shows it | `TestEntraKey`, `TestEntraKeyThatCanNotBeStored`, `TestEntraKeyOnAFullDisk`, `TestLongKeyForSystemd`, `TestPlaceOfAKeyThatTheRelayMakes` and `TestPlaceOfAKeyInANormalTerminal` for Windows |
| Another user finds the token of an older version, which stored it more openly on Windows | The relay doesn't use that copy. It says to make a new token. Storing it deletes the old copy, or says that it is still there and how to delete it | `TestOldCopy` |
| Another user on Windows gives the service a config, a CA or an audit file of their own | The service closes its own folder for everybody else. It uses a config or a CA from another folder only when it belongs to Administrators or the system. It uses an audit file in its own folder only when it belongs to them and nobody else can change it | `TestConfigOfTheService`, `TestMakeFolderCloses`, `TestCAFileOfTheService`, `TestAuditFileOfTheService`, `TestAnotherFolder` |
| A fault in the relay is used to get at the computer | On Linux the service has an account of its own without special rights. It can write only into its own state folder, and doesn't see the home folders | [`besfort.service`](../service/besfort.service) |

On macOS and Linux the relay creates its folder for its own user only. It doesn't check who else can
change a folder or a file that was there before.

## A backup file

`besfort review --backup` reads a file from a FortiGate, and `besfort compare` reads two. Somebody else may have written them.

| Threat | Control in code | Test |
|---|---|---|
| Secrets in the file get into the report or a message | The relay keeps only the settings that the review needs. From one it doesn't know, it takes the name and not the value. An error names the line and quotes nothing. Of an admin, the relay reads only named settings, never an e-mail address or a phone number. Of a password or an SSH key it keeps only that there is one. A line with more values than its setting can have ends the reading, because it can hold a piece of the next line. The report passes the same guard as an answer of a device | `TestBackupRefused`, `TestAdminsOfABackup`, `TestEveryFieldOfAnAdmin`, `TestDamagedAdmins`, `TestBackupWithTwoLinesInOne`, `TestReviewBackup`, `TestBackupLikeTheDevice` |
| A made-up file keeps the relay busy or fills the memory | 32 MB, 20,000 entries of a kind (50,000 for addresses), 5,000 names in a line, 500,000 names in all lists, 4,096 bytes for a name or value. Beyond that, the relay refuses the file. With too many address objects or members of their groups, it leaves out only these, and says so if a policy needs them. Ctrl-C stops a review | `TestBackupAtTheLimits`, `TestBackupWithoutAddresses`, `TestBackupReviewStops` |
| A damaged or unknown file looks like a safe firewall | A file that can't be read completely gives no report at all, except when only the address objects or their groups are too many. If a policy needs them, that stands under "not checked", and so does what a backup can't show. FortiOS puts every name in quotes, so a name without them counts as damage | `TestBackupRefused`, `TestDamagedValues`, `TestNamesWithoutQuotes`, `TestBackupWithoutAddresses`, `TestBackupLikeTheDevice` |
| `besfort compare` shows a password, or says that nothing changed when it can't know | It shows only values of settings on a list. Every other setting is only named, and entries of other parts are only counted. A name of a part or a setting that only one file has is shown only when the whole name is on a list. Otherwise the report gives its line. Where a setting holds an address, a number or a word of FortiOS, nothing else is shown, also in quotes, and a number is shown only for settings that hold one. A line with more words than its setting can have ends the reading. Two stored passwords or keys are never compared, and the report says how many there are. The report passes the guard. **What stays:** a password that somebody wrote into a name or a comment can be shown when the guard doesn't recognize it. In a damaged file, a number of a few digits behind a setting such as a port can be the end of something else. The same goes for a damaged file in which the rest of a password in quotes stands behind a setting that holds names or a comment | `TestCompare`, `TestCompareRefuses`, `TestCompareShowsNoSecret`, `TestCompareFiles` |

Nothing proves that a backup is complete or comes from your FortiGate. The review says what is in the file.

## Connection to a Besfort server

`besfort connect` and `besfort run` connect the relay to a Besfort server
([guide](connect.md)). The relay opens the connection, so no port has to be opened on its network.

| Threat | Control in code | Test |
|---|---|---|
| Someone pretends to be the server | HTTPS with a checked certificate, TLS 1.2 or newer, no option to skip it, no redirects. Plain HTTP works only with a server on the same computer. The relay keeps its own copy of the certificate authority you name, so nobody can change it in your file later | `TestEnroll`, `TestConnectRunDisconnect` |
| Someone pretends to be the relay | Ed25519 key made on the relay; the private half never leaves it. The relay signs a fresh random challenge for every connection | `TestOnlyTheRightRelayGetsIn` |
| The relay's key leaks | It is kept where the device credentials are and never written to the config, the log or the terminal. No device gets it: a credential of a device can't have its name. `besfort disconnect` deletes it | `TestConnectRunDisconnect`, `TestDeviceDoesNotGetTheRelaysKey` |
| A one-time code is lost or shown to somebody else | The code goes out only after the certificate was checked, and only when this computer can keep the key | `TestConnectSparesTheCode` |
| A recorded answer is used again, or at another server | The challenge, the server's address and the relay's id are part of what is signed. The server takes its address from its settings, not from the request | `TestOnlyTheRightRelayGetsIn`, `TestARefusedRelayStopsAndSaysWhy` |
| A one-time code is used twice | The place that keeps the codes must use one up in a single step. That is up to the server, this package only passes the answer on | `TestEnroll` |
| A tool that changes something is offered or called | The relay does not start with one, and the server refuses a relay that offers one. Both ends refuse a call to a tool that was not offered or does not only read | `TestTheListOfTools`, `TestNothingThatWrites`, `TestOnlyOfferedToolsThatRead` |
| Broken, huge or endless messages | 4 KB before the relay is known, 465 KB to the relay, 2 MB to the server, 500 tools, 500 devices, 1 MB and 100 texts in a result. A message or a first request that does not end is cut off. A relay has one connection at a time: a new one ends the one before, and the relay's log says so | `TestBrokenMessages`, `TestBrokenAnswersEndTheCalls`, `TestSilence`, `TestManyEmptyEntriesTakeNoMemory`, `TestAnEndlessFirstRequest`, `TestARefusedConnectionEnds`, `TestARelayHasOneConnection`, `TestARelayHearsThatAnotherTookItsPlace`, `TestAConnectionThatHangsMakesRoom`, `FuzzParse` |
| Too many or endless calls | 16 calls at a time and 2 minutes for a call. Each end keeps these limits by itself. On the relay, a call counts until it has stopped and its result is sent | `TestTheRelayKeepsTheLimits`, `TestACallKeepsItsPlace`, `TestTheServerKeepsTheLimits` |
| An AI client asks for a device that the server doesn't let it read | The server names the allowed devices with the call. The relay checks them before any connector gets the call, fills in the device when only one is possible, never names another one, and withholds a result when a tool asks another device all the same. A tool that has no argument for the device is refused, except `list_devices` and `list_end_dates`: these two leave out every other device by themselves, and ask none of them. The server sends such a call only to a relay that says it can do this, and drops an answer about another device. Who controls the server can still ask for every device | `TestOnlySomeDevices`, `TestAToolThatAsksAnotherDevice`, `TestACallForSomeDevices`, `TestAnOlderRelayGetsNoCallForSomeDevices` |
| Someone guesses settings from what the relay says about a finding | For a review, a server can ask what each finding is about, such as `policy 3` or `user anna`, and gets a fingerprint of the settings that the check looked at. A secret is mixed in that only this relay has, so nobody can try out values against it. An AI client on this computer never gets these fields, and through a server only when that server passes them on | `TestFindingsWithTheirObjects`, `TestObjectsOnlyForAServer`, `TestConnectASecondRelay`, `TestFingerprint` |
| An old call runs, or an old result arrives, after a cut | The relay cancels its calls when the connection ends and sends no late result. For each FortiGate, at most one question whose call was stopped goes on, only reading and only up to its time limit. No stopped call gets its answer. It shows the relay whether the key is right, and a question for the status that comes meanwhile can wait for it. A sign-in at Veeam goes on in the same way. The server keeps no calls for later | `TestALostConnectionEndsTheCalls`, `TestTheEndOfACallReachesTheDevice`, `TestAStoppedQuestionGoesOn` |

A call from a server passes the same steps on the relay as a local one: rate limit, output guard and
audit line (`TestCallsFromAServerPassTheSameSteps`). A call that is canceled, or ends with the
connection, has an audit line too (`TestCanceledCallsAreInTheAuditFile`). So does one the relay
refuses, for example for a tool that it does not offer (`TestARefusedCallHasALine`), or with
arguments that are no clean JSON or too long for the line (`TestArgumentsAreCleanJSON`). At most 20
denied calls a minute get a line of their own, so that nobody can fill the disk with them. The last
of these lines says that the rest are only counted, and one more line gives the number
(`TestManyDeniedCalls`).

The audit file keeps the arguments of a call without the secrets that somebody put into them, by the
same rules as for results (`TestArguments`). When a tool crashes, the log says what kind of crash it
was and where, not its text, which could quote a device (`TestWhere`).

The audit line and the result say which device was asked, also when the caller left it out because
there is only one, and when the call fails (`TestTheRecordNamesTheDevice`). A call that concerns no
single device names none, and so does one the relay refuses.

The person and the connection in a call are what the server says, and so are they in the audit
line. They are no proof: who controls the server can name anyone. The relay checks and cuts these
texts like the name of a local AI client (`TestNamesFromAServerAreChecked`).

While it is connected, the relay checks its devices about once a minute and tells the server their name,
type, address and software version, since when each one answers or not, why it doesn't, and whether its version is a tested one. The reason is the text that an
AI client gets for the same error. It sends no credentials
and nothing else about a device. The checks are no calls, so they have no audit line. The texts pass the output guard
(`TestDevicesAndSinceWhen`, `TestABrokenListOfDevicesEndsTheConnection`).

A company proxy that opens HTTPS connections and signs them with its own certificate authority
can read and change what goes through, if the relay trusts that authority.

## Known gaps

- An AI client that runs commands runs them as the person who started it. On Linux, a relay with
  [a user of its own](linux-ai-client.md) keeps the token away from them, and also [on a Mac](mac-ai-client.md) and [on Windows](windows-ai-client.md). Without that, a token in an environment variable goes
  to the client and to all its commands, and while one of these programs runs, every other program of that person can read it.
  The macOS Keychain and DPAPI give a token to every program of that person that asks
  for it. Whoever has the token can read the device without the guard and without the audit file. The profile on the device
  still allows only reading, and only from its trusted hosts.
- Someone with admin rights on the relay machine can read the token from the OS
  store. Whoever can write the audit file can delete it, cut off events at the end, or
  change it and compute all later hashes anew. `audit verify` does not notice that.
  If you need that proof, copy the file to another machine, or keep the number of
  events and the last hash there. Later, the event with that `seq` must still have that hash.
- **The audit file has no limit, and the relay never deletes anything in it.** It holds the names that somebody asked for, and with a server also who asked, so also
  those of people who have left. To begin a new one, stop the relay and move the file away. An AI client that keeps asking with the longest arguments adds about 500 MB
  a day. It can be several times as much with more than 10 devices or a higher `calls_per_minute`, or when many secrets in the
  arguments are replaced by a longer note. When the disk is full, the relay gives no more answers from devices.
- Injection detection is a list of patterns, so it can be bypassed. The tools are
  read-only, so the worst case is a misleading explanation, not a change.
- A field called just `key` stays, because it mostly holds the name or number of an entry.
- The guard knows a secret by its field name, by its form, or by a name in front of it, such as
  `password=...`, `psk: ...` or `set passwd ...`. Inside a text these look like ordinary words and
  are passed on:
  - a password in a sentence, as in "the password is hunter2" or `set password correct horse`, and
    one behind a word such as "on" or "none", as in `password: on hunter2`
  - an ordinary word behind a name that is also used for other things: `community: corpnet`,
    `token: corpnet`, `API key: corpnet`, `private key: corpnet`. It goes when it has 6 characters
    or more and one of them is a digit, when a machine seems to have made it, or behind a `=`
  - the same behind a name that doesn't end like that of a field, as in `password-manager: corpnet`,
    and behind the name of a policy, a rule, an interface, a zone or a device, as in
    `Policy vpn-psk: corpnet`
  - an ordinary word in a line of a configuration that also reads like a sentence, as in
    `enable password corpnet`, one in the middle of a text, and one behind an option such as
    `--password corpnet`
  - a number behind the name of a computer in an address, which is a port, as in
    `https://password:12345/`, and what follows the name of a file, as in `/etc/ipsec.secrets: x`
  - a bearer token under 20 characters that looks like a word with a number, as in
    `bearer abc123def456`
  - a password in an address that begins like a port, as in `https://user:1234/x@host`, or behind a
    user name with a comma or an apostrophe
  - what follows a name that reads like that of a computer, as in `secrets.example.com: hunter2`
  - an `ENC` value under 16 characters inside a longer text
- On Windows the relay asks who owns a file and who can change it. For a file on a share, the server of
  the share gives the answer, and a removable drive can come from another computer where somebody else is the
  Administrator. Keep the config and `ca_file` on a drive of the computer itself.
- The one-time code is an argument of `besfort connect`, so other users of the same computer can
  see it while the command runs. It works once and only for a few minutes.
- With a server at `http://localhost`, nothing proves to the relay that it is the server. Another user
  of the same computer could take its place while it is down, and call the read-only tools.
- SNMPv3 has no certificate. The relay knows a switch only by the two passwords, and takes its id and
  clock from its first answer. Who records the traffic can try out passwords on it afterwards, so
  they have to be long and random. The same passwords on several switches make one of them speak for
  all.
- With SNMPv2c, everybody on the way can read the community and all answers, and can fake them.
- Shadow detection compares object names, not IP ranges.
- The stdio path trusts the local user who starts the relay; there is no sign-in.
  That is the same trust as the AI client running as that user.
