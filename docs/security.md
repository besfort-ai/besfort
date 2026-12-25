# How Besfort is secured

One page about the server and the way from an AI client to your devices. The relay has a
[threat model](https://github.com/besfort-ai/relay/blob/main/docs/threat-model.md) of its own.

## Why does this go through the internet?

- **The AI model is usually there already.** With a model in the cloud, your question and the answer go to
  its provider, with or without Besfort.
- **People and the relay need a place to meet.** That place is your server. The relay calls it from the
  inside, so nobody from outside connects into your network.
- **The keys stay home.** The relay keeps the keys to your devices. The server never gets them.

You don't want a server? The relay also works
[alone, on your own computer](https://github.com/besfort-ai/relay/blob/main/docs/claude-desktop.md). With a
model that runs there too, the answers don't leave it. The keys are then on that computer as well, so a program
that runs as you could read them, also an assistant that may run commands.

## If somebody takes over the server

| They can | They can't |
|---|---|
| Ask everything the relay's tools can read, and see the answers | Change your devices through Besfort. The relay has no tool for it |
| Read what is there: names, email addresses, the records of the last 7 days, the names, addresses and versions of your devices, the logs, any backups, and the secrets in `.env`, such as the one from Microsoft | Get the keys to your devices. They were never there |
| Give false answers, and try to mislead the AI clients that are connected | Use the relay for anything but its own tools, on the devices in its settings |
| Name anybody as the person who asks, let themselves in, end a pause, and change, delete or invent records on the server | |

If that happens, run `besfort disconnect` on the relay's computer, as root or Administrator if it runs as a
service. Within seconds the server reaches nothing in your network any more. Take Besfort out of the AI clients
too. Make a new client secret in Microsoft Entra, and delete the old one there. The relay's own audit file, in your network,
shows which calls came.

## What protects the server

| Against | What Besfort does | Test |
|---|---|---|
| A tool that changes something | The relay offers only tools that read. The server refuses a relay that offers another, and passes on calls to reading tools only. The relay checks each call again | in the relay: `TestTheListOfTools`, `TestNothingThatWrites`, `TestOnlyOfferedToolsThatRead` |
| Strangers | Sign-in with Microsoft, only from the directories you allow, only with multi-factor authentication. Besfort has no passwords of its own | `TestEntraExchange` |
| A stolen session or token | A session ends after 8 hours, an access token after 15 minutes. Each person sees where they are signed in and can end all other sessions, and an admin can end all sessions of a person. The database holds only their hashes. A refresh token works once: a second use ends the connection | `TestSessions`, `TestSignIns`, `TestTokensThatAreRefused` |
| Somebody who guesses | There is no password to guess. The code for a relay and the tokens of AI clients are random and far too long to try out, and the answer to a wrong code takes a second. The log of the server has a line for each request, also a refused one, with the address it came from | `TestACodeWorksOnceForOneOrganization`, `TestTokensThatAreRefused` |
| An AI client that nobody wants any more | Remove it, remove the person, or pause all AI access. Running calls stop at once | `TestPause`, `TestStoppingARunningCall`, `TestTheEndOfAnAccessStopsItsCall` |
| An AI client that sees more than it needs | Whoever connects it can [choose its devices](ai-clients.md#choose-the-devices). The server checks each call, and the relay again. An older relay, which can't do that, gets no such call | `TestAnAIClientReadsOnlyItsDevices`, `TestAnOlderRelayGetsNoCallOfSuchAClient`, in the relay: `TestOnlySomeDevices` |
| Somebody who pretends to be the relay | It proves itself with a key made on its own computer. The code to connect it works once and for 10 minutes, and only an admin gets one | `TestACodeWorksOnceForOneOrganization`, `TestOnlyAnAdminConnectsARelay`, `TestTheCodeOfAFormerAdmin` |
| A call that nobody sees later | Each call that gets an answer has a [record](audit.md). Without a record there is no answer | `TestNoAnswerWithoutARecord` |
| Changed records | They form a chain, and the app's own database role can't change them | `TestDatabaseRefusesChanges` |
| Too many calls | 60 a minute for each person, or 6 for each device when that is more, and 300 at most. The list of tools once for each of these calls and 60 times more, for each person. All tools of a relay together may have 256 KB. For each address on the internet, limits for sign-ins and for open requests of anybody who is not let in yet | `TestLimitsOfAPerson`, `TestLimitsOfTheListOfTools`, `TestAListForEachCall`, `TestManyDevicesAllowMoreCalls`, `TestSignInsFromOneAddress`, `TestOpenRequestsFromOneAddress` |
| One organization that keeps the database busy | Long reads of the audit trail wait for each other. Only some of them run at the same time, for one organization and for all together | `TestSlowReadsLeaveConnectionsForOthers`, `TestHowManyLongReads` |
| Another website that acts in your name | A change that another website asks for is refused, and no page can be shown inside another one | `TestCrossSitePostIsBlocked`, `TestHealthAndHeaders` |
| The description of an AI client that points into your network | Besfort reads it only from public addresses and follows no redirect. [Behind a proxy](setup-other.md#out-only-through-a-proxy), the proxy makes the connection: then Besfort refuses names and addresses that it knows as internal ones, and takes an answer only with a valid certificate for the name. A name that only the proxy knows as an internal one still reaches the proxy, on port 443, so let the proxy refuse the addresses of your own network | `TestDescriptionsCannotReachInside`, `TestDescriptionsThroughAProxy`, `TestTheServerSetsTheProxy` |
| A break-in at one container | Only the web server can be reached from outside. The database has no way out. App and web server can't change their own program files. The app has no special rights, the web server only the one to open ports 80 and 443 | `TestOnlyTheWebServerCanBeReached` |

HTTPS protects both ways to the server: from the AI client and from the relay.

## What it does not protect against

- **The server can read the answers.** They are not stored, but they pass through it. The relay removes
  passwords and keys that it recognizes before that, and
  [can miss some](https://github.com/besfort-ai/relay/blob/main/docs/threat-model.md#known-gaps).
- **You have to trust whoever runs the server.** They can do what stands in the table above, and with full rights
  on the database they can [change the records](audit.md#what-it-does-not-protect-against).
- **Your Microsoft directory decides who gets in.** Everybody in it can sign in and ask, unless you
  [choose who may](setup.md#who-may-sign-in). Blocking somebody there doesn't stop the AI
  clients they already connected, for up to 30 days. So remove the person in Besfort too.
- **An AI model can be wrong or misled**, for example by a text on a device. It still can't change anything
  through Besfort.
- **Nobody outside the project has tested the security yet.** There was no penetration test. The code is
  open, and [reports are welcome](../SECURITY.md).

## What is your part

Keep the server up to date, and `.env` and the backups safe. Give the relay a key that
can only read, where the device has one: then the device refuses changes too, whatever happens to the rest.
[The guide for each device](https://github.com/besfort-ai/relay/blob/main/docs/devices.md) says what its key can do.
