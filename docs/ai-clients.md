# Connect an AI client

Every client gets the same address, as a remote (HTTP) MCP server:

    https://<your address>/mcp

`<your address>` is the name of your Besfort server, like `besfort.example.com`. It is not the address of a
firewall or another device: only the relay needs those. The page "AI clients" in Besfort shows the address
filled in.

You register nothing and need no key. Leave fields for a client ID or a client secret empty. The first time, your
browser opens: sign in with your normal account, check which client asks, give the connection a name,
[choose the devices](#choose-the-devices) and choose Allow. The client then finds the tools of your organization's [relay](setup.md#5-connect-a-relay), and can ask your
devices. Without a connected relay it finds no tools.

The page "What can I ask?" in Besfort has examples to copy, for the kinds of devices that your relay can read
right now. The page "Devices" leads to it.

| Client | Can connect | Tried with Besfort |
|---|---|---|
| [Claude Code](#claude-code) | yes | yes, from the sign-in to answers about a firewall |
| [Claude on the web, desktop and phone](#claude-on-the-web-desktop-and-phone) | yes | no |
| [Codex](#codex) | yes | the sign-in and the list of tools, version 0.180.0 on Linux |
| [Goose](#goose) | yes | the sign-in, the list of tools and one call, version 1.64.0 on Linux |
| [OpenCode](#opencode) | yes | the sign-in, the list of tools and one call, version 2.6.7 on Linux |
| [Kilo Code](#kilo-code) | yes, on the command line | the sign-in, the list of tools and one call, version 7.11.3 on Linux |
| [Hermes Agent](#hermes-agent) | yes | the sign-in and the list of tools, version 1.1.1 on Linux |
| [Zed](#zed) | yes | the sign-in and the list of tools, version 1.33.0 on Linux |
| [VS Code with GitHub Copilot](#vs-code-with-github-copilot) | yes | no |
| [Open WebUI](#open-webui) | [version 0.14.0](https://github.com/open-webui/open-webui/releases/tag/v0.14.0) or newer, with a public address | no |
| [Cursor](#cursor) | not yet | |
| Gemini CLI, Cline, LibreChat, Jan, Crush, Continue | no: they can't describe themselves in the way Besfort needs, as of December 2026 | |

Where the last column says "no", nobody has tried the client itself. The steps come from the page of its maker. We only
checked that Besfort lets such a client in, and for Open WebUI not even that. Did one work or not? [Tell us](https://github.com/besfort-ai/besfort/issues).

## Steps for each client

### Claude Code

Run the two commands in a terminal on your own computer, one after the other:

```sh
claude mcp add --transport http besfort https://<your address>/mcp
claude mcp login besfort
```

The terminal then says `Authenticated with "besfort"`.
[Page of the maker](https://code.claude.com/docs/en/mcp)

### Claude on the web, desktop and phone

Claude connects from the computers of Anthropic and not from yours. So your server has to be reachable from the
internet, also when you use the program on your desktop, and on port 443, as in our guide. A server
[only in your own network](own-network.md) can't be reached from there.

**On your own, with Pro, Max or Ultra:**

1. Open the [connectors page](https://claude.ai/customize/connectors) of Claude. Click "+ Add", then "Add custom connector".
2. Enter the address and click "Continue".
3. The sign-in method is "OAuth". Choose "Claude's OAuth client (CIMD)", then click "Add".

**With Team or Enterprise,** an owner does this first, under Organization settings > Connectors > Add > Custom > Web, with
the same choices. Then everybody opens the [connectors page](https://claude.ai/customize/connectors), finds Besfort there and
clicks "Connect", to sign in with their own account.

**In a chat,** switch it on with the "+" on the lower left, under "Connectors".

With the Free plan you can have one custom connector. The page of the maker names no steps of its own for it.

[Page of the maker](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)

### Codex

```sh
codex mcp add besfort --url https://<your address>/mcp
```

It shows a link and starts the sign-in at once. To sign in again later, run `codex mcp login besfort`.
[Page of the maker](https://learn.chatgpt.com/docs/extend/mcp)

### Goose

Run `goose configure`, choose "Add Extension" and "Remote Extension (Streamable HTTP)", and enter the address. The
browser opens when you start the next session. Goose signs in only to a server whose name leads to a public address.
With a name that leads into your own network it says "Auth required" and goes on without Besfort.
[Page of the maker](https://goose-docs.ai/docs/getting-started/using-extensions)

### OpenCode

You need version 2, the package `@opencode/cli`. The older package `opencode-ai` can't connect.

```sh
opencode mcp add besfort --global --url https://<your address>/mcp
opencode mcp auth besfort
```

The terminal then says that it is connected. Without `--global`, only the folder you are in gets Besfort. In a new
folder, the first `opencode mcp list` can come up empty. Run it again.
[Page of the maker](https://opencode.ai/docs/mcp-servers)

### Kilo Code

On the command line, with the package `@kilocode/cli`:

```sh
kilo mcp add besfort --url https://<your address>/mcp
kilo mcp auth besfort
```

The sign-in needs port 19876 on your computer. If it fails, close what uses this port. We did not try the extensions
for VS Code and JetBrains.
[Page of the maker](https://kilo.ai/docs/automate/mcp/using-in-cli)

### Hermes Agent

```sh
hermes mcp add besfort --url https://<your address>/mcp --auth oauth
```

After the sign-in it lists the tools and asks whether to enable them. Press Enter, and once more if nothing happens. To
sign in again later, run `hermes mcp login besfort`. The sign-in needs a free port from 27890 to 27894 on your computer.
[Page of the maker](https://hermesagent.com/docs/user-guide/features/mcp)

### Zed

1. Add this to the `settings.json` of Zed:

   ```json
   "context_servers": { "besfort": { "url": "https://<your address>/mcp" } }
   ```

2. Open the settings, search for "MCP Servers" and click "Configure".
3. Click "Authenticate" next to besfort. The dot turns green after you choose Allow.

On Linux, Zed needs a program that keeps passwords, such as GNOME Keyring. Without one, the browser says that it worked,
but Zed does not connect.
[Page of the maker](https://zed.dev/docs/ai/mcp)

### VS Code with GitHub Copilot

Open the Command Palette, run "MCP: Add Server", choose HTTP and enter the address. VS Code also asks for a name, such
as `besfort`, and where to save it. Then it can ask whether you trust this server, and it asks you to sign in.
[Page of the maker](https://code.visualstudio.com/docs/agent-customization/mcp-servers)

### Open WebUI

Besfort reads the description of the client from your Open WebUI, so that one needs a public `https` address too. An
Open WebUI that only your own network reaches cannot connect. An admin of Open WebUI does this once:

1. Settings > General (admin section): put the public address of your Open WebUI into "WebUI URL".
2. Settings > Integrations (admin section), in the part "Tools": click "+" and choose "MCP".
3. Enter the address of Besfort, choose "OAuth 2.1 (CIMD)" as "Auth", and give it a "Connection ID", such as `besfort`.
4. Click "Access" at the top. Choose the people or groups with "Add Access", or "Public" for everybody. Without this only
   admins see Besfort.
5. Click "Register Client", then "Save".

Then each person switches it on in a chat, with "+" and "Tools". The first time, the sign-in opens. Don't add it to the
default tools of a model: the sign-in can't open there, and whoever has not signed in yet gets an error.
[Page of the maker](https://docs.openwebui.com/features/tools/mcp)

### Cursor

Cursor cannot describe itself in the way Besfort needs. Its makers
[are looking at it](https://forum.cursor.com/t/mcp-oauth-cimd-support-plans-and-timelines/148096) and name no date
(as of December 2026).

## What a client can do

- It can only read. The server passes on calls to tools that read, and the relay checks this again.
- It reaches only the relay of your organization.
- Every call gets a [record](audit.md), also a failed one. Refused calls get one too, or are counted
  when there are [many](audit.md#many-refused-calls). Without a record there is no answer. The answer
  itself is passed on and not stored.
- Sometimes an assistant stops before the answer, for example after "I'm now putting together your answer". Ask it once
  more. The record of a call shows whether the device answered.
- One person can make 60 calls in a minute, and 8 at the same time, with all their clients
  together. With more than 10 devices it is 6 calls in a minute for each device, and 300 at most. A call over
  the limit is refused, and the answer says when to try again. When 8 run already, up to 16 more wait for their turn,
  for 10 seconds at most.
- The relay has a limit of its own for everybody together: 60 calls in a minute. With more than 10 devices it is 6 for
  each device. `calls_per_minute` in its config sets another number, then start the relay again. 600 is the most. Only a sixth of
  them can come at the same moment, so 10 of 60. The relay refuses more, and the answer says to wait a minute.
- A call may take 60 seconds with the wait for its turn, and its answer may have 640 KB.
- One person can get the list of tools as often as they can make calls, and 60 times more in a minute. All tools together
  may have 256 KB. With more than 64 KB, a list counts more than once.
- An admin can set lower numbers for one client, on the page "AI clients" with "Limits", for example for one that
  works on its own through the night. An empty field is no limit of its own. It counts from the next call on, and
  nobody gets more than a person can make. The numbers stay when the same person signs in again with this client, or
  removes it and connects it again. Is the same client connected on two computers of one person? Then each connection
  has its own numbers, and a new one starts with those that an admin set last.
- Does a client make as many calls in an hour as one person can make in ten minutes, so 600 with up to 10 devices? Then the
  page "Home" names it and leads to it. It may be stuck in a loop. An admin can slow it down with "Limits" or remove it, and
  the person it belongs to can remove it. After a new limit, "Home" can name it for up to an hour more, because the calls from
  before still count. It looks only at the newest 10,000 calls of the organization. While no relay is connected, it takes 3,000
  calls, because it doesn't know the number of devices then.
- A request that is over 128 KB, or that Besfort cannot read, is refused. It reaches no relay and
  gets no record.

## Choose the devices

When you connect a client, you choose what it may read: every device, or only some. Later you change that on the page
"AI clients", with "Choose devices". Only the person who connected the client can do this. It counts from the next
call on, and you don't have to connect again.

When the same client connects again, the page starts with your last choice.

- **Every device** includes one that is added later.
- **Only these devices** goes by the name of a device. A device that is added later, or that gets a new name, is not
  included until you choose it. If another device gets the name of a chosen one, the client may read that one.
- The client doesn't learn whether there is a device with a name it may not read. Lists and reports over several
  devices hold only the chosen ones, and say nothing about others.
- The server checks the choice, and the relay checks it again. An older relay can't do that. Then Besfort offers no
  choice, and a client with a choice from before gets no answers until the relay is updated.
- The choice is for one client. In the browser, you still see all devices of your organization.

## Pause all AI access

An admin can stop all AI clients of the organization with one button on the page "Relay". Running calls
end, and every new call is refused. Every page with the menu says so while it
lasts, also after a restart of the server. A client that connects during the pause finds no tools, and
Besfort tells it why. A client from before the pause hears the reason with its next call. If it
looks for its tools again during the pause, it finds none and does not hear why. After "Resume" the
clients work again, without a new sign-in. One that connected during the pause, or looked for its tools
then, has to connect again to find them, in Claude Code with `/mcp`.

## Before you choose Allow

- The page shows the website that describes the client, and where your browser goes next.
- A client on your own computer cannot prove who made it. Allow it only if you started the
  connection yourself just now.

## How long it lasts

A connection lasts at most 30 days, then you sign in again. It ends earlier when the client
signs out, or when a code or refresh token is used a second time, because then somebody else may
have it.

The page "AI clients" lists your connections. Rename or remove them there. Removing one ends its
access at once. An admin sees and can remove the connections of everybody in the organization, and ends
all connections of a person with "Remove" on the page "Users".

Blocking somebody in Microsoft Entra or Google stops new sign-ins, but does not end the connections
they already have. Remove those on the page. Taking a whole organization out of
`BESFORT_ALLOWED_TENANT_IDS` or `BESFORT_GOOGLE_DOMAINS` ends the access of all its clients, as soon
as the server runs with the new list.

When a connection ends, its running calls are stopped and give no answer.

Every sign-in is a connection of its own. Signing out in one client leaves the others alone.

## For the person who runs the server

- `BESFORT_PUBLIC_URL` must be the address that people and AI clients use. Tokens are valid for
  this address only.
- The server reads the description of an AI client from the client's own website, so it needs
  outgoing HTTPS. It refuses addresses inside your network, redirects, and descriptions over 5 KB.
- Only clients that publish such a description can connect. Clients that want to register
  themselves, or need a client id from you, cannot.
- The database holds hashes of codes and tokens, never the codes and tokens themselves.

Built to the [MCP specification of 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):
OAuth 2.1 with PKCE, Client ID Metadata Documents, RFC 8414, RFC 8707, RFC 9207 and RFC 9728.
Access tokens live 15 minutes. A refresh token works once. Clients that speak the version of 2025-11-25 can connect too.
Besfort offers tools that answer with text, and no resources, prompts or long-running tasks.
