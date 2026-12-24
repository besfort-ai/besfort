# Connect an AI client

The page "AI clients" in Besfort shows these lines with your address filled in. For Claude Code, run
the two commands in a terminal on your own computer, one after the other:

```sh
claude mcp add --transport http besfort https://<your address>/mcp
claude mcp login besfort
```

Your browser opens. Sign in with your normal account, check which client asks, give the
connection a name and choose Allow. The terminal then says `Authenticated with "besfort"`.

Any other client gets this address as a remote (HTTP) MCP server:

    https://<your address>/mcp

`<your address>` is the name of your Besfort server, like `besfort.example.com`. It is not the address of a
firewall or another device: only the relay needs those.

The client then finds the tools of your organization's [relay](setup.md#5-connect-a-relay), and can
ask your devices. Without a connected relay it finds no tools.

## What a client can do

- It can only read. The server passes on calls to tools that read, and the relay checks this again.
- It reaches only the relay of your organization.
- Every call gets a [record](audit.md), also a failed one. Refused calls get one too, or are counted
  when there are [many](audit.md#many-refused-calls). Without a record there is no answer. The answer
  itself is passed on and not stored.
- One person can make 60 calls in a minute, and 8 at the same time, with all their clients
  together. A call may take 60 seconds, and its answer may have 640 KB.
- A request that is over 128 KB, or that Besfort cannot read, is refused. It reaches no relay and
  gets no record.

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
Access tokens live 15 minutes. A refresh token works once.
