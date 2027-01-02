# Connect an AI client

The relay speaks MCP over stdin and stdout. Any MCP client that starts local
servers can use it.

This page is for the relay alone: it runs on the same computer as your AI client, and the client starts it. With
[Besfort Cloud](https://besfort.ai), the client connects to Besfort Cloud instead.

The computer has to reach your devices, in the office or over your VPN. A FortiGate only answers the
address you entered under [Trusted Hosts](fortigate-setup.md#2-rest-api-admin). When your computer comes
with another address, for example over the VPN, enter that one too.

**Before you add the relay to any client, read [who can read the key](start.md#7-ask-your-assistant).** An assistant that runs
commands on your computer runs them as you, and can get at the key.

## Claude Desktop

For one FortiGate, on macOS and Windows, there is [an extension](claude-desktop-extension.md): you enter the address
and the key in a window. The way below is for everything else.

Settings > Developer > Edit Config opens the settings file `claude_desktop_config.json`. Its
[place](https://modelcontextprotocol.io/docs/develop/connect-local-servers) is `~/Library/Application Support/Claude/` on macOS and
`%APPDATA%\Claude\` on Windows. If the file is empty, this goes in, on macOS:

```json
{
  "mcpServers": {
    "besfort": {
      "command": "/usr/local/bin/besfort",
      "args": ["mcp"]
    }
  }
}
```

And on Windows, with two backslashes each time:

```json
{
  "mcpServers": {
    "besfort": {
      "command": "C:\\Program Files\\Besfort\\besfort.exe",
      "args": ["mcp"]
    }
  }
}
```

**If the file has text already,** look for `"mcpServers"` in it:

- **It is there:** add only the part `"besfort": { ... }` inside its `{ }`, with a comma between it and the servers that are there.
- **It isn't there:** keep what is there, and add the whole part `"mcpServers": { ... }` inside the outermost `{ }`, with a comma in
  between. With another setting in the file, here `"other"`, it looks like this:

  ```json
  {
    "other": true,
    "mcpServers": {
      "besfort": {
        "command": "/usr/local/bin/besfort",
        "args": ["mcp"]
      }
    }
  }
  ```

- **The file has only `{}`:** replace that with the example for your system above.

These are the places from the [start guide](start.md). Claude Desktop needs the whole path, a bare `besfort` is not found. Built with Go, the
program is in `$(go env GOPATH)/bin`, commonly `~/go/bin`. Add `"--config", "/path/to/config.json"` before `"mcp"` if the config of the
relay is not in the default place.

Claude Desktop reads this file only when it starts. So quit it completely and open it again. Closing the window isn't enough. On a Mac, press
Cmd+Q. On Windows, look for its icon next to the clock and quit it there, or restart the computer.

By that same page, the tools stand behind the "+" at the bottom left of the box where you type, under Connectors > Manage connectors,
and Claude asks you before it uses one.

Claude Desktop starts the relay with a minimal environment: `PATH` is
`/usr/bin:/bin:/usr/sbin:/sbin`, there is no shell profile and the working
directory is `/`. The relay works with that, including a token stored in the
macOS Keychain. Keep the config, pin and token references as absolute or
Keychain-based, and do not rely on environment variables from your shell.

### Check it works

Ask:

- "Show the system status."
- "Review my firewall."
- "Which policies have no hits?"
- "Which VPN tunnels are down?"

With a [switch](switch-setup.md#4-ask): "Which ports are down, and since when?" With a
[domain](active-directory-setup.md#4-ask): "Which accounts have not been used for 90 days?"

Then run `besfort audit verify`. Each call is in the audit file, and
calls from Claude Desktop show the client as `claude-ai` with its version.

No tools? [What to look at](problems.md#the-ai-client-shows-no-tools)

## Claude Code

```sh
claude mcp add --scope user besfort -- /usr/local/bin/besfort mcp
```

`claude mcp list` should say "Connected". `--scope user` makes the relay known in all your folders, not only in this one.

**On a Mac,** [a relay with a user of its own](mac-ai-client.md) keeps the key away from the client. [So it does on Windows](windows-ai-client.md).

**On Linux, use [a relay with a user of its own](linux-ai-client.md) instead.** With the command above, the relay only starts
when the token is in `FGT_KEY` and you start `claude` in the terminal where you entered it. Claude Code and every command it
runs then have the token too.

## Other clients

They all start the relay the same way: the whole path to the program, and the argument `mcp`. On Windows, `~` is
`%USERPROFILE%`, and in JSON and TOML each backslash is written twice: `"C:\\Program Files\\Besfort\\besfort.exe"`.

| Client | Settings file |
|---|---|
| [VS Code with Copilot](https://code.visualstudio.com/docs/agent-customization/mcp-servers) | `mcp.json`: run **MCP: Open User Configuration** from the Command Palette |
| [Cursor](https://cursor.com/docs/mcp) | `~/.cursor/mcp.json` |
| [Cline](https://docs.cline.bot/mcp/configuring-mcp-servers) | in the editor: MCP Servers > Configure > Configure MCP Servers. In the terminal: `~/.cline/data/settings/cline_mcp_settings.json` |
| [LM Studio](https://lmstudio.ai/docs/app/mcp) | Program > Install > Edit mcp.json |
| [Codex](https://developers.openai.com/codex/mcp) | `~/.codex/config.toml` |
| [Goose](https://goose-docs.ai/docs/getting-started/using-extensions) | `~/.config/goose/config.yaml`, on Windows `%APPDATA%\Block\goose\config\config.yaml` |

The places come from the page of each maker, so look there when a file isn't where the table says.

**VS Code:** the file `mcp.json` of your user profile. For the default profile it is
`~/Library/Application Support/Code/User/mcp.json` on macOS, `~/.config/Code/User/mcp.json` on Linux and
`%APPDATA%\Code\User\mcp.json` on Windows. The servers stand under `"servers"`, not under `"mcpServers"`:

```json
{
  "servers": {
    "besfort": {
      "type": "stdio",
      "command": "/usr/local/bin/besfort",
      "args": ["mcp"]
    }
  }
}
```

To use the relay in one project only, put the same text into `.vscode/mcp.json` in its folder.

**Cursor, Cline and LM Studio:**

```json
{
  "mcpServers": {
    "besfort": {
      "type": "stdio",
      "command": "/usr/local/bin/besfort",
      "args": ["mcp"]
    }
  }
}
```

If the file has other servers already, add only the part `"besfort": { ... }` to them.

**Codex:**

```toml
[mcp_servers.besfort]
command = "/usr/local/bin/besfort"
args = ["mcp"]
tool_timeout_sec = 150
```

**Goose:**

```yaml
extensions:
  besfort:
    name: besfort
    type: stdio
    enabled: true
    cmd: /usr/local/bin/besfort
    args: [mcp]
    timeout: 300
```

**Time:** a call to the relay may take two minutes, and some clients stop earlier. The example for Codex
allows 150 seconds. In Cline, add `"timeout": 150` to the part of the relay, in LM Studio `"timeout": 150000`. For Cursor we
found no setting.

**On Linux,** [a relay with a user of its own](linux-ai-client.md) keeps the key away from the client, and you need nothing
of the following.

**If the key is in `FGT_KEY`:** several clients hand only a few variables of your terminal on to
the relay, and without the key it doesn't start. Pass it on by its name, so that the key itself isn't in the file:

| Client | Add to the part of the relay |
|---|---|
| Cline in the editor, Cursor, VS Code | `"env": {"FGT_KEY": "${env:FGT_KEY}"}` |
| Codex | `env_vars = ["FGT_KEY"]` |

For a switch, do the same with both names from your config, `SW1_AUTH` and `SW1_PRIV`. For an OPNsense, it is
`OPN_SECRET`, and for a domain `AD_PASSWORD`.

The client itself, and every command it runs, can read the key as well. Never write the key itself into the settings.

Cline in the terminal passes everything on. Start the client from the terminal where you
entered the key. Otherwise the relay doesn't start, or gets a wrong key and the FortiGate refuses it.

## Local models

With a model on your own computer, what it reads stays there. LM Studio, Goose, Cline and Codex can use one. Look
in the settings of your AI client what else it sends.

What the tools need from the model:

- **It can call tools.** Many small models can't, or do it only sometimes. The model's page says "tool use" or "function calling".
- **Room to read.** The list of tools takes about 14 KB of text, and a page of the review about 11 KB.
  Long lists take more. If your model has little room, set `max_result_kb` in the config, for example to 32. A longer
  answer then becomes a note that says to ask for fewer entries.

The relay finds what is wrong by itself, so the findings are the same with every model. How well a model explains
them, you have to try. For the findings alone you need no model: `besfort review`

## Where things are

| What | macOS | Linux | Windows |
|---|---|---|---|
| Config | `~/Library/Application Support/besfort/relay/config.json` | `~/.config/besfort/relay/config.json`, for root `/etc/besfort/relay/config.json` | `%LocalAppData%\Besfort\relay\config.json` |
| Audit file | `audit.jsonl` next to the config | same | same |
| Relay log | Claude Desktop's MCP log (stderr) | the log of your AI client, for the service the journal | Claude Desktop's MCP log (stderr), for the service `relay.log` next to its config |

On Windows this is the config of the person who starts Claude Desktop. The service that connects to a
Besfort server has its own in `%ProgramData%\Besfort\relay`, which only Administrators can open. Older
versions used that one for everybody. If yours is still there, `besfort check` says how to copy it.

Check the record of calls at any time: `besfort audit verify`. [More about it](problems.md#the-record-of-calls)

All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
